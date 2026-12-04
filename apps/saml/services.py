from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.contrib.auth import login, logout
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.http import HttpRequest
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied
from rest_framework.exceptions import ValidationError as ApiValidationError

from apps.audit.services import record_event
from apps.organizations.models import AuthenticationPolicy, OrganizationMembership
from apps.saml.models import (
    SamlConnection,
    SamlIdentityBinding,
    SamlProtocolRequest,
    SamlReplayMarker,
)
from apps.saml.toolkit import (
    APPROVED_SIGNATURE_ALGORITHMS,
    configured_request_data,
    digest_identifier,
    new_auth,
    validate_connection_endpoints,
    validate_inbound_message,
    validate_logout_response_profile,
    validate_response_profile,
)
from apps.users.models import User

logger = logging.getLogger(__name__)
CORRELATION_COOKIE_PREFIX = "iam_saml_"
MAX_RELAY_STATE_LENGTH = 96


class SamlFlowError(Exception):
    """A protocol-flow failure safe to render without exposing provider details."""


@dataclass(frozen=True)
class SamlRedirect:
    url: str
    relay_state: str
    browser_binding: str


def _secret_keys() -> list[str]:
    values = [settings.SECRET_KEY, *getattr(settings, "SECRET_KEY_FALLBACKS", [])]
    return [value for value in values if value]


def _derive_key(secret_key: str, purpose: bytes) -> bytes:
    digest = hmac.new(secret_key.encode("utf-8"), purpose, hashlib.sha256).digest()
    import base64

    return base64.urlsafe_b64encode(digest)


def _subject_digest(connection_id: str, name_id_format: str, name_id: str, key: str) -> str:
    message = "\0".join((connection_id, name_id_format, name_id)).encode("utf-8")
    return hmac.new(key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def _encrypt_identity_value(value: str) -> str:
    return (
        Fernet(_derive_key(_secret_keys()[0], b"enterprise-iam:saml-session:v1"))
        .encrypt(value.encode("utf-8"))
        .decode("ascii")
    )


def _decrypt_identity_value(value: str) -> str:
    for key in _secret_keys():
        try:
            return (
                Fernet(_derive_key(key, b"enterprise-iam:saml-session:v1"))
                .decrypt(value.encode("ascii"))
                .decode("utf-8")
            )
        except (InvalidToken, UnicodeDecodeError, ValueError):
            continue
    raise SamlFlowError("stored_identity_unavailable")


def _relay_digest(value: str) -> str:
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"), value.encode("ascii"), hashlib.sha256
    ).hexdigest()


def _browser_digest(value: str) -> str:
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"), value.encode("ascii"), hashlib.sha256
    ).hexdigest()


def correlation_cookie_name(relay_state: str) -> str:
    if not relay_state or len(relay_state) > MAX_RELAY_STATE_LENGTH:
        raise SamlFlowError("invalid_relay_state")
    if any(
        character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
        for character in relay_state
    ):
        raise SamlFlowError("invalid_relay_state")
    return f"{CORRELATION_COOKIE_PREFIX}{relay_state}"


def safe_return_path(value: str | None) -> str:
    if not value:
        return "/"
    parsed = urlsplit(value)
    if (
        len(value) > 512
        or not value.startswith("/")
        or value.startswith("//")
        or parsed.scheme
        or parsed.netloc
        or "\\" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise ApiValidationError({"next": "Return path must be a local absolute path."})
    return value


def _active_connection(connection_id: str) -> SamlConnection:
    try:
        connection = SamlConnection.objects.select_related("organization").get(pk=connection_id)
    except SamlConnection.DoesNotExist as exc:
        raise SamlFlowError("connection_unavailable") from exc
    if connection.status != SamlConnection.Status.ACTIVE or not connection.organization.is_active:
        raise SamlFlowError("connection_unavailable")
    try:
        validate_connection_endpoints(connection)
    except ValueError as exc:
        raise SamlFlowError("connection_unavailable") from exc
    policy = AuthenticationPolicy.objects.filter(organization=connection.organization).first()
    if policy and policy.mfa_required:
        raise SamlFlowError("mfa_policy_not_supported")
    return connection


def start_login(connection_id: str, return_path: str | None = None) -> SamlRedirect:
    connection = _active_connection(connection_id)
    state = secrets.token_urlsafe(32)
    browser_binding = secrets.token_urlsafe(32)
    auth = new_auth(connection, configured_request_data(connection))
    redirect_url = auth.login(return_to=state)
    request_id = auth.get_last_request_id()
    if not request_id or not redirect_url:
        raise SamlFlowError("request_generation_failed")
    try:
        SamlProtocolRequest.objects.create(
            connection=connection,
            kind=SamlProtocolRequest.Kind.LOGIN,
            request_id=request_id,
            relay_state_digest=_relay_digest(state),
            browser_binding_digest=_browser_digest(browser_binding),
            expires_at=timezone.now() + timedelta(seconds=settings.SAML_REQUEST_TTL_SECONDS),
            return_path=safe_return_path(return_path),
        )
    except IntegrityError as exc:
        raise SamlFlowError("request_correlation_failed") from exc
    return SamlRedirect(redirect_url, state, browser_binding)


def _find_identity_binding(
    connection: SamlConnection, name_id_format: str, name_id: str
) -> SamlIdentityBinding:
    digests = [
        _subject_digest(str(connection.pk), name_id_format, name_id, key) for key in _secret_keys()
    ]
    try:
        binding = SamlIdentityBinding.objects.select_related(
            "membership__user", "membership__organization", "connection__organization"
        ).get(
            connection=connection,
            name_id_format=name_id_format,
            subject_digest__in=digests,
            active=True,
        )
    except SamlIdentityBinding.DoesNotExist as exc:
        raise SamlFlowError("identity_not_prebound") from exc
    membership = binding.membership
    user = membership.user
    if (
        membership.organization_id != connection.organization_id
        or membership.status != OrganizationMembership.Status.ACTIVE
        or not membership.organization.is_active
        or not user.is_active
        or user.lifecycle_status != User.LifecycleStatus.ACTIVE
        or user.is_superuser
    ):
        raise SamlFlowError("identity_inactive")
    policy = AuthenticationPolicy.objects.filter(organization=membership.organization).first()
    if policy and policy.require_verified_email and not user.email_verified:
        raise SamlFlowError("email_verification_required")
    if policy and policy.mfa_required:
        raise SamlFlowError("mfa_policy_not_supported")
    return binding


def _extract_profile_updates(connection: SamlConnection, attributes: object) -> dict[str, str]:
    if not isinstance(attributes, dict):
        raise SamlFlowError("invalid_attribute_statement")
    updates: dict[str, str] = {}
    for source, target in connection.attribute_mapping.items():
        values = attributes.get(source)
        if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], str):
            continue
        value = values[0].strip()
        if len(value) <= 150 and target in {"first_name", "last_name"}:
            updates[target] = value
    return updates


def _consume_request(
    *, connection: SamlConnection, kind: str, relay_state: str, browser_binding: str
) -> SamlProtocolRequest:
    if len(relay_state) > MAX_RELAY_STATE_LENGTH:
        raise SamlFlowError("invalid_relay_state")
    correlation_cookie_name(relay_state)
    if not browser_binding or len(browser_binding) != 43 or not browser_binding.isascii():
        raise SamlFlowError("invalid_browser_binding")
    try:
        row = SamlProtocolRequest.objects.select_for_update().get(
            connection=connection,
            kind=kind,
            relay_state_digest=_relay_digest(relay_state),
            browser_binding_digest=_browser_digest(browser_binding),
            consumed_at__isnull=True,
            expires_at__gt=timezone.now(),
        )
    except SamlProtocolRequest.DoesNotExist as exc:
        raise SamlFlowError("request_correlation_failed") from exc
    if not hmac.compare_digest(row.browser_binding_digest, _browser_digest(browser_binding)):
        raise SamlFlowError("invalid_browser_binding")
    return row


def _record_replay_markers(connection: SamlConnection, identifiers: list[str | None]) -> None:
    expiry = timezone.now() + timedelta(seconds=settings.SAML_MAX_ASSERTION_AGE_SECONDS + 120)
    for identifier in {item for item in identifiers if item}:
        try:
            with transaction.atomic():
                SamlReplayMarker.objects.create(
                    identifier_digest=digest_identifier(identifier),
                    connection=connection,
                    expires_at=expiry,
                )
        except IntegrityError as exc:
            raise SamlFlowError("replayed_message") from exc


def _safe_failure(connection: SamlConnection | None, reason: str) -> None:
    logger.warning(
        "SAML protocol operation rejected",
        extra={
            "saml_failure_category": reason,
            "saml_connection_id": str(connection.pk) if connection else "",
        },
    )
    record_event(
        event_type="authentication.saml.failed",
        resource_type="saml_connection",
        resource_id=str(connection.pk) if connection else "",
        organization_id=connection.organization_id if connection else None,
        metadata={"category": reason},
    )


def consume_login_response(
    request: HttpRequest,
    connection_id: str,
    *,
    relay_state: str,
    saml_response: str,
) -> str:
    connection: SamlConnection | None = None
    try:
        with transaction.atomic():
            connection = _active_connection(connection_id)
            browser_binding = request.COOKIES.get(correlation_cookie_name(relay_state), "")
            protocol_request = _consume_request(
                connection=connection,
                kind=SamlProtocolRequest.Kind.LOGIN,
                relay_state=relay_state,
                browser_binding=browser_binding,
            )
            validate_inbound_message(saml_response)
            auth = new_auth(
                connection,
                configured_request_data(
                    connection, post_data={"SAMLResponse": saml_response, "RelayState": relay_state}
                ),
            )
            auth.process_response(request_id=protocol_request.request_id)
            if auth.get_errors():
                raise SamlFlowError("invalid_response")
            if not auth.is_authenticated():
                raise SamlFlowError("authentication_not_established")
            validate_response_profile(auth, connection, protocol_request.request_id)
            if auth.get_last_response_in_response_to() != protocol_request.request_id:
                raise SamlFlowError("invalid_in_response_to")
            response_id = auth.get_last_message_id()
            assertion_id = auth.get_last_assertion_id()
            if not response_id or not assertion_id:
                raise SamlFlowError("missing_message_identifier")
            name_id = auth.get_nameid()
            name_id_format = auth.get_nameid_format()
            if not name_id or name_id_format != connection.name_id_format:
                raise SamlFlowError("invalid_subject")
            binding = _find_identity_binding(connection, name_id_format, name_id)
            user = binding.membership.user
            profile_updates = _extract_profile_updates(connection, auth.get_attributes())
            if profile_updates:
                for field, value in profile_updates.items():
                    setattr(user, field, value)
                user.save(update_fields=[*profile_updates, "updated_at"])
            _record_replay_markers(
                connection,
                [response_id, assertion_id],
            )
            protocol_request.consumed_at = timezone.now()
            protocol_request.save(update_fields=["consumed_at", "updated_at"])
            policy = AuthenticationPolicy.objects.filter(
                organization=connection.organization
            ).first()
            session_expiry = (policy.session_timeout_minutes * 60) if policy else 3600
            remote_expiry = auth.get_session_expiration()
            if remote_expiry:
                session_expiry = min(
                    session_expiry, max(1, int(remote_expiry - timezone.now().timestamp()))
                )
            record_event(
                event_type="authentication.saml.succeeded",
                resource_type="user",
                resource_id=str(user.pk),
                actor=user,
                organization_id=connection.organization_id,
                metadata={"connection_id": str(connection.pk)},
            )
        login(request, user, backend="django.contrib.auth.backends.ModelBackend")
        request.session["iam_authenticated_at"] = timezone.now().timestamp()
        request.session["iam_saml_connection_id"] = str(connection.pk)
        request.session["iam_saml_membership_id"] = str(binding.membership_id)
        request.session["iam_saml_organization_id"] = str(connection.organization_id)
        request.session["iam_saml_binding_id"] = str(binding.pk)
        request.session["iam_saml_name_id"] = _encrypt_identity_value(name_id)
        request.session["iam_saml_name_id_format"] = name_id_format
        request.session["iam_saml_session_index"] = _encrypt_identity_value(
            auth.get_session_index() or ""
        )
        request.session.set_expiry(session_expiry)
        return protocol_request.return_path
    except (SamlFlowError, ValueError, ValidationError, IntegrityError) as exc:
        category = str(exc) if isinstance(exc, SamlFlowError) else "invalid_response"
        _safe_failure(connection, category)
        raise SamlFlowError("authentication_failed") from exc
    except Exception as exc:
        _safe_failure(connection, "processing_error")
        raise SamlFlowError("authentication_failed") from exc


def start_logout(request: HttpRequest, return_path: str | None = None) -> SamlRedirect | None:
    if not isinstance(request.user, User):
        logout(request)
        return None
    connection_id = request.session.get("iam_saml_connection_id")
    binding_id = request.session.get("iam_saml_binding_id")
    if not connection_id or not binding_id:
        logout(request)
        return None
    try:
        connection = _active_connection(connection_id)
    except SamlFlowError:
        logout(request)
        return None
    next_path = safe_return_path(return_path)
    if not connection.idp_slo_url:
        user = request.user
        logout(request)
        record_event(
            event_type="authentication.saml.local_logout",
            resource_type="user",
            resource_id=str(user.pk),
            actor=user,
            organization_id=connection.organization_id,
            metadata={"connection_id": str(connection.pk), "remote_slo": False},
        )
        return SamlRedirect(next_path, "", "")
    try:
        binding = SamlIdentityBinding.objects.select_related("membership__user").get(
            pk=binding_id,
            connection=connection,
            membership__user=request.user,
            active=True,
            membership__status=OrganizationMembership.Status.ACTIVE,
        )
        name_id = _decrypt_identity_value(binding.encrypted_name_id)
        session_index = _decrypt_identity_value(request.session.get("iam_saml_session_index", ""))
        state = secrets.token_urlsafe(32)
        browser_binding = secrets.token_urlsafe(32)
        auth = new_auth(connection, configured_request_data(connection))
        redirect_url = auth.logout(
            return_to=state,
            name_id=name_id,
            session_index=session_index or None,
            name_id_format=binding.name_id_format,
        )
        request_id = auth.get_last_request_id()
        if not request_id or not redirect_url:
            raise SamlFlowError("logout_request_generation_failed")
        SamlProtocolRequest.objects.create(
            connection=connection,
            kind=SamlProtocolRequest.Kind.LOGOUT,
            request_id=request_id,
            relay_state_digest=_relay_digest(state),
            browser_binding_digest=_browser_digest(browser_binding),
            expires_at=timezone.now() + timedelta(seconds=settings.SAML_REQUEST_TTL_SECONDS),
            return_path=next_path,
        )
        logout(request)
        record_event(
            event_type="authentication.saml.logout_initiated",
            resource_type="user",
            resource_id=str(binding.membership.user_id),
            actor=binding.membership.user,
            organization_id=connection.organization_id,
            metadata={"connection_id": str(connection.pk)},
        )
        return SamlRedirect(redirect_url, state, browser_binding)
    except (SamlFlowError, ValueError, ValidationError, IntegrityError) as exc:
        logout(request)
        _safe_failure(connection, "logout_failed")
        raise SamlFlowError("logout_failed") from exc
    except Exception as exc:
        logout(request)
        _safe_failure(connection, "logout_failed")
        raise SamlFlowError("logout_failed") from exc


def consume_logout_response(request: HttpRequest, connection_id: str, *, relay_state: str) -> str:
    connection: SamlConnection | None = None
    try:
        with transaction.atomic():
            connection = _active_connection(connection_id)
            browser_binding = request.COOKIES.get(correlation_cookie_name(relay_state), "")
            protocol_request = _consume_request(
                connection=connection,
                kind=SamlProtocolRequest.Kind.LOGOUT,
                relay_state=relay_state,
                browser_binding=browser_binding,
            )
            if request.GET.get(
                "SigAlg"
            ) not in APPROVED_SIGNATURE_ALGORITHMS or not request.GET.get("Signature"):
                raise SamlFlowError("invalid_signature_algorithm")
            validate_inbound_message(request.GET.get("SAMLResponse", ""), redirect_binding=True)
            auth = new_auth(
                connection,
                configured_request_data(
                    connection,
                    get_data={
                        name: request.GET.get(name, "")
                        for name in ("SAMLResponse", "RelayState", "Signature", "SigAlg")
                    },
                    logout_response=True,
                    query_string=request.META.get("QUERY_STRING", ""),
                ),
            )
            auth.process_slo(keep_local_session=True, request_id=protocol_request.request_id)
            if auth.get_errors():
                raise SamlFlowError("invalid_logout_response")
            validate_logout_response_profile(auth, connection, protocol_request.request_id)
            if not auth.get_last_message_id():
                raise SamlFlowError("missing_message_identifier")
            protocol_request.consumed_at = timezone.now()
            protocol_request.save(update_fields=["consumed_at", "updated_at"])
            _record_replay_markers(connection, [auth.get_last_message_id()])
            record_event(
                event_type="authentication.saml.logout_completed",
                resource_type="saml_connection",
                resource_id=str(connection.pk),
                organization_id=connection.organization_id,
                metadata={"connection_id": str(connection.pk)},
            )
            return protocol_request.return_path
    except (SamlFlowError, ValueError, ValidationError, IntegrityError) as exc:
        _safe_failure(connection, "logout_response_rejected")
        raise SamlFlowError("logout_failed") from exc
    except Exception as exc:
        _safe_failure(connection, "logout_processing_error")
        raise SamlFlowError("logout_failed") from exc


def create_identity_binding(
    *,
    connection: SamlConnection,
    membership: OrganizationMembership,
    name_id: str,
    name_id_format: str,
    actor: User,
) -> SamlIdentityBinding:
    if membership.organization_id != connection.organization_id:
        raise PermissionDenied("Membership must belong to this SAML connection's organization.")
    if not name_id or len(name_id) > 512 or name_id_format != connection.name_id_format:
        raise ApiValidationError(
            {"name_id": "NameID does not match the connection's configured format."}
        )
    digest = _subject_digest(str(connection.pk), name_id_format, name_id, settings.SECRET_KEY)
    binding = SamlIdentityBinding(
        connection=connection,
        membership=membership,
        name_id_format=name_id_format,
        subject_digest=digest,
        encrypted_name_id=_encrypt_identity_value(name_id),
    )
    binding.full_clean()
    binding.save()
    record_event(
        event_type="saml.identity_binding.created",
        resource_type="saml_identity_binding",
        resource_id=str(binding.pk),
        actor=actor,
        organization_id=connection.organization_id,
        metadata={"connection_id": str(connection.pk), "membership_id": str(membership.pk)},
    )
    return binding
