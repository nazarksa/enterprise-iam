from __future__ import annotations

from typing import Literal, cast
from urllib.parse import urlsplit
from uuid import uuid4

from django.conf import settings
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect, JsonResponse, QueryDict
from django.http.response import HttpResponseBase
from django.shortcuts import get_object_or_404
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt, csrf_protect
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.exceptions import NotAuthenticated, NotFound, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.administration.throttles import IdentityActionThrottle
from apps.audit.services import record_event
from apps.authorization.permissions import IsActiveUser
from apps.organizations.models import Organization, OrganizationMembership
from apps.saml.administration import (
    CanManageSaml,
    default_endpoints,
    locked_connection,
    require_bindable_member,
    tenant_mutation,
    validate_connection,
)
from apps.saml.models import (
    SamlConnection,
    SamlSigningCertificate,
    SamlTrustedCertificate,
)
from apps.saml.serializers import (
    SamlConnectionSerializer,
    SamlIdentityBindingCreateSerializer,
    SamlIdentityBindingDeactivationSerializer,
    SamlIdentityBindingSerializer,
    SamlSigningCertificateInputSerializer,
    SamlSigningCertificateRetirementSerializer,
    SamlSigningCertificateSerializer,
    SamlTrustedCertificateInputSerializer,
    SamlTrustedCertificateRetirementSerializer,
    SamlTrustedCertificateSerializer,
)
from apps.saml.services import (
    SamlFlowError,
    SamlRedirect,
    consume_login_response,
    consume_logout_response,
    correlation_cookie_name,
    create_identity_binding,
    start_login,
    start_logout,
)
from apps.saml.toolkit import (
    build_settings,
    certificate_fingerprint,
    validate_connection_endpoints,
    validate_settings,
)
from apps.users.models import User


def _connection(connection_id: str) -> SamlConnection:
    try:
        return SamlConnection.objects.select_related("organization").get(pk=connection_id)
    except SamlConnection.DoesNotExist as exc:
        raise NotFound("SAML connection not found.") from exc


def _redirect_for_flow(flow: SamlRedirect, *, status_code: int = 302) -> HttpResponseRedirect:
    response = HttpResponseRedirect(flow.url, status=status_code)
    response["Cache-Control"] = "no-store"
    if flow.relay_state and flow.browser_binding:
        response.set_cookie(
            correlation_cookie_name(flow.relay_state),
            flow.browser_binding,
            max_age=settings.SAML_REQUEST_TTL_SECONDS,
            httponly=True,
            secure=settings.SAML_CORRELATION_COOKIE_SECURE,
            samesite=cast(
                Literal["Lax", "Strict", "None"], settings.SAML_CORRELATION_COOKIE_SAMESITE
            ),
            path="/saml/",
        )
    return response


def _clear_correlation_cookie(response: HttpResponse, relay_state: str) -> None:
    if relay_state:
        response.delete_cookie(
            correlation_cookie_name(relay_state),
            path="/saml/",
            samesite=cast(
                Literal["Lax", "Strict", "None"], settings.SAML_CORRELATION_COOKIE_SAMESITE
            ),
        )


def _protocol_error() -> JsonResponse:
    response = JsonResponse({"detail": "SAML request could not be completed."}, status=400)
    response["Cache-Control"] = "no-store"
    return response


def _query(request: HttpRequest) -> QueryDict:
    if len(request.META.get("QUERY_STRING", "").encode("utf-8")) > settings.SAML_MAX_MESSAGE_BYTES:
        raise ValueError("Invalid query size.")
    values = request.GET
    if any(len(items) != 1 for _, items in values.lists()):
        raise ValueError("Duplicate parameters.")
    return values


def _form(request: HttpRequest) -> QueryDict:
    limit = settings.SAML_MAX_MESSAGE_BYTES
    length = request.META.get("CONTENT_LENGTH")
    if length and (not length.isdecimal() or int(length) > limit):
        raise ValueError("Invalid body size.")
    if request.content_type != "application/x-www-form-urlencoded":
        raise ValueError("Unsupported SAML binding.")
    # Never ask Django to parse an unbounded body, including with a missing length.
    body = request._body if hasattr(request, "_body") else request.read(limit + 1)
    if len(body) > limit:
        raise ValueError("Invalid body size.")
    values = QueryDict(body, encoding="utf-8")
    if any(len(items) != 1 for _, items in values.lists()):
        raise ValueError("Duplicate parameters.")
    return values


def _callback(request: HttpRequest, connection_id: str, field: str) -> None:
    connection = _connection(connection_id)
    validate_connection_endpoints(connection)
    registered = urlsplit(getattr(connection, field))
    actual = urlsplit(request.build_absolute_uri(request.path))
    if (actual.scheme, actual.netloc, actual.path) != (
        registered.scheme,
        registered.netloc,
        registered.path,
    ):
        raise ValueError("Callback endpoint mismatch.")


class SamlPublicView(View):
    def dispatch(self, request: HttpRequest, *args, **kwargs) -> HttpResponseBase:
        try:
            throttle = IdentityActionThrottle()
            if not throttle.allow_request(Request(request, authenticators=()), APIView()):
                response = JsonResponse({"detail": "Request rate exceeded."}, status=429)
                response["Cache-Control"] = "no-store"
                return response
        except Exception:
            return _protocol_error()
        return super().dispatch(request, *args, **kwargs)


class SamlMetadataView(View):
    http_method_names = ["get", "head"]

    def get(self, request: HttpRequest, connection_id: str) -> HttpResponse:
        try:
            connection = _connection(connection_id)
            validate_connection_endpoints(connection)
            validate_settings(connection)
            from onelogin.saml2.settings import OneLogin_Saml2_Settings

            settings_obj = OneLogin_Saml2_Settings(settings=build_settings(connection))
            metadata = settings_obj.get_sp_metadata()
            errors = settings_obj.validate_metadata(metadata)
            if errors:
                return _protocol_error()
            response = HttpResponse(metadata, content_type="application/samlmetadata+xml")
            response["Cache-Control"] = "no-store"
            return response
        except Exception:
            return _protocol_error()


class SamlLoginView(SamlPublicView):
    http_method_names = ["get", "head"]

    def get(self, request: HttpRequest, connection_id: str) -> HttpResponse:
        try:
            flow = start_login(connection_id, _query(request).get("next"))
            return _redirect_for_flow(flow)
        except Exception:
            return _protocol_error()


@method_decorator(csrf_exempt, name="dispatch")
class SamlAcsView(SamlPublicView):
    http_method_names = ["post", "options"]

    def post(self, request: HttpRequest, connection_id: str) -> HttpResponse:
        relay_state = ""
        try:
            if _query(request):
                raise ValueError("Unexpected callback query.")
            values = _form(request)
            relay_state = values.get("RelayState", "")
            saml_response = values.get("SAMLResponse", "")
            if not relay_state or not saml_response or "SAMLRequest" in values:
                raise ValueError("Missing or unsupported SAML message.")
            _callback(request, connection_id, "acs_url")
            return_path = consume_login_response(
                request,
                connection_id,
                relay_state=relay_state,
                saml_response=saml_response,
            )
            response: HttpResponse = HttpResponseRedirect(return_path)
            response["Cache-Control"] = "no-store"
            _clear_correlation_cookie(response, relay_state)
            return response
        except Exception:
            response = _protocol_error()
            try:
                _clear_correlation_cookie(response, relay_state)
            except SamlFlowError:
                pass
            return response


@method_decorator(csrf_protect, name="dispatch")
class SamlLogoutView(View):
    http_method_names = ["post"]

    def post(self, request: HttpRequest) -> HttpResponse:
        if not request.user.is_authenticated:
            return JsonResponse({"detail": "Authentication required."}, status=401)
        try:
            if _query(request):
                raise ValueError("Unexpected logout query.")
            flow = start_logout(request, _form(request).get("next"))
            if flow is None:
                return HttpResponseRedirect("/")
            if not flow.relay_state:
                return HttpResponseRedirect(flow.url)
            return _redirect_for_flow(flow)
        except Exception:
            return _protocol_error()


class SamlSlsView(SamlPublicView):
    http_method_names = ["get", "head"]

    def get(self, request: HttpRequest, connection_id: str) -> HttpResponse:
        relay_state = ""
        try:
            values = _query(request)
            relay_state = values.get("RelayState", "")
            if (
                "SAMLRequest" in values
                or not relay_state
                or not values.get("SAMLResponse")
                or not values.get("Signature")
                or not values.get("SigAlg")
            ):
                raise ValueError("Missing or unsupported SAML message.")
            _callback(request, connection_id, "slo_url")
            # Preserve the original query bytes for Redirect signature verification in services.
            return_path = consume_logout_response(request, connection_id, relay_state=relay_state)
            response: HttpResponse = HttpResponseRedirect(return_path)
            response["Cache-Control"] = "no-store"
            _clear_correlation_cookie(response, relay_state)
            return response
        except Exception:
            response = _protocol_error()
            try:
                _clear_correlation_cookie(response, relay_state)
            except SamlFlowError:
                pass
            return response


class SamlAdministrationView(APIView):
    permission_classes = [IsAuthenticated, IsActiveUser, CanManageSaml]
    organization: Organization

    def _actor(self, request: Request) -> User:
        actor = request.user
        if not isinstance(actor, User):
            raise NotAuthenticated()
        return actor

    def _get_connection(self, connection_id: str) -> SamlConnection:
        return get_object_or_404(SamlConnection, pk=connection_id, organization=self.organization)


class OrganizationSamlConnectionsView(SamlAdministrationView):
    @extend_schema(
        operation_id="saml_connections_list", responses=SamlConnectionSerializer(many=True)
    )
    def get(self, request: Request, organization_id: str) -> Response:
        connections = SamlConnection.objects.filter(organization=self.organization).order_by("name")
        return Response(SamlConnectionSerializer(connections, many=True).data)

    @extend_schema(
        operation_id="saml_connections_create",
        request=SamlConnectionSerializer,
        responses=SamlConnectionSerializer,
    )
    def post(self, request: Request, organization_id: str) -> Response:
        actor = self._actor(request)
        with tenant_mutation(actor, organization_id) as organization:
            serializer = SamlConnectionSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            values = dict(serializer.validated_data)
            if values.get("status", SamlConnection.Status.DRAFT) != SamlConnection.Status.DRAFT:
                raise ValidationError({"status": "Create a draft before activating a connection."})
            connection_id = uuid4()
            endpoints = default_endpoints(connection_id)
            values.setdefault("entity_id", endpoints["entity_id"])
            values["acs_url"] = endpoints["acs_url"]
            values["slo_url"] = endpoints["slo_url"]
            connection = SamlConnection(id=connection_id, organization=organization, **values)
            validate_connection(connection)
            connection.save()
            record_event(
                event_type="saml.connection.created",
                resource_type="saml_connection",
                resource_id=str(connection.pk),
                actor=actor,
                organization_id=organization.pk,
            )
        return Response(SamlConnectionSerializer(connection).data, status=status.HTTP_201_CREATED)


class OrganizationSamlConnectionDetailView(SamlAdministrationView):
    @extend_schema(operation_id="saml_connection_retrieve", responses=SamlConnectionSerializer)
    def get(self, request: Request, organization_id: str, connection_id: str) -> Response:
        return Response(SamlConnectionSerializer(self._get_connection(connection_id)).data)

    @extend_schema(
        operation_id="saml_connection_update",
        request=SamlConnectionSerializer,
        responses=SamlConnectionSerializer,
    )
    def patch(self, request: Request, organization_id: str, connection_id: str) -> Response:
        actor = self._actor(request)
        with tenant_mutation(actor, organization_id) as organization:
            connection = locked_connection(organization, connection_id)
            serializer = SamlConnectionSerializer(connection, data=request.data, partial=True)
            serializer.is_valid(raise_exception=True)
            immutable_fields = {
                "entity_id",
                "acs_url",
                "slo_url",
                "idp_entity_id",
                "name_id_format",
            }
            if connection.status == SamlConnection.Status.ACTIVE and any(
                field in immutable_fields and value != getattr(connection, field)
                for field, value in serializer.validated_data.items()
            ):
                raise ValidationError(
                    {"detail": "Deactivate the connection before changing identity settings."}
                )
            for field, value in serializer.validated_data.items():
                setattr(connection, field, value)
            validate_connection(connection)
            connection.save()
            record_event(
                event_type="saml.connection.updated",
                resource_type="saml_connection",
                resource_id=str(connection.pk),
                actor=actor,
                organization_id=organization.pk,
                metadata={"changed_fields": sorted(serializer.validated_data)},
            )
        return Response(SamlConnectionSerializer(connection).data)


class SamlTrustedCertificateCollectionView(SamlAdministrationView):
    @extend_schema(
        operation_id="saml_trusted_certificates_list",
        responses=SamlTrustedCertificateSerializer(many=True),
    )
    def get(self, request: Request, organization_id: str, connection_id: str) -> Response:
        connection = self._get_connection(connection_id)
        values = connection.trusted_certificates.order_by("created_at")
        return Response(SamlTrustedCertificateSerializer(values, many=True).data)

    @extend_schema(
        operation_id="saml_trusted_certificate_create",
        request=SamlTrustedCertificateInputSerializer,
        responses=SamlTrustedCertificateSerializer,
    )
    def post(self, request: Request, organization_id: str, connection_id: str) -> Response:
        actor = self._actor(request)
        with tenant_mutation(actor, organization_id) as organization:
            connection = locked_connection(organization, connection_id)
            serializer = SamlTrustedCertificateInputSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            certificate = SamlTrustedCertificate(
                connection=connection,
                fingerprint_sha256=certificate_fingerprint(
                    serializer.validated_data["certificate_pem"]
                ),
                **serializer.validated_data,
            )
            certificate.full_clean()
            certificate.save()
            validate_connection(connection)
            record_event(
                event_type="saml.trusted_certificate.added",
                resource_type="saml_trusted_certificate",
                resource_id=str(certificate.pk),
                actor=actor,
                organization_id=organization.pk,
                metadata={
                    "connection_id": str(connection.pk),
                    "fingerprint_sha256": certificate.fingerprint_sha256,
                },
            )
        return Response(SamlTrustedCertificateSerializer(certificate).data, status=201)


class SamlSigningCertificateCollectionView(SamlAdministrationView):
    @extend_schema(
        operation_id="saml_signing_certificates_list",
        responses=SamlSigningCertificateSerializer(many=True),
    )
    def get(self, request: Request, organization_id: str, connection_id: str) -> Response:
        connection = self._get_connection(connection_id)
        values = connection.signing_certificates.order_by("created_at")
        return Response(SamlSigningCertificateSerializer(values, many=True).data)

    @extend_schema(
        operation_id="saml_signing_certificate_rotate",
        request=SamlSigningCertificateInputSerializer,
        responses=SamlSigningCertificateSerializer,
    )
    def post(self, request: Request, organization_id: str, connection_id: str) -> Response:
        actor = self._actor(request)
        with tenant_mutation(actor, organization_id) as organization:
            connection = locked_connection(organization, connection_id)
            serializer = SamlSigningCertificateInputSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            if serializer.validated_data.get(
                "is_active_signing"
            ) and not serializer.validated_data.get("publish_in_metadata", True):
                raise ValidationError(
                    {"detail": "An active signing certificate must be published in metadata."}
                )
            fingerprint = certificate_fingerprint(serializer.validated_data["certificate_pem"])
            if serializer.validated_data.get("is_active_signing"):
                connection.signing_certificates.filter(is_active_signing=True).update(
                    is_active_signing=False
                )
            certificate = SamlSigningCertificate(
                connection=connection,
                fingerprint_sha256=fingerprint,
                **serializer.validated_data,
            )
            certificate.full_clean()
            certificate.save()
            if certificate.is_active_signing:
                validate_settings(connection)
            validate_connection(connection)
            record_event(
                event_type="saml.signing_certificate.rotated",
                resource_type="saml_signing_certificate",
                resource_id=str(certificate.pk),
                actor=actor,
                organization_id=organization.pk,
                metadata={
                    "connection_id": str(connection.pk),
                    "fingerprint_sha256": certificate.fingerprint_sha256,
                    "active": certificate.is_active_signing,
                },
            )
        return Response(SamlSigningCertificateSerializer(certificate).data, status=201)


class SamlIdentityBindingCollectionView(SamlAdministrationView):
    @extend_schema(
        operation_id="saml_identity_bindings_list",
        responses=SamlIdentityBindingSerializer(many=True),
    )
    def get(self, request: Request, organization_id: str, connection_id: str) -> Response:
        connection = self._get_connection(connection_id)
        values = connection.identity_bindings.select_related("membership__user").order_by(
            "created_at"
        )
        return Response(SamlIdentityBindingSerializer(values, many=True).data)

    @extend_schema(
        operation_id="saml_identity_binding_create",
        request=SamlIdentityBindingCreateSerializer,
        responses=SamlIdentityBindingSerializer,
    )
    def post(self, request: Request, organization_id: str, connection_id: str) -> Response:
        actor = self._actor(request)
        with tenant_mutation(actor, organization_id) as organization:
            connection = locked_connection(organization, connection_id)
            serializer = SamlIdentityBindingCreateSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            membership = get_object_or_404(
                OrganizationMembership.objects.select_for_update(),
                pk=serializer.validated_data["membership_id"],
                organization=organization,
            )
            require_bindable_member(actor, membership)
            binding = create_identity_binding(
                connection=connection,
                membership=membership,
                name_id=serializer.validated_data["name_id"],
                name_id_format=serializer.validated_data["name_id_format"],
                actor=actor,
            )
        return Response(SamlIdentityBindingSerializer(binding).data, status=201)


class SamlIdentityBindingDetailView(SamlAdministrationView):
    @extend_schema(
        operation_id="saml_identity_binding_retrieve", responses=SamlIdentityBindingSerializer
    )
    def get(
        self, request: Request, organization_id: str, connection_id: str, binding_id: str
    ) -> Response:
        connection = self._get_connection(connection_id)
        binding = get_object_or_404(
            connection.identity_bindings.select_related("membership"), pk=binding_id
        )
        return Response(SamlIdentityBindingSerializer(binding).data)

    @extend_schema(
        operation_id="saml_identity_binding_deactivate",
        request=SamlIdentityBindingDeactivationSerializer,
        responses=SamlIdentityBindingSerializer,
    )
    def patch(
        self, request: Request, organization_id: str, connection_id: str, binding_id: str
    ) -> Response:
        actor = self._actor(request)
        with tenant_mutation(actor, organization_id) as organization:
            connection = locked_connection(organization, connection_id)
            binding = get_object_or_404(
                connection.identity_bindings.select_for_update(), pk=binding_id
            )
            serializer = SamlIdentityBindingDeactivationSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            binding.active = False
            binding.save(update_fields=["active", "updated_at"])
            record_event(
                event_type="saml.identity_binding.deactivated",
                resource_type="saml_identity_binding",
                resource_id=str(binding.pk),
                actor=actor,
                organization_id=organization.pk,
                metadata={"active": False},
            )
        return Response(SamlIdentityBindingSerializer(binding).data)


class SamlTrustedCertificateDetailView(SamlAdministrationView):
    @extend_schema(
        operation_id="saml_trusted_certificate_retire",
        request=SamlTrustedCertificateRetirementSerializer,
        responses=SamlTrustedCertificateSerializer,
    )
    def patch(
        self, request: Request, organization_id: str, connection_id: str, certificate_id: str
    ) -> Response:
        actor = self._actor(request)
        with tenant_mutation(actor, organization_id) as organization:
            connection = locked_connection(organization, connection_id)
            certificate = get_object_or_404(
                connection.trusted_certificates.select_for_update(), pk=certificate_id
            )
            serializer = SamlTrustedCertificateRetirementSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            certificate.active = False
            certificate.save(update_fields=["active", "updated_at"])
            validate_connection(connection)
            record_event(
                event_type="saml.trusted_certificate.retired",
                resource_type="saml_trusted_certificate",
                resource_id=str(certificate.pk),
                actor=actor,
                organization_id=organization.pk,
                metadata={"connection_id": str(connection.pk)},
            )
        return Response(SamlTrustedCertificateSerializer(certificate).data)


class SamlSigningCertificateDetailView(SamlAdministrationView):
    @extend_schema(
        operation_id="saml_signing_certificate_retire",
        request=SamlSigningCertificateRetirementSerializer,
        responses=SamlSigningCertificateSerializer,
    )
    def patch(
        self, request: Request, organization_id: str, connection_id: str, certificate_id: str
    ) -> Response:
        actor = self._actor(request)
        with tenant_mutation(actor, organization_id) as organization:
            connection = locked_connection(organization, connection_id)
            certificate = get_object_or_404(
                connection.signing_certificates.select_for_update(), pk=certificate_id
            )
            serializer = SamlSigningCertificateRetirementSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            for field, value in serializer.validated_data.items():
                setattr(certificate, field, value)
            if certificate.is_active_signing and not certificate.publish_in_metadata:
                raise ValidationError(
                    {"detail": "The active signing certificate must remain published."}
                )
            certificate.save(update_fields=[*serializer.validated_data, "updated_at"])
            validate_connection(connection)
            record_event(
                event_type="saml.signing_certificate.retired",
                resource_type="saml_signing_certificate",
                resource_id=str(certificate.pk),
                actor=actor,
                organization_id=organization.pk,
                metadata={"connection_id": str(connection.pk)},
            )
        return Response(SamlSigningCertificateSerializer(certificate).data)
