import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError

from apps.audit.services import record_event
from apps.authorization.models import Role, RoleAssignment
from apps.authorization.services import require_permission, user_permission_codes
from apps.organizations.models import (
    AuthenticationPolicy,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
)
from apps.organizations.services import redeem_invitation

from .models import EmailVerificationChallenge, User


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@transaction.atomic
def register_user(
    *,
    organization_id: str,
    username: str,
    email: str,
    password: str,
    invitation_token: str = "",
) -> User | None:
    organization = (
        Organization.objects.select_for_update()
        .filter(pk=organization_id, status=Organization.Status.ACTIVE)
        .first()
    )
    if organization is None:
        raise NotFound("Organization not found.")
    normalized_email = email.strip().lower()
    invitation = None
    if invitation_token:
        invitation = (
            OrganizationInvitation.objects.select_for_update()
            .filter(
                organization=organization,
                token_digest=_digest(invitation_token),
                email__iexact=normalized_email,
                status=OrganizationInvitation.Status.PENDING,
                expires_at__gt=timezone.now(),
            )
            .first()
        )
        if invitation is None:
            raise ValidationError("Invitation is invalid or expired.")
    else:
        _require_registration_policy(organization, normalized_email)

    # Existing addresses are deliberately not linked to another account. Return a generic result.
    existing = User.objects.filter(email__iexact=normalized_email).first()
    if existing is not None:
        challenge = EmailVerificationChallenge.objects.filter(
            user=existing,
            organization=organization,
            purpose="registration",
            consumed_at__isnull=True,
        ).first()
        if (
            existing.username == username.strip()
            and existing.lifecycle_status == "pending_verification"
            and existing.check_password(password)
            and challenge is not None
        ):
            _issue_challenge(existing, organization=organization, invitation=invitation)
        return None
    user = User(username=username.strip(), email=normalized_email)
    try:
        validate_password(password, user=user)
    except DjangoValidationError as exc:
        raise ValidationError({"password": exc.messages}) from exc
    user.set_password(password)
    user.is_active = False
    user.lifecycle_status = User.LifecycleStatus.PENDING_VERIFICATION
    try:
        user.save()
    except IntegrityError as exc:
        raise ValidationError({"username": "This username is unavailable."}) from exc

    _issue_challenge(user, organization=organization, invitation=invitation)
    record_event(
        event_type="user.registration.started",
        resource_type="user",
        resource_id=str(user.pk),
        actor=user,
        organization_id=organization.pk,
        metadata={"status": user.lifecycle_status},
    )
    return user


def _require_registration_policy(organization: Organization, email: str) -> None:
    policy = AuthenticationPolicy.objects.filter(organization=organization).first()
    if policy is None or not policy.self_registration_enabled:
        raise PermissionDenied("Self-registration is not enabled for this organization.")
    if not organization.domains.filter(
        domain__iexact=email.rsplit("@", 1)[-1], registration_enabled=True
    ).exists():
        raise PermissionDenied("Email domain is not enabled for registration.")


def _issue_challenge(
    user: User,
    *,
    organization: Organization | None = None,
    invitation: OrganizationInvitation | None = None,
    purpose: str = "registration",
) -> None:
    EmailVerificationChallenge.objects.filter(user=user, consumed_at__isnull=True).update(
        consumed_at=timezone.now()
    )
    token = secrets.token_urlsafe(32)
    EmailVerificationChallenge.objects.create(
        user=user,
        organization=organization,
        email=user.email,
        purpose=purpose,
        invitation=invitation,
        token_digest=_digest(token),
        expires_at=timezone.now() + timedelta(hours=24),
    )
    transaction.on_commit(
        lambda: send_mail(
            subject="Verify your email address",
            message=f"Use this one-time verification token to verify your email: {token}",
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
            fail_silently=False,
        )
    )


@transaction.atomic
def request_email_verification(*, user: User) -> None:
    user = User.objects.select_for_update().get(pk=user.pk)
    if not user.is_active or not user.email or user.email_verified:
        raise ValidationError("This account cannot request email verification.")
    _issue_challenge(user, purpose="email")
    record_event(
        event_type="user.email.verification_requested",
        resource_type="user",
        resource_id=str(user.pk),
        actor=user,
    )


@transaction.atomic
def verify_email(*, token: str) -> User:
    try:
        challenge = EmailVerificationChallenge.objects.get(token_digest=_digest(token))
    except EmailVerificationChallenge.DoesNotExist as exc:
        raise NotFound("Verification token is invalid or expired.") from exc
    organization = (
        Organization.objects.select_for_update().get(pk=challenge.organization_id)
        if challenge.organization_id
        else None
    )
    user = User.objects.select_for_update().get(pk=challenge.user_id)
    challenge = EmailVerificationChallenge.objects.select_for_update().get(pk=challenge.pk)
    if (
        challenge.consumed_at is not None
        or challenge.expires_at <= timezone.now()
        or not challenge.email
        or user.email.casefold() != challenge.email.casefold()
    ):
        raise NotFound("Verification token is invalid or expired.")
    if challenge.purpose == "registration":
        if (
            organization is None
            or not organization.is_active
            or user.lifecycle_status != User.LifecycleStatus.PENDING_VERIFICATION
        ):
            raise NotFound("Verification token is invalid or expired.")
        if challenge.invitation_id is None:
            _require_registration_policy(organization, user.email)
    elif not user.is_active or user.lifecycle_status != "active":
        raise NotFound("Verification token is invalid or expired.")

    now = timezone.now()
    user.email_verified = True
    user.email_verified_at = now
    user.lifecycle_status = User.LifecycleStatus.ACTIVE
    user.is_active = True
    user.session_version += 1
    user.updated_at = now
    user.save(
        update_fields=[
            "email_verified",
            "email_verified_at",
            "lifecycle_status",
            "is_active",
            "session_version",
            "updated_at",
        ]
    )
    if challenge.purpose == "registration":
        assert organization is not None
        if challenge.invitation is not None:
            redeem_invitation(user=user, invitation=challenge.invitation)
        else:
            membership = OrganizationMembership.objects.create(
                user=user,
                organization=organization,
                status=OrganizationMembership.Status.ACTIVE,
                role=OrganizationMembership.Role.MEMBER,
                joined_at=now,
            )
            role = Role.objects.get(code="standard_user", scope=Role.Scope.ORGANIZATION)
            RoleAssignment.objects.create(
                user=user,
                role=role,
                organization=organization,
                membership=membership,
            )
    challenge.consumed_at = now
    challenge.save(update_fields=["consumed_at"])
    record_event(
        event_type="user.email.verified",
        resource_type="user",
        resource_id=str(user.pk),
        actor=user,
        organization_id=organization.pk if organization else None,
        metadata={"purpose": challenge.purpose},
    )
    return user


@transaction.atomic
def change_user_lifecycle(*, actor: User, user_id: str, status: str) -> User:
    require_permission(actor, "platform.users.manage")
    try:
        user = User.objects.select_for_update().get(pk=user_id)
    except User.DoesNotExist as exc:
        raise NotFound("User not found.") from exc
    actor_codes = user_permission_codes(actor)
    target_codes = user_permission_codes(user)
    if "*" not in actor_codes and (user.is_superuser or not target_codes.issubset(actor_codes)):
        raise PermissionDenied("You cannot manage an account with stronger platform privileges.")
    if user.pk == actor.pk and status != "active":
        raise ValidationError("Administrators cannot disable their own global account.")
    if status not in {
        User.LifecycleStatus.ACTIVE,
        User.LifecycleStatus.SUSPENDED,
        User.LifecycleStatus.DEACTIVATED,
    }:
        raise ValidationError({"status": "Unsupported user lifecycle status."})
    if (
        status == User.LifecycleStatus.ACTIVE
        and user.lifecycle_status == User.LifecycleStatus.PENDING_VERIFICATION
        and not user.email_verified
    ):
        raise ValidationError("Email verification is required before account activation.")
    user.lifecycle_status = status
    user.is_active = status == User.LifecycleStatus.ACTIVE
    user.session_version += 1
    user.updated_at = timezone.now()
    user.save(update_fields=["lifecycle_status", "is_active", "session_version", "updated_at"])
    record_event(
        event_type="user.lifecycle.changed",
        resource_type="user",
        resource_id=str(user.pk),
        actor=actor,
        metadata={"status": status},
    )
    return user


@transaction.atomic
def update_user_profile(*, user: User, first_name: str, last_name: str) -> User:
    user.updated_at = timezone.now()
    user.first_name = first_name.strip()
    user.last_name = last_name.strip()
    user.save(update_fields=["first_name", "last_name", "updated_at"])
    record_event(
        event_type="user.profile.updated",
        resource_type="user",
        resource_id=str(user.pk),
        actor=user,
        metadata={"profile_fields": ["first_name", "last_name"]},
    )
    return user
