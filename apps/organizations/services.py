import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError

from apps.audit.services import record_event
from apps.authorization.models import Permission, Role, RoleAssignment
from apps.authorization.services import (
    LEGACY_ROLE_CODES,
    membership_role_codes,
    require_grantable,
    require_manageable_member,
    require_permission,
)
from apps.organizations.models import (
    AuthenticationPolicy,
    Organization,
    OrganizationDomain,
    OrganizationInvitation,
    OrganizationMembership,
)
from apps.users.models import User


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@transaction.atomic
def create_organization(*, actor: User, values: dict[str, object]) -> Organization:
    if not User.objects.filter(pk=actor.pk, is_active=True, lifecycle_status="active").exists():
        raise PermissionDenied("An active account is required.")
    organization = Organization.objects.create(**values)
    AuthenticationPolicy.objects.create(organization=organization)
    membership = OrganizationMembership.objects.create(
        organization=organization,
        user=actor,
        status=OrganizationMembership.Status.ACTIVE,
        role=OrganizationMembership.Role.OWNER,
        joined_at=timezone.now(),
    )
    owner_role = Role.objects.get(code="org_owner", scope=Role.Scope.ORGANIZATION)
    RoleAssignment.objects.create(
        user=actor,
        role=owner_role,
        organization=organization,
        membership=membership,
        assigned_by=actor,
    )
    record_event(
        event_type="organization.created",
        resource_type="organization",
        resource_id=str(organization.pk),
        actor=actor,
        organization_id=organization.pk,
    )
    return organization


@transaction.atomic
def create_invitation(
    *, actor: User, organization: Organization, email: str, role_code: str
) -> OrganizationInvitation:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    require_permission(actor, "members.invite", organization)
    try:
        role = OrganizationMembership.Role(role_code)
    except ValueError as exc:
        raise ValidationError({"role": "Unsupported organization role."}) from exc
    require_grantable(actor, membership_role_codes(role), organization)

    normalized_email = email.strip().lower()
    old_invitations = OrganizationInvitation.objects.select_for_update().filter(
        organization=organization,
        email__iexact=normalized_email,
        status=OrganizationInvitation.Status.PENDING,
    )
    old_invitations.update(status=OrganizationInvitation.Status.REVOKED)
    token = secrets.token_urlsafe(32)
    try:
        invitation = OrganizationInvitation.objects.create(
            organization=organization,
            email=normalized_email,
            role=role,
            token_digest=_digest(token),
            expires_at=timezone.now() + timedelta(days=7),
            invited_by=actor,
        )
    except IntegrityError as exc:
        raise ValidationError("Invitation could not be created.") from exc

    record_event(
        event_type="organization.invitation.created",
        resource_type="invitation",
        resource_id=str(invitation.pk),
        actor=actor,
        organization_id=organization.pk,
        metadata={"role": role, "status": invitation.status},
    )
    transaction.on_commit(
        lambda: send_mail(
            subject=f"Invitation to {organization.name}",
            message=f"Use this one-time invitation token to join {organization.name}: {token}",
            from_email=getattr(settings, "DEFAULT_FROM_EMAIL", "no-reply@example.test"),
            recipient_list=[normalized_email],
            fail_silently=False,
        )
    )
    return invitation


@transaction.atomic
def accept_invitation(*, user: User, token: str) -> OrganizationMembership:
    try:
        invitation = OrganizationInvitation.objects.get(token_digest=_digest(token))
    except OrganizationInvitation.DoesNotExist as exc:
        raise NotFound("Invitation not found.") from exc
    return redeem_invitation(user=user, invitation=invitation)


@transaction.atomic
def redeem_invitation(*, user: User, invitation: OrganizationInvitation) -> OrganizationMembership:
    organization = Organization.objects.select_for_update().get(pk=invitation.organization_id)
    invitation = OrganizationInvitation.objects.select_for_update().get(pk=invitation.pk)
    user = User.objects.get(pk=user.pk)
    if not user.is_active or user.lifecycle_status != "active" or not user.email_verified:
        raise PermissionDenied("An active account with a verified email is required.")
    if invitation.status != OrganizationInvitation.Status.PENDING:
        raise NotFound("Invitation is no longer available.")
    if invitation.is_expired:
        raise NotFound("Invitation is no longer available.")
    if user.email.strip().casefold() != invitation.email.casefold():
        raise PermissionDenied("The verified account email does not match the invitation.")
    if User.objects.filter(email__iexact=invitation.email).exclude(pk=user.pk).exists():
        raise PermissionDenied("Ambiguous email ownership requires administrative review.")
    if not organization.is_active:
        raise NotFound("Invitation not found.")
    if invitation.invited_by is None:
        raise PermissionDenied("The inviter is no longer authorized.")
    require_permission(invitation.invited_by, "members.invite", organization)
    require_grantable(invitation.invited_by, membership_role_codes(invitation.role), organization)

    membership, created = OrganizationMembership.objects.select_for_update().get_or_create(
        organization=invitation.organization,
        user=user,
        defaults={
            "status": OrganizationMembership.Status.ACTIVE,
            "role": invitation.role,
            "joined_at": timezone.now(),
        },
    )
    if not created:
        if membership.status != OrganizationMembership.Status.INVITED:
            raise ValidationError("This account already has an organization membership.")
        membership.status = OrganizationMembership.Status.ACTIVE
        membership.role = invitation.role
        membership.joined_at = timezone.now()
        membership.save(update_fields=["status", "role", "joined_at", "updated_at"])
    role = Role.objects.get(code=LEGACY_ROLE_CODES[invitation.role], scope=Role.Scope.ORGANIZATION)
    RoleAssignment.objects.get_or_create(
        user=user,
        role=role,
        organization=invitation.organization,
        membership=membership,
        defaults={"assigned_by": invitation.invited_by},
    )
    invitation.status = OrganizationInvitation.Status.ACCEPTED
    invitation.accepted_by = user
    invitation.accepted_at = timezone.now()
    invitation.save(update_fields=["status", "accepted_by", "accepted_at", "updated_at"])
    record_event(
        event_type="organization.invitation.accepted",
        resource_type="membership",
        resource_id=str(membership.pk),
        actor=user,
        organization_id=invitation.organization_id,
        metadata={"role": membership.role},
    )
    return membership


@transaction.atomic
def change_membership(
    *,
    actor: User,
    organization: Organization,
    membership_id: str,
    status: str | None = None,
    role_code: str | None = None,
    permission_codes: list[str] | None = None,
) -> OrganizationMembership:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    membership = (
        OrganizationMembership.objects.select_for_update()
        .filter(pk=membership_id, organization=organization)
        .first()
    )
    if membership is None:
        raise NotFound("Membership not found.")
    require_manageable_member(actor, membership, organization)
    if role_code is not None:
        require_permission(actor, "roles.assign", organization)
        try:
            new_role = OrganizationMembership.Role(role_code)
        except ValueError as exc:
            raise ValidationError({"role": "Unsupported organization role."}) from exc
        require_grantable(actor, membership_role_codes(new_role), organization)
        if (
            membership.role == OrganizationMembership.Role.OWNER
            and membership.status == OrganizationMembership.Status.ACTIVE
            and new_role != OrganizationMembership.Role.OWNER
        ):
            remaining_owners = (
                OrganizationMembership.objects.filter(
                    organization=organization,
                    role=OrganizationMembership.Role.OWNER,
                    status=OrganizationMembership.Status.ACTIVE,
                )
                .exclude(pk=membership.pk)
                .count()
            )
            if remaining_owners == 0:
                raise ValidationError("An organization must retain at least one active owner.")
        membership.role = new_role
        membership.save(update_fields=["role", "updated_at"])
        RoleAssignment.objects.filter(membership=membership).delete()
        role = Role.objects.get(code=LEGACY_ROLE_CODES[new_role], scope=Role.Scope.ORGANIZATION)
        RoleAssignment.objects.create(
            user=membership.user,
            role=role,
            organization=organization,
            membership=membership,
            assigned_by=actor,
        )
    if permission_codes is not None:
        require_permission(actor, "roles.assign", organization)
        requested = sorted(set(permission_codes))
        permissions = list(
            Permission.objects.filter(
                code__in=requested, scope=Permission.Scope.ORGANIZATION
            ).values_list("code", flat=True)
        )
        if len(permissions) != len(requested):
            raise ValidationError({"permissions": "Unknown or non-organization permission code."})
        require_grantable(actor, set(requested), organization)
        membership.permissions = requested
        membership.save(update_fields=["permissions", "updated_at"])
    if status is not None:
        require_permission(actor, "members.manage", organization)
        if status not in OrganizationMembership.Status.values:
            raise ValidationError({"status": "Unsupported membership status."})
        if membership.role == OrganizationMembership.Role.OWNER and status != "active":
            remaining_owners = (
                OrganizationMembership.objects.filter(
                    organization=organization,
                    role=OrganizationMembership.Role.OWNER,
                    status=OrganizationMembership.Status.ACTIVE,
                )
                .exclude(pk=membership.pk)
                .count()
            )
            if remaining_owners == 0:
                raise ValidationError("An organization must retain at least one active owner.")
        membership.status = status
        membership.deactivated_at = timezone.now() if status == "deactivated" else None
        membership.save(update_fields=["status", "deactivated_at", "updated_at"])

    record_event(
        event_type="organization.membership.updated",
        resource_type="membership",
        resource_id=str(membership.pk),
        actor=actor,
        organization_id=organization.pk,
        metadata={"role": membership.role, "status": membership.status},
    )
    return membership


@transaction.atomic
def set_organization_status(
    *, actor: User, organization: Organization, status: str
) -> Organization:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    if status not in Organization.Status.values:
        raise ValidationError({"status": "Unsupported organization status."})
    if status == Organization.Status.DEACTIVATED:
        require_permission(actor, "org.deactivate", organization)
    elif status != Organization.Status.ACTIVE:
        require_permission(actor, "org.update", organization)
    elif organization.status != Organization.Status.ACTIVE:
        raise PermissionDenied("Only a platform administrator can reactivate an organization.")
    organization.status = status
    organization.save(update_fields=["status", "updated_at"])
    record_event(
        event_type="organization.status.changed",
        resource_type="organization",
        resource_id=str(organization.pk),
        actor=actor,
        organization_id=organization.pk,
        metadata={"status": status},
    )
    return organization


@transaction.atomic
def create_domain(
    *, actor: User, organization: Organization, domain: str, registration_enabled: bool = False
) -> OrganizationDomain:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    require_permission(actor, "org.domains.manage", organization)
    try:
        record = OrganizationDomain.objects.create(
            organization=organization,
            domain=domain,
            registration_enabled=registration_enabled,
        )
    except IntegrityError as exc:
        raise ValidationError({"domain": "This domain is already registered."}) from exc
    record_event(
        event_type="organization.domain.created",
        resource_type="organization_domain",
        resource_id=str(record.pk),
        actor=actor,
        organization_id=organization.pk,
        metadata={"registration_enabled": record.registration_enabled},
    )
    return record
