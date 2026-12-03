from typing import Any

from django.db import transaction
from rest_framework.exceptions import NotFound, ValidationError

from apps.audit.services import record_event
from apps.authorization.models import Permission, Role, RoleAssignment
from apps.authorization.services import require_grantable, require_permission
from apps.integrations.models import IdentityProvider
from apps.organizations.models import (
    AuthenticationPolicy,
    Organization,
    OrganizationDomain,
    OrganizationInvitation,
)
from apps.users.models import User


@transaction.atomic
def save_tenant_record[
    TenantRecord: (Organization, OrganizationDomain, AuthenticationPolicy, IdentityProvider)
](
    *,
    actor: User,
    organization: Organization,
    instance: TenantRecord,
    values: dict[str, Any],
    permission_code: str,
    event_type: str,
) -> TenantRecord:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    require_permission(actor, permission_code, organization)
    if instance.pk and not instance._state.adding:
        instance = type(instance).objects.select_for_update().get(pk=instance.pk)
    if isinstance(instance, Organization):
        if instance.pk != organization.pk:
            raise NotFound()
        if "settings" in values:
            require_permission(actor, "org.settings.manage", organization)
    elif instance.organization_id != organization.pk:
        raise NotFound()
    if isinstance(instance, IdentityProvider) and values:
        instance.status = IdentityProvider.Status.DRAFT
        instance.last_validated_at = None
    for key, value in values.items():
        setattr(instance, key, value)
    instance.full_clean()
    instance.save()
    record_event(
        event_type=event_type,
        actor=actor,
        organization_id=organization.pk,
        resource_type=instance._meta.model_name or type(instance).__name__.lower(),
        resource_id=str(instance.pk),
        metadata={"fields": sorted(values)},
    )
    return instance


@transaction.atomic
def revoke_invitation(
    *, actor: User, organization: Organization, invitation_id: str
) -> OrganizationInvitation:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    require_permission(actor, "members.invite", organization)
    invitation = (
        OrganizationInvitation.objects.select_for_update()
        .filter(pk=invitation_id, organization=organization)
        .first()
    )
    if invitation is None:
        raise NotFound()
    if invitation.status == OrganizationInvitation.Status.ACCEPTED:
        raise ValidationError("An accepted invitation cannot be revoked; manage its membership.")
    invitation.status = OrganizationInvitation.Status.REVOKED
    invitation.save(update_fields=["status", "updated_at"])
    record_event(
        event_type="organization.invitation.revoked",
        actor=actor,
        organization_id=organization.pk,
        resource_type="invitation",
        resource_id=str(invitation.pk),
    )
    return invitation


@transaction.atomic
def save_role(
    *, actor: User, organization: Organization, values: dict[str, Any], role: Role | None = None
) -> Role:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    require_permission(actor, "roles.assign", organization)
    if role is not None:
        role = Role.objects.select_for_update().get(pk=role.pk)
        if role.organization_id != organization.pk or role.is_system:
            raise ValidationError("Built-in roles are read-only.")
        require_grantable(actor, set(role.permissions.values_list("code", flat=True)), organization)
        if "scope" in values and values["scope"] != role.scope and role.assignments.exists():
            raise ValidationError("Assigned roles cannot change scope.")
    else:
        role = Role(organization=organization)
    codes = values.pop("permissions", None)
    for key, value in values.items():
        setattr(role, key, value)
    if role.scope not in {Role.Scope.ORGANIZATION, Role.Scope.APPLICATION}:
        raise ValidationError("Tenant roles cannot grant platform privileges.")
    if codes is not None:
        allowed_scopes = (
            [Permission.Scope.APPLICATION]
            if role.scope == Role.Scope.APPLICATION
            else [Permission.Scope.ORGANIZATION, Permission.Scope.APPLICATION]
        )
        permissions = list(Permission.objects.filter(code__in=codes, scope__in=allowed_scopes))
        if len(permissions) != len(set(codes)):
            raise ValidationError({"permissions": "Unknown or out-of-scope permission code."})
        require_grantable(actor, set(codes), organization)
    role.full_clean()
    role.save()
    if codes is not None:
        role.permissions.set(permissions)
    record_event(
        event_type="authorization.role.updated",
        resource_type="role",
        resource_id=str(role.pk),
        actor=actor,
        organization_id=organization.pk,
        metadata={"permission_codes": sorted(codes) if codes is not None else []},
    )
    return role


@transaction.atomic
def delete_role(*, actor: User, organization: Organization, role: Role) -> None:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    require_permission(actor, "roles.assign", organization)
    role = Role.objects.select_for_update().get(pk=role.pk)
    if role.organization_id != organization.pk or role.is_system:
        raise ValidationError("Built-in roles are read-only.")
    require_grantable(actor, set(role.permissions.values_list("code", flat=True)), organization)
    if role.assignments.exists():
        raise ValidationError("Revoke assignments before deleting this role.")
    record_event(
        event_type="authorization.role.deleted",
        resource_type="role",
        resource_id=str(role.pk),
        actor=actor,
        organization_id=organization.pk,
    )
    role.delete()


@transaction.atomic
def revoke_role_assignment(
    *, actor: User, organization: Organization, assignment: RoleAssignment
) -> None:
    organization = Organization.objects.select_for_update().get(pk=organization.pk)
    require_permission(actor, "roles.assign", organization)
    assignment = RoleAssignment.objects.select_related("role").get(pk=assignment.pk)
    if assignment.organization_id != organization.pk:
        raise NotFound()
    if assignment.application_id is None and assignment.role.is_system:
        raise ValidationError("Use membership role management for built-in organization roles.")
    require_grantable(
        actor,
        set(assignment.role.permissions.values_list("code", flat=True)),
        organization,
        assignment.application,
    )
    record_event(
        event_type="authorization.role.revoked",
        actor=actor,
        organization_id=organization.pk,
        resource_type="role_assignment",
        resource_id=str(assignment.pk),
        metadata={"role": assignment.role.code},
    )
    assignment.delete()
