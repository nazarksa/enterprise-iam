from typing import Any
from uuid import UUID

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.db.models import Q, QuerySet
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError

from apps.integrations.models import Application
from apps.organizations.models import Organization, OrganizationMembership
from apps.users.models import User

from .models import Permission, Role, RoleAssignment

ROLE_PERMISSION_CODES: dict[str, tuple[str, ...]] = {
    "platform_super_admin": ("*",),
    "platform_admin": (
        "platform.organizations.read",
        "platform.organizations.manage",
        "platform.users.manage",
    ),
    "org_owner": (
        "org.read",
        "org.update",
        "org.deactivate",
        "org.domains.manage",
        "org.settings.manage",
        "org.authentication_policy.manage",
        "members.read",
        "members.invite",
        "members.manage",
        "users.read",
        "users.manage",
        "roles.read",
        "roles.assign",
        "permissions.read",
        "audit.read",
        "providers.read",
        "providers.manage",
        "applications.read",
        "applications.manage",
        "applications.access",
    ),
    "org_admin": (
        "org.read",
        "org.update",
        "org.domains.manage",
        "org.settings.manage",
        "org.authentication_policy.manage",
        "members.read",
        "members.invite",
        "members.manage",
        "users.read",
        "users.manage",
        "roles.read",
        "roles.assign",
        "permissions.read",
        "audit.read",
        "providers.read",
        "providers.manage",
        "applications.read",
        "applications.manage",
        "applications.access",
    ),
    "security_admin": (
        "org.read",
        "org.settings.manage",
        "org.authentication_policy.manage",
        "org.domains.manage",
        "members.read",
        "users.read",
        "roles.read",
        "permissions.read",
        "audit.read",
    ),
    "identity_admin": (
        "org.read",
        "members.read",
        "members.invite",
        "members.manage",
        "users.read",
        "users.manage",
        "roles.read",
        "permissions.read",
        "providers.read",
        "providers.manage",
    ),
    "application_admin": (
        "org.read",
        "applications.read",
        "applications.manage",
        "applications.access",
        "providers.read",
    ),
    "auditor": (
        "org.read",
        "members.read",
        "users.read",
        "roles.read",
        "permissions.read",
        "applications.read",
        "audit.read",
    ),
    "standard_user": ("org.read",),
    "application_operator": ("applications.access",),
}

LEGACY_ROLE_CODES: dict[str, str] = {
    OrganizationMembership.Role.OWNER: "org_owner",
    OrganizationMembership.Role.ADMIN: "org_admin",
    OrganizationMembership.Role.SECURITY_ADMIN: "security_admin",
    OrganizationMembership.Role.IDENTITY_ADMIN: "identity_admin",
    OrganizationMembership.Role.APPLICATION_ADMIN: "application_admin",
    OrganizationMembership.Role.AUDITOR: "auditor",
    OrganizationMembership.Role.MEMBER: "standard_user",
}


def membership_role_codes(role_code: str) -> set[str]:
    return set(
        Permission.objects.filter(
            roles__code=LEGACY_ROLE_CODES[role_code],
            roles__is_system=True,
            roles__organization__isnull=True,
            scope__in=[Permission.Scope.ORGANIZATION, Permission.Scope.APPLICATION],
        ).values_list("code", flat=True)
    )


def user_permission_codes(
    user: User, organization: Organization | None = None, application: Application | None = None
) -> set[str]:
    if not user.is_authenticated:
        return set()
    current = User.objects.filter(pk=user.pk).first()
    if current is None or not current.is_active or current.lifecycle_status != "active":
        return set()
    if application is not None and (
        organization is None or application.organization_id != organization.pk
    ):
        return set()
    if (
        organization is not None
        and not Organization.objects.filter(
            pk=organization.pk, status=Organization.Status.ACTIVE
        ).exists()
    ):
        return set()
    if current.is_superuser:
        return {"*"}

    assignments = RoleAssignment.objects.filter(user=user)
    platform_codes = set(
        assignments.filter(organization__isnull=True, role__scope=Role.Scope.PLATFORM).values_list(
            "role__permissions__code", flat=True
        )
    )
    if "*" in platform_codes:
        return {"*"}

    codes = {code for code in platform_codes if code}
    if organization is None:
        return codes
    membership = OrganizationMembership.objects.filter(
        organization=organization,
        user=user,
        status=OrganizationMembership.Status.ACTIVE,
    ).first()
    if membership is None or not organization.is_active:
        return codes

    codes.update(membership_role_codes(membership.role))
    codes.update(
        Permission.objects.filter(
            code__in=membership.permissions, scope=Permission.Scope.ORGANIZATION
        ).values_list("code", flat=True)
    )
    scoped = assignments.filter(organization=organization, membership=membership)
    if application is not None:
        scoped = scoped.filter(Q(application__isnull=True) | Q(application=application))
    else:
        scoped = scoped.filter(application__isnull=True)
    codes.update(scoped.values_list("role__permissions__code", flat=True))
    return codes


def has_permission(
    user: User,
    permission_code: str,
    organization: Organization | None = None,
    application: Application | None = None,
) -> bool:
    codes = user_permission_codes(user, organization, application)
    return "*" in codes or permission_code in codes


def require_permission(
    user: User,
    permission_code: str,
    organization: Organization | None = None,
    application: Application | None = None,
) -> None:
    if not has_permission(user, permission_code, organization, application):
        raise PermissionDenied("The requested operation is not permitted.")


def resolve_organization(user: User, organization_id: UUID | str) -> Organization:
    try:
        organization = Organization.objects.get(pk=organization_id)
    except (Organization.DoesNotExist, DjangoValidationError, ValueError, TypeError) as exc:
        raise NotFound("Organization not found.") from exc
    if not organization.is_active or not has_permission(user, "org.read", organization):
        raise NotFound("Organization not found.")
    return organization


def require_grantable(
    actor: User,
    requested: set[str],
    organization: Organization,
    application: Application | None = None,
) -> None:
    actor_codes = user_permission_codes(actor, organization, application)
    if "*" not in actor_codes and not requested.issubset(actor_codes):
        raise PermissionDenied("You cannot manage permissions you do not hold.")


def require_manageable_member(
    actor: User, membership: OrganizationMembership, organization: Organization
) -> None:
    target_codes = membership_role_codes(membership.role) | set(membership.permissions)
    target_codes.update(
        Permission.objects.filter(roles__assignments__membership=membership).values_list(
            "code", flat=True
        )
    )
    require_grantable(actor, target_codes, organization)


def scoped_memberships(
    user: User, organization: Organization, permission_code: str
) -> QuerySet[OrganizationMembership]:
    require_permission(user, permission_code, organization)
    return OrganizationMembership.objects.filter(organization=organization).select_related("user")


@transaction.atomic
def assign_role(
    *,
    actor: User,
    role: Role,
    membership: OrganizationMembership | None = None,
    application: Application | None = None,
) -> RoleAssignment:
    if role.scope == Role.Scope.PLATFORM:
        raise PermissionDenied("Use the separately authorized platform role service.")

    if membership is None:
        raise ValidationError("Organization membership is required for tenant roles.")
    organization = Organization.objects.select_for_update().get(pk=membership.organization_id)
    require_permission(actor, "roles.assign", organization)
    membership = OrganizationMembership.objects.select_for_update().get(
        pk=membership.pk, organization=organization
    )
    role = Role.objects.get(pk=role.pk)
    require_manageable_member(actor, membership, organization)
    if membership.status != OrganizationMembership.Status.ACTIVE:
        raise ValidationError("Roles can only be assigned to active memberships.")
    if role.organization_id not in (None, organization.pk):
        raise NotFound("Role not found.")
    if role.scope == Role.Scope.APPLICATION:
        if application is None or application.organization_id != organization.pk:
            raise NotFound("Application not found.")
    elif application is not None:
        raise ValidationError("Organization roles cannot be assigned to one application.")
    if role.is_system and role.scope == Role.Scope.ORGANIZATION:
        raise ValidationError("Use membership role management for built-in organization roles.")

    actor_codes = user_permission_codes(actor, organization, application)
    target_codes = set(role.permissions.values_list("code", flat=True))
    if "*" not in actor_codes and not target_codes.issubset(actor_codes):
        raise PermissionDenied("You cannot grant permissions you do not hold.")
    return RoleAssignment.objects.create(
        user=membership.user,
        role=role,
        organization=organization,
        membership=membership,
        application=application,
        assigned_by=actor,
    )


@transaction.atomic
def assign_platform_role(*, actor: User, target: User, role: Role) -> RoleAssignment:
    actor = User.objects.get(pk=actor.pk)
    if not actor.is_active or not actor.is_superuser or role.scope != Role.Scope.PLATFORM:
        raise PermissionDenied("Only a platform super administrator can grant platform roles.")
    return RoleAssignment.objects.create(user=target, role=role, assigned_by=actor)


def get_roles_for_organization(organization: Organization) -> QuerySet[Role]:
    return (
        Role.objects.filter(scope__in=[Role.Scope.ORGANIZATION, Role.Scope.APPLICATION])
        .filter(Q(organization__isnull=True) | Q(organization=organization))
        .prefetch_related("permissions")
    )


def get_permissions_for_organization(organization: Organization) -> QuerySet[Permission]:
    del organization
    return Permission.objects.exclude(scope=Permission.Scope.PLATFORM)


def safe_assignment_payload(assignment: RoleAssignment) -> dict[str, Any]:
    return {
        "id": str(assignment.pk),
        "role": assignment.role.code,
        "user_id": str(assignment.user_id),
        "organization_id": str(assignment.organization_id) if assignment.organization_id else None,
        "application_id": str(assignment.application_id) if assignment.application_id else None,
    }
