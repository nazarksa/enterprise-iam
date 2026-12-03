from typing import TYPE_CHECKING, cast

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models

from apps.core.models import UUIDTimestampedModel

if TYPE_CHECKING:
    from apps.integrations.models import Application
    from apps.organizations.models import OrganizationMembership


class Permission(UUIDTimestampedModel):
    class Scope(models.TextChoices):
        PLATFORM = "platform", "Platform"
        ORGANIZATION = "organization", "Organization"
        APPLICATION = "application", "Application"

    code = models.CharField(max_length=100, unique=True)
    description = models.CharField(max_length=255)
    scope = models.CharField(max_length=16, choices=Scope.choices)

    class Meta:
        ordering = ["scope", "code"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(scope__in=("platform", "organization", "application")),
                name="permission_scope_valid",
            ),
            models.CheckConstraint(
                condition=models.Q(scope="platform")
                | (~models.Q(code__contains="*") & ~models.Q(code__startswith="platform.")),
                name="permission_privileged_scope",
            ),
        ]

    def save(self, *args, **kwargs):
        self.full_clean()
        return super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.code


class Role(UUIDTimestampedModel):
    class Scope(models.TextChoices):
        PLATFORM = "platform", "Platform"
        ORGANIZATION = "organization", "Organization"
        APPLICATION = "application", "Application"

    code = models.SlugField(max_length=64)
    name = models.CharField(max_length=100)
    description = models.CharField(max_length=255, blank=True)
    scope = models.CharField(max_length=16, choices=Scope.choices)
    organization = models.ForeignKey(
        "organizations.Organization",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="roles",
    )
    is_system = models.BooleanField(default=False)
    permissions = models.ManyToManyField(Permission, through="RolePermission", related_name="roles")

    class Meta:
        ordering = ["scope", "name"]
        constraints = [
            models.UniqueConstraint(
                fields=["scope", "code"],
                condition=models.Q(organization__isnull=True),
                name="role_global_code_uniq",
            ),
            models.UniqueConstraint(
                fields=["scope", "organization", "code"],
                condition=models.Q(organization__isnull=False),
                name="role_org_code_uniq",
            ),
            models.CheckConstraint(
                condition=models.Q(is_system=False) | models.Q(organization__isnull=True),
                name="system_role_global_only",
            ),
            models.CheckConstraint(
                condition=models.Q(scope__in=("platform", "organization", "application")),
                name="role_scope_valid",
            ),
            models.CheckConstraint(
                condition=~models.Q(scope="platform") | models.Q(organization__isnull=True),
                name="platform_role_global_only",
            ),
        ]

    def save(self, *args, **kwargs):
        self.full_clean()
        return super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.name


class RolePermission(models.Model):
    role = models.ForeignKey(Role, on_delete=models.CASCADE, related_name="role_permissions")
    permission = models.ForeignKey(
        Permission, on_delete=models.CASCADE, related_name="permission_roles"
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["role", "permission"], name="role_permission_uniq")
        ]

    def clean(self) -> None:
        super().clean()
        if self.role_id and self.permission_id:
            compatible_scopes: dict[str, set[str]] = {
                Role.Scope.PLATFORM: {Permission.Scope.PLATFORM},
                Role.Scope.ORGANIZATION: {
                    Permission.Scope.ORGANIZATION,
                    Permission.Scope.APPLICATION,
                },
                Role.Scope.APPLICATION: {Permission.Scope.APPLICATION},
            }
            if self.permission.scope not in compatible_scopes.get(self.role.scope, set()):
                raise ValidationError(
                    {"permission": "Permission scope is incompatible with the role."}
                )
            if self.role.scope != Role.Scope.PLATFORM and (
                "*" in self.permission.code or self.permission.code.startswith("platform.")
            ):
                raise ValidationError(
                    {"permission": "Tenant roles cannot grant platform privileges."}
                )

    def save(self, *args, **kwargs):
        self.full_clean()
        return super().save(*args, **kwargs)


class RoleAssignment(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="iam_role_assignments"
    )
    role = models.ForeignKey(Role, on_delete=models.PROTECT, related_name="assignments")
    organization = models.ForeignKey(
        "organizations.Organization",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="role_assignments",
    )
    membership = models.ForeignKey(
        "organizations.OrganizationMembership",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="role_assignments",
    )
    application = models.ForeignKey(
        "integrations.Application",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="role_assignments",
    )
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="made_iam_role_assignments",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(
                        organization__isnull=True,
                        membership__isnull=True,
                        application__isnull=True,
                    )
                    | models.Q(
                        organization__isnull=False,
                        membership__isnull=False,
                        application__isnull=True,
                    )
                    | models.Q(
                        organization__isnull=False,
                        membership__isnull=False,
                        application__isnull=False,
                    )
                ),
                name="role_assignment_scope_shape",
            ),
            models.UniqueConstraint(
                fields=["user", "role"],
                condition=models.Q(organization__isnull=True),
                name="platform_role_assignment_uniq",
            ),
            models.UniqueConstraint(
                fields=["user", "role", "organization"],
                condition=models.Q(organization__isnull=False, application__isnull=True),
                name="org_role_assignment_uniq",
            ),
            models.UniqueConstraint(
                fields=["user", "role", "application"],
                condition=models.Q(application__isnull=False),
                name="app_role_assignment_uniq",
            ),
        ]
        indexes = [models.Index(fields=["user", "organization"], name="role_user_org_idx")]

    def clean(self) -> None:
        super().clean()
        if self.role_id:
            expected_scope = self.role.scope
            if expected_scope == Role.Scope.PLATFORM:
                valid = (
                    not self.organization_id and not self.membership_id and not self.application_id
                )
            elif expected_scope == Role.Scope.ORGANIZATION:
                valid = bool(
                    self.organization_id and self.membership_id and not self.application_id
                )
            elif expected_scope == Role.Scope.APPLICATION:
                valid = bool(self.organization_id and self.membership_id and self.application_id)
            else:
                valid = False
            if not valid:
                raise ValidationError({"role": "Role scope does not match the assignment scope."})
        if self.membership_id and self.organization_id:
            if (
                cast("OrganizationMembership", self.membership).organization_id
                != self.organization_id
            ):
                raise ValidationError({"membership": "Membership belongs to another organization."})
            if cast("OrganizationMembership", self.membership).user_id != self.user_id:
                raise ValidationError({"user": "Assignment user must match the membership user."})
        if self.application_id and self.organization_id:
            if cast("Application", self.application).organization_id != self.organization_id:
                raise ValidationError(
                    {"application": "Application belongs to another organization."}
                )
        if self.role_id and self.role.organization_id not in (None, self.organization_id):
            raise ValidationError({"role": "Role belongs to another organization."})

    def save(self, *args, **kwargs):
        self.full_clean()
        return super().save(*args, **kwargs)
