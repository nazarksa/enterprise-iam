from django.contrib import admin

from apps.authorization.models import Permission, Role, RoleAssignment, RolePermission
from apps.core.admin import ReadOnlyIAMModelAdmin


@admin.register(Permission)
class PermissionAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("code", "scope", "description", "created_at")
    list_filter = ("scope", "created_at")
    search_fields = ("code", "description")
    readonly_fields = ("id", "code", "description", "scope", "created_at", "updated_at")
    fields = readonly_fields


@admin.register(Role)
class RoleAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("name", "code", "scope", "organization", "is_system", "permission_codes")
    list_filter = ("scope", "is_system", "created_at")
    search_fields = ("name", "code", "organization__name", "organization__slug")
    list_select_related = ("organization",)
    readonly_fields = (
        "id",
        "code",
        "name",
        "description",
        "scope",
        "organization",
        "is_system",
        "permission_codes",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields

    def get_queryset(self, request):
        return super().get_queryset(request).prefetch_related("permissions")

    @admin.display(description="Permission codes")
    def permission_codes(self, obj: Role) -> str:
        return ", ".join(permission.code for permission in obj.permissions.all())


@admin.register(RolePermission)
class RolePermissionAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("role", "permission")
    list_filter = ("role__scope", "permission__scope")
    search_fields = ("role__code", "role__name", "permission__code")
    list_select_related = ("role", "permission")
    readonly_fields = ("role", "permission")
    fields = readonly_fields


@admin.register(RoleAssignment)
class RoleAssignmentAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("user", "role", "organization", "application", "assigned_by", "created_at")
    list_filter = ("role__scope", "created_at")
    search_fields = (
        "user__username",
        "user__email",
        "role__code",
        "organization__slug",
        "application__slug",
    )
    list_select_related = (
        "user",
        "role",
        "organization",
        "membership",
        "application",
        "assigned_by",
    )
    readonly_fields = (
        "user",
        "role",
        "organization",
        "membership",
        "application",
        "assigned_by",
        "created_at",
    )
    fields = readonly_fields
