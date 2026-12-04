from django.contrib import admin

from apps.core.admin import ReadOnlyIAMModelAdmin
from apps.organizations.models import (
    AuthenticationPolicy,
    Organization,
    OrganizationDomain,
    OrganizationInvitation,
    OrganizationMembership,
)


@admin.register(Organization)
class OrganizationAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("name", "slug", "status", "contact_email", "created_at")
    list_filter = ("status", "created_at")
    search_fields = ("name", "slug", "contact_email")
    ordering = ("slug",)
    readonly_fields = (
        "id",
        "slug",
        "name",
        "description",
        "website",
        "contact_email",
        "status",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields


@admin.register(OrganizationDomain)
class OrganizationDomainAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("domain", "organization", "registration_enabled", "created_at")
    list_filter = ("registration_enabled", "created_at")
    search_fields = ("domain", "organization__name", "organization__slug")
    list_select_related = ("organization",)
    readonly_fields = (
        "id",
        "organization",
        "domain",
        "registration_enabled",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields


@admin.register(AuthenticationPolicy)
class AuthenticationPolicyAdmin(ReadOnlyIAMModelAdmin):
    list_display = (
        "organization",
        "self_registration_enabled",
        "require_verified_email",
        "mfa_required",
        "session_timeout_minutes",
    )
    list_filter = ("self_registration_enabled", "require_verified_email", "mfa_required")
    search_fields = ("organization__name", "organization__slug")
    list_select_related = ("organization",)
    readonly_fields = (
        "id",
        "organization",
        "self_registration_enabled",
        "require_verified_email",
        "session_timeout_minutes",
        "mfa_required",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields


@admin.register(OrganizationInvitation)
class OrganizationInvitationAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("email", "organization", "role", "status", "expires_at", "accepted_at")
    list_filter = ("status", "role", "created_at")
    search_fields = ("email", "organization__name", "organization__slug")
    list_select_related = ("organization", "invited_by", "accepted_by")
    readonly_fields = (
        "id",
        "organization",
        "email",
        "role",
        "status",
        "expires_at",
        "invited_by",
        "accepted_by",
        "accepted_at",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields


@admin.register(OrganizationMembership)
class OrganizationMembershipAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("user", "organization", "role", "status", "joined_at", "created_at")
    list_filter = ("status", "role", "created_at")
    search_fields = ("user__username", "user__email", "organization__name", "organization__slug")
    list_select_related = ("user", "organization")
    readonly_fields = (
        "id",
        "organization",
        "user",
        "status",
        "role",
        "permissions",
        "joined_at",
        "deactivated_at",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields
