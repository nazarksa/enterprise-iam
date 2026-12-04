from django.contrib import admin

from apps.core.admin import ReadOnlyIAMModelAdmin
from apps.integrations.models import Application, IdentityProvider


@admin.register(Application)
class ApplicationAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("name", "slug", "organization", "protocol", "status", "created_at")
    list_filter = ("protocol", "status", "created_at")
    search_fields = ("name", "slug", "external_id", "organization__name", "organization__slug")
    list_select_related = ("organization",)
    readonly_fields = (
        "id",
        "organization",
        "slug",
        "name",
        "protocol",
        "status",
        "external_id",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields


@admin.register(IdentityProvider)
class IdentityProviderAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("name", "organization", "application", "provider_type", "status", "created_at")
    list_filter = ("provider_type", "status", "created_at")
    search_fields = ("name", "external_id", "organization__name", "organization__slug")
    list_select_related = ("organization", "application")
    readonly_fields = (
        "id",
        "organization",
        "application",
        "name",
        "provider_type",
        "status",
        "external_id",
        "last_validated_at",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields
