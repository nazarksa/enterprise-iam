from django.contrib import admin

from apps.audit.models import AuditEvent
from apps.core.admin import ReadOnlyIAMModelAdmin


@admin.register(AuditEvent)
class AuditEventAdmin(ReadOnlyIAMModelAdmin):
    list_display = (
        "event_type",
        "organization",
        "actor",
        "resource_type",
        "resource_id",
        "request_id",
        "created_at",
    )
    list_filter = ("event_type", "created_at")
    search_fields = (
        "event_type",
        "resource_type",
        "resource_id",
        "request_id",
        "organization__slug",
        "actor__username",
    )
    list_select_related = ("organization", "actor")
    readonly_fields = (
        "id",
        "organization",
        "actor",
        "event_type",
        "resource_type",
        "resource_id",
        "request_id",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields
