from django.contrib import admin

from apps.core.admin import ReadOnlyIAMModelAdmin
from apps.users.models import EmailVerificationChallenge, User


@admin.register(User)
class UserAdmin(ReadOnlyIAMModelAdmin):
    list_display = (
        "username",
        "email",
        "lifecycle_status",
        "email_verified",
        "is_active",
        "is_staff",
        "created_at",
    )
    list_filter = ("lifecycle_status", "email_verified", "is_active", "is_staff")
    search_fields = ("username", "email", "first_name", "last_name", "id")
    ordering = ("username",)
    readonly_fields = (
        "id",
        "username",
        "email",
        "first_name",
        "last_name",
        "lifecycle_status",
        "email_verified",
        "email_verified_at",
        "is_active",
        "is_staff",
        "is_superuser",
        "last_login",
        "date_joined",
        "created_at",
        "updated_at",
    )
    fields = readonly_fields


@admin.register(EmailVerificationChallenge)
class EmailVerificationChallengeAdmin(ReadOnlyIAMModelAdmin):
    list_display = ("user", "email", "purpose", "organization", "expires_at", "consumed_at")
    list_filter = ("purpose", "consumed_at", "created_at")
    search_fields = ("email", "user__username", "user__email", "organization__slug")
    list_select_related = ("user", "organization")
    readonly_fields = (
        "id",
        "user",
        "organization",
        "email",
        "purpose",
        "invitation",
        "expires_at",
        "consumed_at",
        "created_at",
    )
    fields = readonly_fields
