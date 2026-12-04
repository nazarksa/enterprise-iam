from django.contrib import admin
from django.http import HttpRequest


class ReadOnlyIAMModelAdmin(admin.ModelAdmin):
    actions = None
    list_per_page = 50

    @staticmethod
    def _has_admin_access(request: HttpRequest) -> bool:
        user = request.user
        return bool(
            user.is_authenticated
            and user.is_active
            and user.is_staff
            and user.is_superuser
            and getattr(user, "lifecycle_status", None) == "active"
        )

    def has_module_permission(self, request: HttpRequest) -> bool:
        return self._has_admin_access(request)

    def has_view_permission(self, request: HttpRequest, obj=None) -> bool:
        return self._has_admin_access(request)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj=None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj=None) -> bool:
        return False
