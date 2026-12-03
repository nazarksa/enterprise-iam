from django.utils import timezone
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import BasePermission

from apps.authorization.services import has_permission, resolve_organization
from apps.organizations.models import AuthenticationPolicy
from apps.users.models import User


class IsActiveUser(BasePermission):
    def has_permission(self, request, view) -> bool:
        return bool(
            request.user.is_authenticated
            and User.objects.filter(
                pk=request.user.pk, is_active=True, lifecycle_status="active"
            ).exists()
        )


class HasOrganizationPermission(BasePermission):
    permission_code = "org.read"

    def has_permission(self, request, view) -> bool:
        organization_id = view.kwargs.get("organization_id") or request.headers.get(
            "X-Organization-ID"
        )
        if not organization_id:
            return False
        organization = resolve_organization(request.user, organization_id)
        view.organization = organization
        policy = AuthenticationPolicy.objects.filter(organization=organization).first()
        if policy is not None:
            if policy.require_verified_email and not request.user.email_verified:
                raise PermissionDenied("Verified email is required by organization policy.")
            if policy.mfa_required:
                raise PermissionDenied(
                    "MFA verification requires the pending protocol integration."
                )
            authenticated_at = request.session.get("iam_authenticated_at")
            if authenticated_at is None:
                authenticated_at = (
                    request.user.last_login.timestamp() if request.user.last_login else 0
                )
            if timezone.now().timestamp() - authenticated_at > policy.session_timeout_minutes * 60:
                raise PermissionDenied("The organization session has expired; authenticate again.")
        return has_permission(request.user, self.permission_code, organization)


class IsPlatformPermission(BasePermission):
    permission_code = "platform.organizations.read"

    def has_permission(self, request, view) -> bool:
        return has_permission(request.user, self.permission_code)
