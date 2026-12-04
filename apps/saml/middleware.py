from __future__ import annotations

import re

from django.contrib.auth import logout
from django.core.exceptions import ValidationError
from django.http import HttpRequest, HttpResponse, HttpResponseNotFound, JsonResponse
from django.utils import timezone

from apps.organizations.models import AuthenticationPolicy, OrganizationMembership
from apps.saml.models import SamlConnection, SamlIdentityBinding
from apps.users.models import User

ORGANIZATION_PATH_RE = re.compile(r"^/api/v1/organizations/([0-9a-fA-F-]{36})(?:/|$)")


class SamlTenantSessionMiddleware:
    """Revalidate SAML tenant context and prevent a SAML session crossing tenants."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.user.is_authenticated and request.session.get("iam_saml_connection_id"):
            if not self._session_is_active(request):
                logout(request)
                if request.path.startswith("/api/"):
                    return JsonResponse({"detail": "Authentication required."}, status=401)
            else:
                response = self._enforce_tenant_scope(request)
                if response is not None:
                    return response
        return self.get_response(request)

    @staticmethod
    def _session_is_active(request: HttpRequest) -> bool:
        session = request.session
        connection_id = session.get("iam_saml_connection_id")
        membership_id = session.get("iam_saml_membership_id")
        binding_id = session.get("iam_saml_binding_id")
        if (
            not isinstance(request.user, User)
            or not isinstance(connection_id, str)
            or not isinstance(membership_id, str)
            or not isinstance(binding_id, str)
        ):
            return False
        try:
            connection = SamlConnection.objects.select_related("organization").get(
                pk=connection_id,
                status=SamlConnection.Status.ACTIVE,
                organization__status="active",
            )
            membership = OrganizationMembership.objects.select_related("organization").get(
                pk=membership_id,
                organization_id=connection.organization_id,
                user_id=request.user.pk,
                status=OrganizationMembership.Status.ACTIVE,
            )
            binding = SamlIdentityBinding.objects.get(
                pk=binding_id,
                connection=connection,
                membership=membership,
                active=True,
            )
        except (
            SamlConnection.DoesNotExist,
            OrganizationMembership.DoesNotExist,
            SamlIdentityBinding.DoesNotExist,
            ValidationError,
            ValueError,
            TypeError,
        ):
            return False
        del binding
        if str(connection.organization_id) != session.get("iam_saml_organization_id"):
            return False
        user = request.user
        if not user.is_active or user.lifecycle_status != "active" or user.is_superuser:
            return False
        policy = AuthenticationPolicy.objects.filter(organization=membership.organization).first()
        authenticated_at = session.get("iam_authenticated_at")
        if policy:
            if policy.mfa_required or (policy.require_verified_email and not user.email_verified):
                return False
            if (
                not isinstance(authenticated_at, (int, float))
                or timezone.now().timestamp() - authenticated_at
                > policy.session_timeout_minutes * 60
            ):
                return False
        return True

    @staticmethod
    def _enforce_tenant_scope(request: HttpRequest) -> HttpResponse | None:
        if request.path.startswith(("/api/v1/platform/", "/admin/")):
            return HttpResponseNotFound()
        organization_match = ORGANIZATION_PATH_RE.match(request.path)
        organization_id = request.session.get("iam_saml_organization_id")
        if (
            organization_match
            and organization_match.group(1).lower() != str(organization_id).lower()
        ):
            return HttpResponseNotFound()
        if request.path.startswith("/api/v1/") and not organization_match:
            if request.path not in {"/api/v1/users/me/", "/api/v1/saml/logout/"}:
                return HttpResponseNotFound()
        requested_organization = request.headers.get("X-Organization-ID")
        if (
            requested_organization
            and requested_organization.lower() != str(organization_id).lower()
        ):
            return HttpResponseNotFound()
        return None
