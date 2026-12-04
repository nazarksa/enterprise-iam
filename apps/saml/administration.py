"""Tenant-scoped SAML administration boundaries; cryptography stays in the toolkit."""

from collections.abc import Iterator
from contextlib import contextmanager
from urllib.parse import urlsplit
from uuid import UUID

from django.conf import settings
from django.core.exceptions import ObjectDoesNotExist
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404
from django.urls import reverse
from onelogin.saml2.errors import OneLogin_Saml2_Error
from rest_framework.exceptions import ValidationError

from apps.authorization.permissions import HasOrganizationPermission
from apps.authorization.services import (
    require_grantable,
    require_manageable_member,
    require_permission,
    resolve_organization,
    user_permission_codes,
)
from apps.organizations.models import Organization, OrganizationMembership
from apps.saml.models import SamlConnection
from apps.saml.toolkit import validate_connection_endpoints, validate_settings
from apps.users.models import User


class CanManageSaml(HasOrganizationPermission):
    permission_code = "providers.manage"


@contextmanager
def safe_validation() -> Iterator[None]:
    try:
        yield
    except (
        DjangoValidationError,
        IntegrityError,
        ValueError,
        ObjectDoesNotExist,
        OneLogin_Saml2_Error,
        OSError,
    ) as exc:
        # Model/toolkit errors can contain private paths, identifiers, or key references.
        raise ValidationError({"detail": "Invalid or conflicting SAML configuration."}) from exc


@contextmanager
def tenant_mutation(actor: User, organization_id: str) -> Iterator[Organization]:
    with safe_validation(), transaction.atomic():
        organization = get_object_or_404(
            Organization.objects.select_for_update(), pk=organization_id
        )
        resolve_organization(actor, organization.pk)
        require_permission(actor, "providers.manage", organization)
        yield organization


def locked_connection(organization: Organization, connection_id: str) -> SamlConnection:
    return get_object_or_404(
        SamlConnection.objects.select_for_update(), pk=connection_id, organization=organization
    )


def default_endpoints(connection_id: UUID) -> dict[str, str]:
    public_base = getattr(settings, "SAML_PUBLIC_BASE_URL", "").rstrip("/")
    parsed = urlsplit(public_base)
    if (
        not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ValidationError({"detail": "A public SAML origin must be configured."})
    return {
        field: public_base + reverse(f"saml:{route}", kwargs={"connection_id": connection_id})
        for field, route in (("entity_id", "metadata"), ("acs_url", "acs"), ("slo_url", "sls"))
    }


def validate_connection(connection: SamlConnection) -> None:
    validate_connection_endpoints(connection)
    connection.full_clean()
    if connection.status == SamlConnection.Status.ACTIVE:
        validate_settings(connection)


def require_bindable_member(actor: User, membership: OrganizationMembership) -> None:
    if (
        membership.status != OrganizationMembership.Status.ACTIVE
        or not membership.user.is_active
        or membership.user.lifecycle_status != "active"
    ):
        raise ValidationError({"membership_id": "An active membership and user are required."})
    if actor.pk != membership.user_id:
        # Include platform privileges and application assignments, not just legacy tenant roles.
        require_manageable_member(actor, membership, membership.organization)
        require_grantable(
            actor,
            user_permission_codes(membership.user, membership.organization),
            membership.organization,
        )
