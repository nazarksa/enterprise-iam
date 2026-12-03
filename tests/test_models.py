from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.test import TestCase

from apps.integrations.models import Application, IdentityProvider
from apps.organizations.models import Organization, OrganizationMembership
from apps.users.models import User


class TenantFoundationTests(TestCase):
    def setUp(self) -> None:
        self.user = User.objects.create_user(username="alex", email="same@example.test")
        self.other_user = User.objects.create_user(username="sam", email="same@example.test")
        self.organization = Organization.objects.create(slug="northwind", name="Northwind")
        self.other_organization = Organization.objects.create(slug="contoso", name="Contoso")

    def test_user_can_belong_to_multiple_organizations(self) -> None:
        first = OrganizationMembership.objects.create(
            user=self.user,
            organization=self.organization,
            status=OrganizationMembership.Status.ACTIVE,
            role=OrganizationMembership.Role.OWNER,
            permissions=["members.read"],
        )
        second = OrganizationMembership.objects.create(
            user=self.user,
            organization=self.other_organization,
            status=OrganizationMembership.Status.SUSPENDED,
            role=OrganizationMembership.Role.AUDITOR,
            permissions=["audit.read"],
        )

        self.assertNotEqual(first.status, second.status)
        self.assertEqual(self.user.memberships.count(), 2)
        self.assertEqual(self.user.email, self.other_user.email)

    def test_duplicate_membership_is_rejected_by_database(self) -> None:
        OrganizationMembership.objects.create(user=self.user, organization=self.organization)
        with self.assertRaises(IntegrityError), transaction.atomic():
            OrganizationMembership.objects.bulk_create(
                [OrganizationMembership(user=self.user, organization=self.organization)]
            )

    def test_invalid_status_is_rejected_even_when_model_validation_is_bypassed(self) -> None:
        with self.assertRaises(IntegrityError), transaction.atomic():
            Organization.objects.bulk_create(
                [Organization(slug="bad-status", name="Bad", status="unknown")]
            )

    def test_case_insensitive_organization_slug_is_unique_at_database_layer(self) -> None:
        with self.assertRaises(IntegrityError), transaction.atomic():
            Organization.objects.bulk_create(
                [
                    Organization(slug="Twin", name="Twin one"),
                    Organization(slug="twin", name="Twin two"),
                ]
            )

    def test_application_provider_relationship_is_tenant_scoped(self) -> None:
        application = Application.objects.create(
            organization=self.organization,
            slug="portal",
            name="Portal",
            protocol=Application.Protocol.OIDC,
        )
        provider = IdentityProvider.objects.create(
            organization=self.organization,
            application=application,
            name="Workforce SSO",
            provider_type=IdentityProvider.ProviderType.OIDC,
            configuration={"issuer": "https://idp.example.test"},
        )
        self.assertEqual(provider.application, application)

    def test_application_slug_is_case_insensitive_unique_in_database(self) -> None:
        with self.assertRaises(IntegrityError), transaction.atomic():
            Application.objects.bulk_create(
                [
                    Application(
                        organization=self.organization,
                        slug="portal",
                        name="Portal one",
                        protocol=Application.Protocol.OIDC,
                    ),
                    Application(
                        organization=self.organization,
                        slug="PORTAL",
                        name="Portal two",
                        protocol=Application.Protocol.OIDC,
                    ),
                ]
            )

    def test_cross_tenant_provider_link_is_rejected_by_database_on_bulk_write(self) -> None:
        application = Application.objects.create(
            organization=self.organization,
            slug="portal",
            name="Portal",
            protocol=Application.Protocol.OIDC,
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            IdentityProvider.objects.bulk_create(
                [
                    IdentityProvider(
                        organization=self.other_organization,
                        application=application,
                        name="Mismatched provider",
                        provider_type=IdentityProvider.ProviderType.OIDC,
                    )
                ]
            )

    def test_application_tenant_cannot_change_while_linked_to_provider(self) -> None:
        application = Application.objects.create(
            organization=self.organization,
            slug="portal",
            name="Portal",
            protocol=Application.Protocol.OIDC,
        )
        IdentityProvider.objects.create(
            organization=self.organization,
            application=application,
            name="Workforce SSO",
            provider_type=IdentityProvider.ProviderType.OIDC,
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            Application.objects.filter(pk=application.pk).update(
                organization=self.other_organization
            )

    def test_identity_provider_rejects_secret_material_in_configuration(self) -> None:
        with self.assertRaisesMessage(ValidationError, "Sensitive values"):
            IdentityProvider.objects.create(
                organization=self.organization,
                name="Invalid config",
                provider_type=IdentityProvider.ProviderType.OIDC,
                configuration={"clientSecret": "must-not-be-persisted"},
            )
