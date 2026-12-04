from datetime import timedelta

from django.contrib import admin
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.authorization.models import Permission, Role, RoleAssignment, RolePermission
from apps.integrations.models import Application, IdentityProvider
from apps.organizations.models import (
    AuthenticationPolicy,
    Organization,
    OrganizationDomain,
    OrganizationInvitation,
    OrganizationMembership,
)
from apps.users.models import EmailVerificationChallenge, User

ADMIN_MODELS = (
    User,
    EmailVerificationChallenge,
    Organization,
    OrganizationDomain,
    AuthenticationPolicy,
    OrganizationInvitation,
    OrganizationMembership,
    Permission,
    Role,
    RolePermission,
    RoleAssignment,
    Application,
    IdentityProvider,
    AuditEvent,
)


class IAMAdminTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin_user = User.objects.create_superuser(
            username="iam-admin",
            email="iam-admin@example.test",
            password="admin-password-that-must-not-render",
        )
        cls.organization = Organization.objects.create(slug="admin-test", name="Admin Test")
        cls.domain = OrganizationDomain.objects.create(
            organization=cls.organization,
            domain="admin-test.example.test",
            registration_enabled=True,
        )
        cls.authentication_policy = AuthenticationPolicy.objects.create(
            organization=cls.organization,
            self_registration_enabled=True,
            require_verified_email=True,
            session_timeout_minutes=90,
            mfa_required=True,
        )
        cls.membership = OrganizationMembership.objects.create(
            organization=cls.organization,
            user=cls.admin_user,
            role=OrganizationMembership.Role.OWNER,
            status=OrganizationMembership.Status.ACTIVE,
            permissions=["organization.read"],
        )
        cls.invitation = OrganizationInvitation.objects.create(
            organization=cls.organization,
            email="invitee@example.test",
            role=OrganizationMembership.Role.MEMBER,
            token_digest="i" * 64,
            expires_at=timezone.now() + timedelta(hours=1),
            invited_by=cls.admin_user,
        )
        cls.challenge = EmailVerificationChallenge.objects.create(
            user=cls.admin_user,
            organization=cls.organization,
            email=cls.admin_user.email,
            purpose="email",
            invitation=cls.invitation,
            token_digest="c" * 64,
            expires_at=timezone.now() + timedelta(hours=1),
        )
        cls.permission = Permission.objects.create(
            code="organization.read", description="Read organization data", scope="organization"
        )
        cls.role = Role.objects.create(
            code="admin-viewer",
            name="Admin Viewer",
            scope=Role.Scope.ORGANIZATION,
            organization=cls.organization,
        )
        cls.role_permission = RolePermission.objects.create(
            role=cls.role, permission=cls.permission
        )
        cls.application = Application.objects.create(
            organization=cls.organization,
            slug="admin-app",
            name="Admin App",
            protocol=Application.Protocol.OIDC,
        )
        cls.identity_provider = IdentityProvider.objects.create(
            organization=cls.organization,
            application=cls.application,
            name="Admin IdP",
            provider_type=IdentityProvider.ProviderType.OIDC,
            configuration={"issuer": "https://idp.example.test/", "marker": "CONFIG_NOT_RENDERED"},
            secret_reference="vault://admin-secret-reference-not-rendered",
        )
        cls.role_assignment = RoleAssignment.objects.create(
            user=cls.admin_user,
            role=cls.role,
            organization=cls.organization,
            membership=cls.membership,
        )
        cls.audit_event = AuditEvent.objects.create(
            actor=cls.admin_user,
            organization=cls.organization,
            event_type="admin.test",
            resource_type="test",
            resource_id="resource-1",
            request_id="request-1",
            metadata={"marker": "AUDIT_METADATA_NOT_RENDERED"},
        )
        cls.records = {
            User: cls.admin_user,
            EmailVerificationChallenge: cls.challenge,
            Organization: cls.organization,
            OrganizationDomain: cls.domain,
            AuthenticationPolicy: cls.authentication_policy,
            OrganizationInvitation: cls.invitation,
            OrganizationMembership: cls.membership,
            Permission: cls.permission,
            Role: cls.role,
            RolePermission: cls.role_permission,
            RoleAssignment: cls.role_assignment,
            Application: cls.application,
            IdentityProvider: cls.identity_provider,
            AuditEvent: cls.audit_event,
        }

    def setUp(self):
        self.client.force_login(self.admin_user)

    @staticmethod
    def model_url(model, action, obj=None):
        opts = model._meta
        route = f"admin:{opts.app_label}_{opts.model_name}_{action}"
        if obj is None:
            return reverse(route)
        return reverse(route, args=(obj.pk,))

    def test_all_iam_models_are_registered_and_readable_to_active_superuser(self):
        for model in ADMIN_MODELS:
            with self.subTest(model=model.__name__):
                self.assertTrue(admin.site.is_registered(model))
                self.assertEqual(
                    self.client.get(self.model_url(model, "changelist")).status_code, 200
                )
                record = self.records[model]
                self.assertEqual(
                    self.client.get(self.model_url(model, "change", record)).status_code, 200
                )

    def test_admin_model_views_do_not_expose_credentials_or_provider_payloads(self):
        protected_values = (
            "i" * 64,
            "c" * 64,
            "vault://admin-secret-reference-not-rendered",
            "CONFIG_NOT_RENDERED",
            "AUDIT_METADATA_NOT_RENDERED",
            "admin-password-that-must-not-render",
        )
        for model in ADMIN_MODELS:
            with self.subTest(model=model.__name__):
                response = self.client.get(self.model_url(model, "change", self.records[model]))
                self.assertEqual(response.status_code, 200)
                rendered = response.content.decode()
                for value in protected_values:
                    self.assertNotIn(value, rendered)

    def test_iam_admin_is_read_only_even_for_superusers(self):
        for model in ADMIN_MODELS:
            with self.subTest(model=model.__name__):
                record = self.records[model]
                self.assertIsNone(admin.site._registry[model].actions)
                self.assertEqual(self.client.get(self.model_url(model, "add")).status_code, 403)
                self.assertEqual(
                    self.client.post(self.model_url(model, "change", record), {}).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.post(
                        self.model_url(model, "delete", record), {"post": "yes"}
                    ).status_code,
                    403,
                )
                self.assertIsNotNone(model.objects.filter(pk=record.pk).first())

    def test_bulk_delete_action_is_unavailable_for_all_iam_models(self):
        for model in ADMIN_MODELS:
            record = self.records[model]
            with self.subTest(model=model.__name__):
                self.client.post(
                    self.model_url(model, "changelist"),
                    {
                        "action": "delete_selected",
                        "index": "0",
                        "_selected_action": [str(record.pk)],
                    },
                )
                self.assertTrue(model.objects.filter(pk=record.pk).exists())

    def test_regular_staff_and_suspended_superusers_cannot_view_iam_admin(self):
        staff_user = User.objects.create_user(
            username="ordinary-staff",
            email="ordinary-staff@example.test",
            password="staff-password",
            is_staff=True,
        )
        suspended_admin = User.objects.create_superuser(
            username="suspended-admin",
            email="suspended-admin@example.test",
            password="suspended-password",
        )
        suspended_admin.lifecycle_status = User.LifecycleStatus.SUSPENDED
        suspended_admin.save(update_fields=["lifecycle_status"])

        for user in (staff_user, suspended_admin):
            self.client.force_login(user)
            for model in ADMIN_MODELS:
                with self.subTest(user=user.username, model=model.__name__):
                    self.assertEqual(
                        self.client.get(self.model_url(model, "changelist")).status_code, 403
                    )
