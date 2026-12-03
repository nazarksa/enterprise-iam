import hashlib
from datetime import timedelta

from django.core import mail
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.audit.models import AuditEvent
from apps.authorization.models import Role, RoleAssignment
from apps.authorization.services import has_permission
from apps.integrations.models import Application, IdentityProvider
from apps.organizations.models import (
    AuthenticationPolicy,
    Organization,
    OrganizationDomain,
    OrganizationInvitation,
    OrganizationMembership,
)
from apps.organizations.services import create_organization
from apps.users.models import EmailVerificationChallenge, User


class Phase2ApiTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        self.owner = User.objects.create_user(
            username="owner", password="long-test-password", email="owner@example.test"
        )
        self.organization = create_organization(
            actor=self.owner, values={"slug": "northwind", "name": "Northwind"}
        )
        self.other_owner = User.objects.create_user(
            username="other-owner", password="long-test-password", email="other@example.test"
        )
        self.other_organization = create_organization(
            actor=self.other_owner, values={"slug": "contoso", "name": "Contoso"}
        )
        for user in (self.owner, self.other_owner):
            user.email_verified = True
            user.save(update_fields=["email_verified"])
        self.client = APIClient()
        self.client.force_login(self.owner)

    def add_member(
        self,
        *,
        organization: Organization,
        username: str,
        role: str = OrganizationMembership.Role.MEMBER,
        email: str | None = None,
    ) -> OrganizationMembership:
        user = User.objects.create_user(
            username=username,
            password="long-test-password",
            email=email or f"{username}@example.test",
        )
        user.email_verified = True
        user.save(update_fields=["email_verified"])
        return OrganizationMembership.objects.create(
            organization=organization,
            user=user,
            status=OrganizationMembership.Status.ACTIVE,
            role=role,
        )

    def test_create_organization_assigns_owner_policy_and_audit(self) -> None:
        response = self.client.post(
            "/api/v1/organizations/",
            {
                "slug": "fabrikam",
                "name": "Fabrikam",
                "organization_id": str(self.other_organization.pk),
            },
            format="json",
        )

        self.assertEqual(response.status_code, 201)
        created = Organization.objects.get(pk=response.data["id"])
        self.assertEqual(
            created.memberships.get().user_id,
            self.owner.pk,
        )
        self.assertEqual(created.memberships.get().role, OrganizationMembership.Role.OWNER)
        self.assertTrue(AuthenticationPolicy.objects.filter(organization=created).exists())
        self.assertEqual(response.data["slug"], "fabrikam")
        self.assertNotEqual(created.pk, self.other_organization.pk)
        self.assertTrue(
            AuditEvent.objects.filter(
                event_type="organization.created", organization=created
            ).exists()
        )

    def test_cross_tenant_detail_and_nested_resource_ids_are_not_visible(self) -> None:
        foreign_member = self.add_member(
            organization=self.other_organization, username="foreign-member"
        )
        self.client.force_login(foreign_member.user)

        detail = self.client.get(f"/api/v1/organizations/{self.organization.pk}/")
        members = self.client.get(f"/api/v1/organizations/{self.organization.pk}/members/")
        foreign_resource = self.client.patch(
            f"/api/v1/organizations/{self.other_organization.pk}/members/{self.organization.memberships.get().pk}/",
            {"status": "suspended"},
            format="json",
        )

        self.assertEqual(detail.status_code, 404)
        self.assertEqual(members.status_code, 404)
        self.assertEqual(foreign_resource.status_code, 404)
        foreign_member.refresh_from_db()
        self.assertEqual(foreign_member.status, OrganizationMembership.Status.ACTIVE)

    def test_invitation_requires_matching_verified_email_and_is_single_use(self) -> None:
        email = "invitee@example.test"
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(
                f"/api/v1/organizations/{self.organization.pk}/invitations/",
                {"email": email, "role": "member"},
                format="json",
            )
        self.assertEqual(response.status_code, 201)
        invitation = OrganizationInvitation.objects.get(pk=response.data["id"])
        raw_token = mail.outbox[-1].body.rsplit(": ", 1)[-1]
        self.assertNotEqual(invitation.token_digest, raw_token)
        self.assertEqual(invitation.token_digest, hashlib.sha256(raw_token.encode()).hexdigest())

        mismatched_user = User.objects.create_user(
            username="wrong-email", password="test-password", email="other@example.test"
        )
        mismatched_user.email_verified = True
        mismatched_user.save(update_fields=["email_verified"])
        self.client.force_login(mismatched_user)
        denied = self.client.post(
            "/api/v1/invitations/accept/", {"token": raw_token}, format="json"
        )
        self.assertEqual(denied.status_code, 403)
        self.assertFalse(
            OrganizationMembership.objects.filter(
                organization=self.organization, user=mismatched_user
            ).exists()
        )

        invitee = User.objects.create_user(
            username="invitee", password="test-password", email=email
        )
        invitee.email_verified = True
        invitee.save(update_fields=["email_verified"])
        self.client.force_login(invitee)
        accepted = self.client.post(
            "/api/v1/invitations/accept/", {"token": raw_token}, format="json"
        )
        replay = self.client.post(
            "/api/v1/invitations/accept/", {"token": raw_token}, format="json"
        )
        self.assertEqual(accepted.status_code, 200)
        self.assertEqual(replay.status_code, 404)
        invitation.refresh_from_db()
        self.assertEqual(invitation.status, OrganizationInvitation.Status.ACCEPTED)
        self.assertEqual(
            OrganizationMembership.objects.get(organization=self.organization, user=invitee).role,
            OrganizationMembership.Role.MEMBER,
        )

    def test_registration_is_policy_and_domain_gated_and_verification_is_one_time(self) -> None:
        policy = self.organization.authentication_policy
        policy.self_registration_enabled = True
        policy.save(update_fields=["self_registration_enabled", "updated_at"])
        OrganizationDomain.objects.create(
            organization=self.organization,
            domain="example.test",
            registration_enabled=True,
        )
        self.client.logout()
        payload = {
            "organization_id": str(self.organization.pk),
            "username": "new-registrant",
            "email": "new-registrant@example.test",
            "password": "Complex-Password-987!",
        }
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post("/api/v1/users/register/", payload, format="json")
        self.assertEqual(response.status_code, 202)
        user = User.objects.get(username="new-registrant")
        self.assertFalse(user.is_active)
        self.assertEqual(user.lifecycle_status, User.LifecycleStatus.PENDING_VERIFICATION)
        token = mail.outbox[-1].body.rsplit(": ", 1)[-1]

        verified = self.client.post("/api/v1/users/verify-email/", {"token": token}, format="json")
        replay = self.client.post("/api/v1/users/verify-email/", {"token": token}, format="json")
        self.assertEqual(verified.status_code, 200)
        self.assertEqual(replay.status_code, 404)
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertTrue(user.email_verified)
        self.assertTrue(
            OrganizationMembership.objects.filter(
                organization=self.organization,
                user=user,
                status=OrganizationMembership.Status.ACTIVE,
            ).exists()
        )

    def test_registration_does_not_link_an_existing_duplicate_email(self) -> None:
        policy = self.organization.authentication_policy
        policy.self_registration_enabled = True
        policy.save(update_fields=["self_registration_enabled", "updated_at"])
        OrganizationDomain.objects.create(
            organization=self.organization,
            domain="example.test",
            registration_enabled=True,
        )
        existing = User.objects.create_user(
            username="existing-account", password="test-password", email="shared@example.test"
        )
        self.client.logout()
        response = self.client.post(
            "/api/v1/users/register/",
            {
                "organization_id": str(self.organization.pk),
                "username": "should-not-link",
                "email": "SHARED@example.test",
                "password": "Complex-Password-987!",
            },
            format="json",
        )
        self.assertEqual(response.status_code, 202)
        self.assertFalse(
            OrganizationMembership.objects.filter(
                organization=self.organization, user=existing
            ).exists()
        )
        self.assertFalse(User.objects.filter(username="should-not-link").exists())

    def test_admin_cannot_grant_owner_permissions_the_admin_does_not_have(self) -> None:
        admin = self.add_member(
            organization=self.organization,
            username="org-admin",
            role=OrganizationMembership.Role.ADMIN,
        )
        target = self.add_member(organization=self.organization, username="target-member")
        self.client.force_login(admin.user)

        response = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/members/{target.pk}/",
            {"role": "owner"},
            format="json",
        )

        self.assertEqual(response.status_code, 403)
        target.refresh_from_db()
        self.assertEqual(target.role, OrganizationMembership.Role.MEMBER)

    def test_last_active_owner_cannot_be_demoted_or_suspended(self) -> None:
        membership = self.organization.memberships.get(user=self.owner)
        demoted = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/members/{membership.pk}/",
            {"role": "admin"},
            format="json",
        )
        suspended = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/members/{membership.pk}/",
            {"status": "suspended"},
            format="json",
        )
        self.assertEqual(demoted.status_code, 400)
        self.assertEqual(suspended.status_code, 400)

    def test_explicit_membership_permissions_are_scoped_and_grant_checked(self) -> None:
        member = self.add_member(organization=self.organization, username="permission-target")
        granted = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/members/{member.pk}/",
            {"permissions": ["members.read"]},
            format="json",
        )
        self.assertEqual(granted.status_code, 200)
        self.assertTrue(has_permission(member.user, "members.read", self.organization))
        self.assertFalse(has_permission(member.user, "members.read", self.other_organization))

        admin = self.add_member(
            organization=self.organization,
            username="permission-admin",
            role=OrganizationMembership.Role.ADMIN,
        )
        self.client.force_login(admin.user)
        escalated = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/members/{member.pk}/",
            {"permissions": ["org.deactivate"]},
            format="json",
        )
        self.assertEqual(escalated.status_code, 403)

    def test_application_role_is_scoped_to_its_application(self) -> None:
        member = self.add_member(organization=self.organization, username="app-role-target")
        application = Application.objects.create(
            organization=self.organization,
            slug="tenant-app",
            name="Tenant app",
            protocol=Application.Protocol.OIDC,
        )
        role = Role.objects.get(code="application_operator")
        response = self.client.post(
            f"/api/v1/organizations/{self.organization.pk}/role-assignments/",
            {
                "membership_id": str(member.pk),
                "role_id": str(role.pk),
                "application_id": str(application.pk),
            },
            format="json",
        )
        self.assertEqual(response.status_code, 201)
        self.assertTrue(
            has_permission(member.user, "applications.access", self.organization, application)
        )
        other_application = Application.objects.create(
            organization=self.organization,
            slug="different-app",
            name="Different app",
            protocol=Application.Protocol.OIDC,
        )
        self.assertFalse(
            has_permission(member.user, "applications.access", self.organization, other_application)
        )

    def test_database_trigger_rejects_cross_tenant_role_assignment_bulk_writes(self) -> None:
        foreign_member = self.add_member(
            organization=self.other_organization, username="bulk-foreign-user"
        )
        role = Role.objects.get(code="org_admin")
        assignment = RoleAssignment(
            user=foreign_member.user,
            role=role,
            organization=self.organization,
            membership=foreign_member,
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            RoleAssignment.objects.bulk_create([assignment])

    def test_account_suspension_invalidates_existing_session(self) -> None:
        platform_user = User.objects.create_user(
            username="lifecycle-platform-admin",
            password="test-password",
            email="lifecycle-platform@example.test",
        )
        RoleAssignment.objects.create(
            user=platform_user, role=Role.objects.get(code="platform_admin")
        )
        target = self.add_member(organization=self.organization, username="lifecycle-target")
        old_hash = target.user.get_session_auth_hash()
        self.client.force_login(platform_user)
        response = self.client.patch(
            f"/api/v1/platform/users/{target.user_id}/lifecycle/",
            {"status": "suspended"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        target.user.refresh_from_db()
        self.assertFalse(target.user.is_active)
        self.assertNotEqual(old_hash, target.user.get_session_auth_hash())

    def test_membership_search_and_pagination_are_tenant_scoped(self) -> None:
        for number in range(30):
            self.add_member(
                organization=self.organization,
                username=f"member-{number:02d}",
            )
        self.add_member(
            organization=self.other_organization,
            username="foreign-search-target",
        )

        response = self.client.get(
            f"/api/v1/organizations/{self.organization.pk}/members/?limit=5&search=member-"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["count"], 30)
        self.assertEqual(len(response.data["results"]), 5)
        self.assertTrue(
            all(item["user"]["username"].startswith("member-") for item in response.data["results"])
        )

    def test_foreign_application_role_assignment_is_rejected(self) -> None:
        member = self.add_member(organization=self.organization, username="role-target")
        foreign_application = Application.objects.create(
            organization=self.other_organization,
            slug="foreign-app",
            name="Foreign app",
            protocol=Application.Protocol.OIDC,
        )
        role = Role.objects.get(code="application_operator")

        response = self.client.post(
            f"/api/v1/organizations/{self.organization.pk}/role-assignments/",
            {
                "membership_id": str(member.pk),
                "role_id": str(role.pk),
                "application_id": str(foreign_application.pk),
            },
            format="json",
        )

        self.assertEqual(response.status_code, 404)
        self.assertFalse(RoleAssignment.objects.filter(user=member.user).exists())

    def test_provider_nested_secret_material_is_rejected(self) -> None:
        with self.assertRaises(DjangoValidationError):
            IdentityProvider.objects.create(
                organization=self.organization,
                name="Unsafe config",
                provider_type=IdentityProvider.ProviderType.OIDC,
                configuration={"settings": {"nested": {"clientSecret": "do-not-store"}}},
            )

        response = self.client.post(
            f"/api/v1/organizations/{self.organization.pk}/identity-providers/",
            {
                "name": "Unsafe API config",
                "provider_type": "oidc",
                "configuration": {"client": {"secret": "do-not-store"}},
            },
            format="json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(IdentityProvider.objects.filter(organization=self.organization).exists())

    def test_organization_admin_cannot_deactivate_shared_user_account(self) -> None:
        target = self.add_member(organization=self.organization, username="shared-user")
        response = self.client.patch(
            f"/api/v1/platform/users/{target.user_id}/lifecycle/",
            {"status": "suspended"},
            format="json",
        )
        self.assertEqual(response.status_code, 403)
        target.user.refresh_from_db()
        self.assertTrue(target.user.is_active)

    def test_org_owner_deactivation_and_platform_admin_reactivation(self) -> None:
        deactivated = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/lifecycle/",
            {"status": "deactivated"},
            format="json",
        )
        self.assertEqual(deactivated.status_code, 200)
        hidden = self.client.get(f"/api/v1/organizations/{self.organization.pk}/")
        self.assertEqual(hidden.status_code, 404)

        platform_user = User.objects.create_user(
            username="platform-admin", password="test-password", email="platform@example.test"
        )
        platform_role = Role.objects.get(code="platform_admin")
        RoleAssignment.objects.create(user=platform_user, role=platform_role)
        self.client.force_login(platform_user)
        reactivated = self.client.patch(
            f"/api/v1/platform/organizations/{self.organization.pk}/lifecycle/",
            {"status": "active"},
            format="json",
        )
        self.assertEqual(reactivated.status_code, 200)
        self.organization.refresh_from_db()
        self.assertEqual(self.organization.status, Organization.Status.ACTIVE)

    def test_pagination_maximum_is_capped(self) -> None:
        for number in range(30):
            self.add_member(organization=self.organization, username=f"bounded-{number:02d}")
        response = self.client.get(
            f"/api/v1/organizations/{self.organization.pk}/members/?limit=1000"
        )
        self.assertEqual(response.status_code, 200)
        self.assertLessEqual(len(response.data["results"]), 100)

    def test_invited_new_user_can_register_with_public_registration_disabled(self) -> None:
        with self.captureOnCommitCallbacks(execute=True):
            invited = self.client.post(
                f"/api/v1/organizations/{self.organization.pk}/invitations/",
                {"email": "new-invitee@example.test", "role": "auditor"},
                format="json",
            )
        self.assertEqual(invited.status_code, 201)
        invitation_token = mail.outbox[-1].body.rsplit(": ", 1)[-1]
        self.client.logout()
        with self.captureOnCommitCallbacks(execute=True):
            registered = self.client.post(
                "/api/v1/users/register/",
                {
                    "organization_id": str(self.organization.pk),
                    "username": "new-invitee",
                    "email": "new-invitee@example.test",
                    "password": "Complex-Password-987!",
                    "invitation_token": invitation_token,
                },
                format="json",
            )
        self.assertEqual(registered.status_code, 202)
        verified = self.client.post(
            "/api/v1/users/verify-email/",
            {
                "token": mail.outbox[-1].body.rsplit(": ", 1)[-1],
            },
            format="json",
        )
        self.assertEqual(verified.status_code, 200)
        member = self.organization.memberships.get(user__username="new-invitee")
        self.assertEqual(member.role, "auditor")
        self.assertEqual(
            OrganizationInvitation.objects.get(pk=invited.data["id"]).status, "accepted"
        )

    def test_existing_unverified_account_can_verify_without_implicit_tenant_join(self) -> None:
        user = User.objects.create_user(
            username="unverified", email="unverified@example.test", password="test-password"
        )
        self.client.force_login(user)
        with self.captureOnCommitCallbacks(execute=True):
            requested = self.client.post(
                "/api/v1/users/me/request-email-verification/", format="json"
            )
        self.assertEqual(requested.status_code, 202)
        token = mail.outbox[-1].body.rsplit(": ", 1)[-1]
        verified = self.client.post("/api/v1/users/verify-email/", {"token": token}, format="json")
        self.assertEqual(verified.status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.email_verified)
        self.assertFalse(user.memberships.exists())

    def test_email_verification_rejects_changed_address_and_expiry(self) -> None:
        user = User.objects.create_user(
            username="email-binding", email="original@example.test", password="test-password"
        )
        self.client.force_login(user)
        with self.captureOnCommitCallbacks(execute=True):
            self.client.post("/api/v1/users/me/request-email-verification/", format="json")
        token = mail.outbox[-1].body.rsplit(": ", 1)[-1]
        user.email = "changed@example.test"
        user.save(update_fields=["email"])
        denied = self.client.post("/api/v1/users/verify-email/", {"token": token}, format="json")
        self.assertEqual(denied.status_code, 404)
        user.email = "original@example.test"
        user.save(update_fields=["email"])
        EmailVerificationChallenge.objects.filter(user=user).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        expired = self.client.post("/api/v1/users/verify-email/", {"token": token}, format="json")
        self.assertEqual(expired.status_code, 404)
        user.refresh_from_db()
        self.assertFalse(user.email_verified)

    def test_invitation_expiry_revocation_and_duplicate_email_fail_closed(self) -> None:
        invitee = User.objects.create_user(
            username="ambiguous",
            email="duplicate@example.test",
            password="test-password",
            email_verified=True,
        )
        User.objects.create_user(
            username="duplicate",
            email="DUPLICATE@example.test",
            password="test-password",
            email_verified=True,
        )
        with self.captureOnCommitCallbacks(execute=True):
            invitation = self.client.post(
                f"/api/v1/organizations/{self.organization.pk}/invitations/",
                {"email": invitee.email, "role": "member"},
                format="json",
            )
        token = mail.outbox[-1].body.rsplit(": ", 1)[-1]
        self.client.force_login(invitee)
        denied = self.client.post("/api/v1/invitations/accept/", {"token": token}, format="json")
        self.assertEqual(denied.status_code, 403)
        OrganizationInvitation.objects.filter(pk=invitation.data["id"]).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        expired = self.client.post("/api/v1/invitations/accept/", {"token": token}, format="json")
        self.assertEqual(expired.status_code, 404)
        self.client.force_login(self.owner)
        revoked = self.client.delete(
            f"/api/v1/organizations/{self.organization.pk}/invitations/{invitation.data['id']}/"
        )
        self.assertEqual(revoked.status_code, 204)
        self.assertEqual(
            OrganizationInvitation.objects.get(pk=invitation.data["id"]).status, "revoked"
        )

    def test_membership_suspension_only_revokes_target_organization(self) -> None:
        member = self.add_member(organization=self.organization, username="multi-org-user")
        OrganizationMembership.objects.create(
            organization=self.other_organization, user=member.user, status="active", role="member"
        )
        suspended = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/members/{member.pk}/",
            {"status": "suspended"},
            format="json",
        )
        self.assertEqual(suspended.status_code, 200)
        self.client.force_login(member.user)
        self.assertEqual(
            self.client.get(f"/api/v1/organizations/{self.organization.pk}/").status_code, 404
        )
        self.assertEqual(
            self.client.get(f"/api/v1/organizations/{self.other_organization.pk}/").status_code, 200
        )
        self.assertTrue(User.objects.get(pk=member.user_id).is_active)

    def test_identity_admin_cannot_suspend_an_owner(self) -> None:
        admin = self.add_member(
            organization=self.organization, username="limited-manager", role="identity_admin"
        )
        self.client.force_login(admin.user)
        owner_membership = self.organization.memberships.get(user=self.owner)
        response = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/members/{owner_membership.pk}/",
            {"status": "suspended"},
            format="json",
        )
        self.assertEqual(response.status_code, 403)
        owner_membership.refresh_from_db()
        self.assertEqual(owner_membership.status, "active")

    def test_custom_role_crud_grants_and_cross_tenant_restrictions(self) -> None:
        created = self.client.post(
            f"/api/v1/organizations/{self.organization.pk}/roles/",
            {
                "code": "directory-reader",
                "name": "Directory reader",
                "scope": "organization",
                "permissions": ["users.read", "members.read"],
            },
            format="json",
        )
        self.assertEqual(created.status_code, 201)
        role_id = created.data["id"]
        member = self.add_member(organization=self.organization, username="custom-role-user")
        assigned = self.client.post(
            f"/api/v1/organizations/{self.organization.pk}/role-assignments/",
            {
                "membership_id": str(member.pk),
                "role_id": role_id,
            },
            format="json",
        )
        self.assertEqual(assigned.status_code, 201)
        self.assertTrue(has_permission(member.user, "users.read", self.organization))
        self.assertFalse(has_permission(member.user, "users.read", self.other_organization))
        self.client.force_login(self.other_owner)
        foreign = self.client.patch(
            f"/api/v1/organizations/{self.other_organization.pk}/roles/{role_id}/",
            {"permissions": ["org.deactivate"]},
            format="json",
        )
        self.assertEqual(foreign.status_code, 404)
        self.client.force_login(self.owner)
        built_in = Role.objects.get(code="org_owner")
        immutable = self.client.patch(
            f"/api/v1/organizations/{self.organization.pk}/roles/{built_in.pk}/",
            {"permissions": []},
            format="json",
        )
        self.assertEqual(immutable.status_code, 400)
        blocked_delete = self.client.delete(
            f"/api/v1/organizations/{self.organization.pk}/roles/{role_id}/"
        )
        self.assertEqual(blocked_delete.status_code, 400)
        self.assertEqual(
            self.client.delete(
                f"/api/v1/organizations/{self.organization.pk}/role-assignments/{assigned.data['id']}/"
            ).status_code,
            204,
        )
        self.assertFalse(has_permission(member.user, "users.read", self.organization))
        self.assertEqual(
            self.client.delete(
                f"/api/v1/organizations/{self.organization.pk}/roles/{role_id}/"
            ).status_code,
            204,
        )

    def test_role_assignment_revocation_rejects_foreign_tenant(self) -> None:
        assignment = RoleAssignment.objects.get(
            user=self.other_owner, organization=self.other_organization
        )
        response = self.client.delete(
            f"/api/v1/organizations/{self.organization.pk}/role-assignments/{assignment.pk}/"
        )
        self.assertEqual(response.status_code, 404)
        self.assertTrue(RoleAssignment.objects.filter(pk=assignment.pk).exists())

    def test_platform_role_revocation_uses_integer_ids_and_requires_authorization(self) -> None:
        assignment = RoleAssignment.objects.create(
            user=self.other_owner, role=Role.objects.get(code="platform_admin")
        )
        url = f"/api/v1/platform/role-assignments/{assignment.pk}/"
        self.assertEqual(self.client.delete(url).status_code, 403)
        self.assertTrue(RoleAssignment.objects.filter(pk=assignment.pk).exists())
        administrator = User.objects.create_superuser(
            username="revoke-platform-admin", password="long-test-password"
        )
        self.client.force_login(administrator)
        self.assertEqual(self.client.delete(url).status_code, 204)
        self.assertFalse(RoleAssignment.objects.filter(pk=assignment.pk).exists())
        self.assertEqual(self.client.delete(url).status_code, 404)
        self.assertTrue(
            AuditEvent.objects.filter(
                event_type="authorization.platform_role.revoked",
                resource_id=str(assignment.pk),
            ).exists()
        )

    def test_email_verification_reissue_replaces_token_and_prevents_replay(self) -> None:
        user = User.objects.create_user(
            username="reissue-email", email="reissue@example.test", password="long-test-password"
        )
        self.client.force_login(user)
        tokens = []
        for _ in range(2):
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post("/api/v1/users/me/request-email-verification/")
            self.assertEqual(response.status_code, 202)
            tokens.append(mail.outbox[-1].body.rsplit(": ", 1)[-1])
        self.assertNotEqual(tokens[0], tokens[1])
        challenge = EmailVerificationChallenge.objects.get(user=user, consumed_at__isnull=True)
        self.assertNotEqual(challenge.token_digest, tokens[1])
        self.assertEqual(challenge.email, user.email)
        self.assertEqual(challenge.purpose, "email")
        self.assertIsNone(challenge.organization_id)
        endpoint = "/api/v1/users/verify-email/"
        self.assertEqual(
            self.client.post(endpoint, {"token": tokens[0]}, format="json").status_code, 404
        )
        self.assertEqual(
            self.client.post(endpoint, {"token": tokens[1]}, format="json").status_code, 200
        )
        self.assertEqual(
            self.client.post(endpoint, {"token": tokens[1]}, format="json").status_code, 404
        )
        user.refresh_from_db()
        self.assertTrue(user.email_verified)
        self.assertFalse(user.memberships.exists())

    def test_custom_roles_cannot_grant_platform_or_unheld_permissions(self) -> None:
        admin = self.add_member(
            organization=self.organization, username="role-editor", role="admin"
        )
        self.client.force_login(admin.user)
        for code in ("*", "platform.users.manage", "org.deactivate"):
            response = self.client.post(
                f"/api/v1/organizations/{self.organization.pk}/roles/",
                {
                    "code": "elevated",
                    "name": "Elevated",
                    "scope": "organization",
                    "permissions": [code],
                },
                format="json",
            )
            self.assertIn(response.status_code, (400, 403))
        self.assertFalse(Role.objects.filter(organization=self.organization).exists())

    def test_domains_settings_policy_and_provider_record_workflows(self) -> None:
        root = f"/api/v1/organizations/{self.organization.pk}"
        created = self.client.post(
            root + "/domains/",
            {
                "domain": "Example.TEST.",
                "registration_enabled": True,
            },
            format="json",
        )
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.data["domain"], "example.test")
        self.assertEqual(
            self.client.patch(
                root + "/settings/",
                {
                    "settings": {"locale": "en"},
                },
                format="json",
            ).status_code,
            200,
        )
        policy = self.client.patch(
            root + "/authentication-policy/",
            {
                "self_registration_enabled": True,
                "session_timeout_minutes": 30,
            },
            format="json",
        )
        self.assertEqual(policy.status_code, 200)
        self.assertEqual(
            self.client.patch(
                root + "/authentication-policy/",
                {
                    "mfa_required": True,
                },
                format="json",
            ).status_code,
            400,
        )
        provider = self.client.post(
            root + "/identity-providers/",
            {
                "name": "OIDC connection record",
                "provider_type": "oidc",
                "configuration": {"issuer": "https://idp.example.test"},
            },
            format="json",
        )
        self.assertEqual(provider.status_code, 201)
        self.assertEqual(provider.data["status"], "draft")
        provider_url = root + f"/identity-providers/{provider.data['id']}/"
        self.assertEqual(self.client.get(provider_url).status_code, 200)
        self.assertEqual(
            self.client.patch(provider_url, {"name": "Renamed"}, format="json").status_code, 200
        )
        self.assertEqual(self.client.delete(provider_url).status_code, 204)
        self.assertEqual(IdentityProvider.objects.get(pk=provider.data["id"]).status, "inactive")
        history = self.client.get(root + "/audit-events/")
        self.assertEqual(history.status_code, 200)
        self.assertGreater(history.data["count"], 4)

    def test_verified_email_policy_and_session_age_are_enforced(self) -> None:
        self.owner.email_verified = False
        self.owner.save(update_fields=["email_verified"])
        self.assertEqual(
            self.client.get(f"/api/v1/organizations/{self.organization.pk}/").status_code, 403
        )
        self.owner.email_verified = True
        self.owner.save(update_fields=["email_verified"])
        session = self.client.session
        session["iam_authenticated_at"] = (timezone.now() - timedelta(hours=2)).timestamp()
        session.save()
        self.assertEqual(
            self.client.get(f"/api/v1/organizations/{self.organization.pk}/").status_code, 403
        )

    def test_actual_session_suspension_does_not_revive_after_reactivation(self) -> None:
        member = self.add_member(organization=self.organization, username="session-revocation")
        target_client = APIClient()
        target_client.force_login(member.user)
        admin = User.objects.create_superuser(
            username="lifecycle-superuser", password="test-password", email="super@example.test"
        )
        self.client.force_login(admin)
        url = f"/api/v1/platform/users/{member.user_id}/lifecycle/"
        self.assertEqual(
            self.client.patch(url, {"status": "suspended"}, format="json").status_code, 200
        )
        self.assertEqual(
            self.client.patch(url, {"status": "active"}, format="json").status_code, 200
        )
        self.assertEqual(target_client.get("/api/v1/users/me/").status_code, 403)

    def test_local_session_requires_csrf_and_supports_normal_user_login_logout(self) -> None:
        client = APIClient(enforce_csrf_checks=True)
        denied = client.post(
            "/api/v1/auth/session/",
            {
                "username": "owner",
                "password": "long-test-password",
            },
            format="json",
        )
        self.assertEqual(denied.status_code, 403)
        csrf = client.get("/api/v1/auth/session/")
        self.assertEqual(csrf.status_code, 200)
        logged_in = client.post(
            "/api/v1/auth/session/",
            {
                "username": "owner",
                "password": "long-test-password",
            },
            format="json",
            HTTP_X_CSRFTOKEN=csrf.data["csrf_token"],
        )
        self.assertEqual(logged_in.status_code, 200)
        self.assertEqual(client.get("/api/v1/users/me/").status_code, 200)
        new_csrf = client.cookies["csrftoken"].value
        self.assertEqual(
            client.delete("/api/v1/auth/session/", HTTP_X_CSRFTOKEN=new_csrf).status_code, 204
        )
        self.assertEqual(client.get("/api/v1/users/me/").status_code, 403)
        with override_settings(IAM_LOCAL_LOGIN_ENABLED=False):
            self.assertEqual(client.get("/api/v1/auth/session/").status_code, 404)


class Phase2AuditAndAuthorizationTests(TestCase):
    def test_audit_records_reject_sensitive_fields_and_are_immutable(self) -> None:
        event = AuditEvent.objects.create(
            event_type="test.event",
            resource_type="test",
            metadata={"status": "active"},
        )
        event.event_type = "changed"
        with self.assertRaises(DjangoValidationError):
            event.save()
        with self.assertRaises(DjangoValidationError):
            AuditEvent.objects.create(
                event_type="unsafe.event",
                resource_type="test",
                metadata={"nested": {"accessToken": "must-not-be-audit-logged"}},
            )
