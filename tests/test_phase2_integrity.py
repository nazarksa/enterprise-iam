from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import contextmanager
from importlib import import_module
from threading import Event
from uuid import uuid4

from django.core.exceptions import ValidationError
from django.db import DatabaseError, IntegrityError, connection, connections, transaction
from django.test import TestCase

from apps.audit.models import AuditEvent
from apps.authorization.models import Permission, Role, RoleAssignment, RolePermission
from apps.integrations.models import Application
from apps.organizations.models import Organization, OrganizationMembership
from apps.users.models import User


class Phase2IntegrityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(username="integrity", email="integrity@example.test")
        cls.other_user = User.objects.create_user(username="other", email="other@example.test")
        cls.organization = Organization.objects.create(slug="integrity", name="Integrity")
        cls.other_organization = Organization.objects.create(slug="other", name="Other")
        cls.membership = OrganizationMembership.objects.create(
            user=cls.user, organization=cls.organization
        )
        cls.application = Application.objects.create(
            organization=cls.organization, slug="app", name="App", protocol="oidc"
        )
        cls.role = Role.objects.create(
            code="custom", name="Custom", scope="organization", organization=cls.organization
        )

    def assignment(self, **overrides):
        values = {
            "user": self.user,
            "role": self.role,
            "organization": self.organization,
            "membership": self.membership,
        }
        values.update(overrides)
        return RoleAssignment(**values)

    def reject_sql(self, sql, params=()):
        with self.assertRaises(IntegrityError), transaction.atomic(), connection.cursor() as cursor:
            cursor.execute(sql, params)

    def test_assignment_membership_reference_updates_are_rejected(self):
        RoleAssignment.objects.bulk_create([self.assignment()])
        for field, value in (
            ("user_id", self.other_user.pk),
            ("organization_id", self.other_organization.pk),
        ):
            with self.subTest(field=field), self.assertRaises(IntegrityError), transaction.atomic():
                OrganizationMembership.objects.filter(pk=self.membership.pk).update(
                    **{field: value}
                )

    def test_assignment_application_reference_update_is_rejected(self):
        role = Role.objects.get(code="application_operator", organization__isnull=True)
        RoleAssignment.objects.bulk_create(
            [self.assignment(role=role, application=self.application)]
        )
        self.reject_sql(
            "UPDATE integrations_application SET organization_id = %s WHERE id = %s",
            [self.other_organization.pk, self.application.pk],
        )

    def test_assignment_role_reference_updates_are_rejected(self):
        RoleAssignment.objects.bulk_create([self.assignment()])
        for field, value in (
            ("scope", "application"),
            ("organization_id", self.other_organization.pk),
            ("organization_id", None),
        ):
            with self.subTest(field=field), self.assertRaises(IntegrityError), transaction.atomic():
                Role.objects.filter(pk=self.role.pk).update(**{field: value})

    def test_assignment_bulk_writes_reject_tenant_user_and_scope_mismatches(self):
        for overrides in (
            {"user": self.other_user},
            {"organization": self.other_organization},
            {"application": self.application},
            {"role": Role.objects.get(code="platform_admin")},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(IntegrityError), transaction.atomic():
                    RoleAssignment.objects.bulk_create([self.assignment(**overrides)])

    def test_assignment_raw_updates_reject_mismatches(self):
        assignment = RoleAssignment.objects.bulk_create([self.assignment()])[0]
        self.reject_sql(
            "UPDATE authorization_roleassignment SET user_id = %s WHERE id = %s",
            [self.other_user.pk, assignment.pk],
        )

    def test_invalid_role_shapes_are_rejected_by_database(self):
        for scope, organization in (("unknown", None), ("platform", self.organization)):
            with self.subTest(scope=scope), self.assertRaises(IntegrityError), transaction.atomic():
                Role.objects.bulk_create(
                    [Role(code="bad", name="Bad", scope=scope, organization=organization)]
                )

    def test_invalid_role_shape_is_rejected_by_model_validation(self):
        with self.assertRaises(ValidationError):
            Role.objects.create(
                code="bad", name="Bad", scope="platform", organization=self.organization
            )

    def test_permission_scope_and_wildcard_shape_are_rejected(self):
        Permission.objects.filter(code="*").delete()
        for code, scope in (
            ("invalid", "unknown"),
            ("*", "organization"),
            ("applications.*", "application"),
            ("platform.disguised", "organization"),
        ):
            with self.subTest(code=code), self.assertRaises(IntegrityError), transaction.atomic():
                Permission.objects.bulk_create(
                    [Permission(code=code, description=code, scope=scope)]
                )

    def test_role_permission_scope_matrix(self):
        roles = {
            scope: Role.objects.create(code=f"matrix_{scope}", name=scope, scope=scope)
            for scope in ("platform", "organization", "application")
        }
        permissions = {
            scope: Permission.objects.create(code=f"matrix.{scope}", description=scope, scope=scope)
            for scope in roles
        }
        compatible = {
            ("platform", "platform"),
            ("organization", "organization"),
            ("organization", "application"),
            ("application", "application"),
        }
        for role_scope, role in roles.items():
            for permission_scope, permission in permissions.items():
                with self.subTest(role=role_scope, permission=permission_scope):
                    if (role_scope, permission_scope) in compatible:
                        RolePermission.objects.bulk_create(
                            [RolePermission(role=role, permission=permission)]
                        )
                    else:
                        with self.assertRaises(IntegrityError), transaction.atomic():
                            RolePermission.objects.bulk_create(
                                [RolePermission(role=role, permission=permission)]
                            )

    def test_tenant_role_cannot_receive_platform_or_wildcard_grants(self):
        for code in ("*", "platform.users.manage"):
            permission = Permission.objects.get(code=code)
            with self.subTest(code=code), self.assertRaises(IntegrityError), transaction.atomic():
                RolePermission.objects.bulk_create(
                    [RolePermission(role=self.role, permission=permission)]
                )

    def test_role_permission_model_validation_rejects_escalation(self):
        with self.assertRaises(ValidationError):
            RolePermission.objects.create(
                role=self.role, permission=Permission.objects.get(code="*")
            )

    def test_grant_reference_scope_updates_are_rejected(self):
        permission = Permission.objects.create(
            code="custom.read", description="Read", scope="organization"
        )
        RolePermission.objects.bulk_create([RolePermission(role=self.role, permission=permission)])
        self.reject_sql(
            "UPDATE authorization_permission SET scope = 'platform' WHERE id = %s", [permission.pk]
        )
        self.reject_sql(
            "UPDATE authorization_role SET scope = 'platform', organization_id = NULL "
            "WHERE id = %s",
            [self.role.pk],
        )

    def test_grant_raw_update_rejects_escalation(self):
        grant = RolePermission.objects.create(
            role=self.role, permission=Permission.objects.get(code="org.read")
        )
        self.reject_sql(
            "UPDATE authorization_rolepermission SET permission_id = %s WHERE id = %s",
            [Permission.objects.get(code="*").pk, grant.pk],
        )

    def test_permission_code_update_cannot_disguise_a_privileged_grant(self):
        permission = Permission.objects.create(
            code="custom.read", description="Read", scope="organization"
        )
        RolePermission.objects.create(role=self.role, permission=permission)
        for code in ("*", "custom.*", "platform.disguised"):
            with self.subTest(code=code):
                self.reject_sql(
                    "UPDATE authorization_permission SET code = %s WHERE id = %s",
                    [code, permission.pk],
                )

    def test_global_templates_and_valid_tenant_grants_keep_working(self):
        for code in ("org_owner", "org_admin", "application_admin"):
            self.assertTrue(
                RolePermission.objects.filter(
                    role__code=code, permission__code="applications.access"
                ).exists()
            )
        RolePermission.objects.create(
            role=self.role, permission=Permission.objects.get(code="applications.access")
        )
        self.assignment().save()
        self.assignment(role=Role.objects.get(code="org_owner")).save()
        RoleAssignment.objects.create(user=self.user, role=Role.objects.get(code="platform_admin"))
        self.assignment(
            role=Role.objects.get(code="application_operator"), application=self.application
        ).save()

    def test_unreferenced_reference_changes_and_non_key_updates_keep_working(self):
        OrganizationMembership.objects.filter(pk=self.membership.pk).update(user=self.other_user)
        Application.objects.filter(pk=self.application.pk).update(
            organization=self.other_organization
        )
        Role.objects.filter(pk=self.role.pk).update(scope="application")
        Role.objects.filter(pk=self.role.pk).update(name="Renamed")

    def test_audit_model_still_rejects_mutation(self):
        event = AuditEvent.objects.create(event_type="created", resource_type="test")
        event.event_type = "tampered"
        with self.assertRaises(ValidationError):
            event.save()
        with self.assertRaises(ValidationError):
            event.delete()

    def test_audit_queryset_update_and_delete_are_rejected(self):
        event = AuditEvent.objects.create(event_type="created", resource_type="test")
        with self.assertRaises(IntegrityError), transaction.atomic():
            AuditEvent.objects.filter(pk=event.pk).update(event_type="tampered")
        with self.assertRaises(IntegrityError), transaction.atomic():
            AuditEvent.objects.filter(pk=event.pk).delete()
        event.refresh_from_db()
        self.assertEqual(event.event_type, "created")

    def test_audit_raw_update_delete_and_truncate_are_rejected(self):
        event = AuditEvent.objects.create(event_type="created", resource_type="test")
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        for statement in (
            "UPDATE audit_auditevent SET metadata = '{}'::jsonb",
            "DELETE FROM audit_auditevent",
            "TRUNCATE TABLE audit_auditevent",
            "TRUNCATE TABLE audit_auditevent CASCADE",
            "DELETE FROM audit_auditevent WHERE FALSE",
        ):
            with self.subTest(statement=statement):
                self.reject_sql(statement)
        self.assertTrue(AuditEvent.objects.filter(pk=event.pk).exists())

    def test_audit_insert_read_and_transaction_rollback_keep_working(self):
        with transaction.atomic():
            event = AuditEvent.objects.create(event_type="created", resource_type="test")
            self.assertEqual(AuditEvent.objects.get(pk=event.pk).event_type, "created")
            transaction.set_rollback(True)
        self.assertFalse(AuditEvent.objects.filter(pk=event.pk).exists())

    def test_audit_bulk_update_is_rejected(self):
        event = AuditEvent.objects.create(event_type="created", resource_type="test")
        event.event_type = "tampered"
        with self.assertRaises(IntegrityError), transaction.atomic():
            AuditEvent.objects.bulk_update([event], ["event_type"])

    def test_audit_reference_hard_deletion_cannot_rewrite_events(self):
        actor = User.objects.create_user(username="audit-only")
        organization = Organization.objects.create(slug="audit-only", name="Audit only")
        event = AuditEvent.objects.create(
            actor=actor, organization=organization, event_type="created", resource_type="test"
        )
        for reference in (actor, organization):
            with self.subTest(reference=type(reference).__name__):
                with self.assertRaises(IntegrityError), transaction.atomic():
                    reference.delete()
        event.refresh_from_db()
        self.assertEqual(event.actor_id, actor.pk)
        self.assertEqual(event.organization_id, organization.pk)

    def test_reference_migration_backfills_existing_assignments_and_grants(self):
        assignment = RoleAssignment.objects.bulk_create([self.assignment()])[0]
        grant = RolePermission.objects.create(
            role=self.role, permission=Permission.objects.get(code="applications.access")
        )
        migration = import_module("apps.authorization.migrations.0004_reference_integrity")
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            cursor.execute(migration.REVERSE_SQL)
            cursor.execute(migration.FORWARD_SQL)
        self.assertTrue(RoleAssignment.objects.filter(pk=assignment.pk).exists())
        self.assertTrue(RolePermission.objects.filter(pk=grant.pk).exists())
        self.reject_sql(
            "UPDATE organizations_organizationmembership SET user_id = %s WHERE id = %s",
            [self.other_user.pk, self.membership.pk],
        )

    def test_reference_migration_refuses_existing_corruption(self):
        RoleAssignment.objects.bulk_create([self.assignment()])
        migration = import_module("apps.authorization.migrations.0004_reference_integrity")
        with self.assertRaises(IntegrityError), transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            cursor.execute(migration.REVERSE_SQL)
            cursor.execute(
                "UPDATE organizations_organizationmembership SET user_id = %s WHERE id = %s",
                [self.other_user.pk, self.membership.pk],
            )
            cursor.execute(migration.FORWARD_SQL)

    def assert_reference_write_waits(self, sql, params):
        def reference_write():
            other = connections["default"].copy()
            try:
                other.ensure_connection()
                other.set_autocommit(False)
                with other.cursor() as cursor:
                    cursor.execute("SET LOCAL lock_timeout = '500ms'")
                    cursor.execute(sql, params)
                return None
            except DatabaseError as exc:
                return exc.__cause__.sqlstate
            finally:
                other.rollback()
                other.close()

        with ThreadPoolExecutor(max_workers=1) as executor:
            self.assertEqual(executor.submit(reference_write).result(timeout=10), "55P03")

    def test_concurrent_role_scope_write_waits_for_assignment(self):
        role = Role.objects.get(code="application_operator")
        RoleAssignment.objects.bulk_create(
            [self.assignment(role=role, application=self.application)]
        )
        self.assert_reference_write_waits(
            "UPDATE authorization_role SET scope = 'organization' WHERE id = %s", [role.pk]
        )

    def test_concurrent_permission_scope_write_waits_for_grant(self):
        permission = Permission.objects.get(code="org.read")
        RolePermission.objects.bulk_create([RolePermission(role=self.role, permission=permission)])
        self.assert_reference_write_waits(
            "UPDATE authorization_permission SET scope = 'application' WHERE id = %s",
            [permission.pk],
        )

    @contextmanager
    def committed_references(self):
        keys = ("user", "other_user", "org", "other_org", "membership", "app", "role", "permission")
        refs = {key: uuid4() for key in keys}
        other = connection.copy()
        try:
            with other.cursor() as cursor:
                for key in ("user", "other_user"):
                    cursor.execute(
                        "INSERT INTO iam_user "
                        "(id, username, password, first_name, last_name, email, "
                        "is_superuser, is_staff, is_active, date_joined, created_at, updated_at, "
                        "lifecycle_status, email_verified, session_version) "
                        "VALUES (%s, %s, '', '', '', '', FALSE, FALSE, TRUE, NOW(), NOW(), NOW(), "
                        "'active', FALSE, 1)",
                        [refs[key], str(refs[key])],
                    )
                for key in ("org", "other_org"):
                    cursor.execute(
                        "INSERT INTO organizations_organization (id, slug, name, description, "
                        "website, contact_email, status, settings, created_at, updated_at) "
                        "VALUES (%s, %s, 'Race', '', '', '', 'active', '{}', NOW(), NOW())",
                        [refs[key], str(refs[key])],
                    )
                cursor.execute(
                    "INSERT INTO organizations_organizationmembership "
                    "(id, user_id, organization_id, status, role, permissions, "
                    "created_at, updated_at) "
                    "VALUES (%s, %s, %s, 'active', 'member', '[]', NOW(), NOW())",
                    [refs["membership"], refs["user"], refs["org"]],
                )
                cursor.execute(
                    "INSERT INTO integrations_application (id, organization_id, slug, name, "
                    "protocol, status, external_id, created_at, updated_at) "
                    "VALUES (%s, %s, 'race', 'Race', 'oidc', 'active', '', NOW(), NOW())",
                    [refs["app"], refs["org"]],
                )
                cursor.execute(
                    "INSERT INTO authorization_role (id, organization_id, code, name, description, "
                    "scope, is_system, created_at, updated_at) "
                    "VALUES (%s, %s, 'race', 'Race', '', 'organization', FALSE, NOW(), NOW())",
                    [refs["role"], refs["org"]],
                )
                cursor.execute(
                    "INSERT INTO authorization_permission (id, code, description, scope, "
                    "created_at, updated_at) VALUES (%s, %s, 'Race', 'organization', NOW(), NOW())",
                    [refs["permission"], str(refs["permission"])],
                )
            yield other, refs
        finally:
            other.rollback()
            other.set_autocommit(True)
            with other.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM authorization_roleassignment WHERE role_id = %s", [refs["role"]]
                )
                cursor.execute(
                    "DELETE FROM authorization_rolepermission WHERE role_id = %s", [refs["role"]]
                )
                for table, key in (
                    ("authorization_role", "role"),
                    ("authorization_permission", "permission"),
                    ("integrations_application", "app"),
                    ("organizations_organizationmembership", "membership"),
                    ("organizations_organization", "org"),
                    ("organizations_organization", "other_org"),
                    ("iam_user", "user"),
                    ("iam_user", "other_user"),
                ):
                    cursor.execute(f"DELETE FROM {table} WHERE id = %s", [refs[key]])
            other.close()

    def assert_committed_race_rejected(self, first, second):
        started = Event()

        def second_write():
            other = connections["default"].copy()
            try:
                other.ensure_connection()
                other.set_autocommit(False)
                with other.cursor() as cursor:
                    cursor.execute("SET LOCAL lock_timeout = '3s'")
                    started.set()
                    cursor.execute(*second)
                return None
            except DatabaseError as exc:
                return exc.__cause__.sqlstate
            finally:
                other.rollback()
                other.close()

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(second_write)
            try:
                self.assertTrue(started.wait(timeout=5))
                with self.assertRaises(TimeoutError):
                    future.result(timeout=0.1)
            finally:
                first.commit()
            self.assertEqual(future.result(timeout=5), "23503")

    def test_concurrent_reference_and_assignment_writes_cannot_both_commit(self):
        for reference in (
            "membership_user",
            "membership_org",
            "application_org",
            "role_org",
            "role_scope",
        ):
            for reference_first in (True, False):
                with self.subTest(reference=reference, reference_first=reference_first):
                    with self.committed_references() as (first, refs):
                        is_app = reference == "application_org"
                        if is_app:
                            with first.cursor() as cursor:
                                cursor.execute(
                                    "UPDATE authorization_role SET scope = 'application' "
                                    "WHERE id = %s",
                                    [refs["role"]],
                                )
                        changes = {
                            "membership_user": (
                                "UPDATE organizations_organizationmembership "
                                "SET user_id = %s WHERE id = %s",
                                [refs["other_user"], refs["membership"]],
                            ),
                            "membership_org": (
                                "UPDATE organizations_organizationmembership "
                                "SET organization_id = %s WHERE id = %s",
                                [refs["other_org"], refs["membership"]],
                            ),
                            "application_org": (
                                "UPDATE integrations_application "
                                "SET organization_id = %s WHERE id = %s",
                                [refs["other_org"], refs["app"]],
                            ),
                            "role_org": (
                                "UPDATE authorization_role SET organization_id = %s WHERE id = %s",
                                [refs["other_org"], refs["role"]],
                            ),
                            "role_scope": (
                                "UPDATE authorization_role SET scope = 'application' WHERE id = %s",
                                [refs["role"]],
                            ),
                        }
                        assignment = (
                            "INSERT INTO authorization_roleassignment (role_id, user_id, "
                            "organization_id, membership_id, application_id, created_at) "
                            "VALUES (%s, %s, %s, %s, %s, NOW())",
                            [
                                refs["role"],
                                refs["user"],
                                refs["org"],
                                refs["membership"],
                                refs["app"] if is_app else None,
                            ],
                        )
                        writes = (changes[reference], assignment)
                        if not reference_first:
                            writes = writes[::-1]
                        first.set_autocommit(False)
                        with first.cursor() as cursor:
                            cursor.execute(*writes[0])
                        self.assert_committed_race_rejected(first, writes[1])

    def test_concurrent_reference_and_grant_writes_cannot_both_commit(self):
        for reference in ("role", "permission"):
            for reference_first in (True, False):
                with self.subTest(reference=reference, reference_first=reference_first):
                    with self.committed_references() as (first, refs):
                        change = (
                            f"UPDATE authorization_{reference} SET scope = 'application' "
                            "WHERE id = %s",
                            [refs[reference]],
                        )
                        grant = (
                            "INSERT INTO authorization_rolepermission (role_id, permission_id) "
                            "VALUES (%s, %s)",
                            [refs["role"], refs["permission"]],
                        )
                        writes = (change, grant) if reference_first else (grant, change)
                        first.set_autocommit(False)
                        with first.cursor() as cursor:
                            cursor.execute(*writes[0])
                        self.assert_committed_race_rejected(first, writes[1])
