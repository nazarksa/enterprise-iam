from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import contextmanager
from importlib import import_module
from threading import Event
from uuid import uuid4

from django.db import DatabaseError, IntegrityError, connection, connections, transaction
from django.test import TestCase

from apps.organizations.models import Organization, OrganizationMembership
from apps.saml.models import SamlConnection, SamlIdentityBinding
from apps.users.models import User

INSERT_BINDING_SQL = (
    "INSERT INTO saml_samlidentitybinding "
    "(id, connection_id, membership_id, name_id_format, subject_digest, encrypted_name_id, "
    "active, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, %s, TRUE, NOW(), NOW())"
)


class SamlBindingIntegrityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(username="saml-integrity")
        cls.other_user = User.objects.create_user(username="saml-other")
        cls.organization = Organization.objects.create(slug="saml-integrity", name="Integrity")
        cls.other_organization = Organization.objects.create(slug="saml-other", name="Other")
        cls.membership = OrganizationMembership.objects.create(
            user=cls.user, organization=cls.organization
        )
        cls.other_membership = OrganizationMembership.objects.create(
            user=cls.other_user, organization=cls.other_organization
        )
        cls.connection = cls.make_connection(cls.organization, "integrity")
        cls.other_connection = cls.make_connection(cls.other_organization, "other")

    @staticmethod
    def make_connection(organization, name):
        return SamlConnection.objects.create(
            organization=organization,
            name=name,
            entity_id=f"https://sp.example.test/{name}/metadata",
            acs_url=f"https://sp.example.test/{name}/acs",
            slo_url=f"https://sp.example.test/{name}/slo",
            idp_entity_id="https://idp.example.test/metadata",
            idp_sso_url="https://idp.example.test/sso",
        )

    def binding(self, **overrides):
        values = {
            "connection": self.connection,
            "membership": self.membership,
            "name_id_format": self.connection.name_id_format,
            "subject_digest": uuid4().hex * 2,
            "encrypted_name_id": "encrypted-name-id",
        }
        values.update(overrides)
        return SamlIdentityBinding(**values)

    def insert_sql(self, **overrides):
        binding = self.binding(**overrides)
        return INSERT_BINDING_SQL, [
            binding.pk,
            binding.connection_id,
            binding.membership_id,
            binding.name_id_format,
            binding.subject_digest,
            binding.encrypted_name_id,
        ]

    def reject_sql(self, sql, params=(), sqlstate=None):
        with self.assertRaises(IntegrityError) as error, transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(sql, params)
        if sqlstate:
            self.assertEqual(error.exception.__cause__.sqlstate, sqlstate)

    def test_valid_raw_and_bulk_bindings_populate_database_only_snapshots(self):
        SamlIdentityBinding.objects.bulk_create([self.binding()])
        with connection.cursor() as cursor:
            cursor.execute(*self.insert_sql())
            cursor.execute("SELECT iam_organization_id, iam_user_id FROM saml_samlidentitybinding")
            self.assertEqual(
                cursor.fetchall(),
                [(self.organization.pk, self.user.pk), (self.organization.pk, self.user.pk)],
            )
        self.assertNotIn("iam_user_id", {f.name for f in SamlIdentityBinding._meta.fields})
        self.assertNotIn("iam_organization_id", {f.name for f in SamlIdentityBinding._meta.fields})

    def test_cross_tenant_raw_and_bulk_inserts_are_rejected(self):
        for overrides in (
            {"membership": self.other_membership},
            {"connection": self.other_connection},
        ):
            with self.subTest(overrides=overrides):
                self.reject_sql(*self.insert_sql(**overrides), sqlstate="23503")
                with self.assertRaises(IntegrityError), transaction.atomic():
                    SamlIdentityBinding.objects.bulk_create([self.binding(**overrides)])

    def test_insert_cannot_spoof_database_only_snapshots(self):
        sql = (
            "INSERT INTO saml_samlidentitybinding "
            "(id, connection_id, membership_id, name_id_format, subject_digest, encrypted_name_id, "
            "iam_organization_id, iam_user_id, active, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, TRUE, NOW(), NOW())"
        )
        _, params = self.insert_sql()
        with connection.cursor() as cursor:
            cursor.execute(sql, [*params, self.other_organization.pk, self.other_user.pk])
            cursor.execute(
                "SELECT iam_organization_id, iam_user_id FROM saml_samlidentitybinding "
                "WHERE id = %s",
                [params[0]],
            )
            self.assertEqual(cursor.fetchone(), (self.organization.pk, self.user.pk))
        _, params = self.insert_sql(membership=self.other_membership)
        self.reject_sql(
            sql, [*params, self.other_organization.pk, self.other_user.pk], sqlstate="23503"
        )

    def test_missing_references_report_foreign_key_violations(self):
        for field in ("connection_id", "membership_id"):
            with self.subTest(field=field):
                self.reject_sql(*self.insert_sql(**{field: uuid4()}), sqlstate="23503")

    def test_raw_and_bulk_binding_retargets_are_rejected(self):
        binding = self.binding()
        binding.save()
        same_tenant_membership = OrganizationMembership.objects.create(
            user=self.other_user, organization=self.organization
        )
        same_tenant_connection = self.make_connection(self.organization, "same-tenant")
        for field, value in (
            ("membership_id", self.other_membership.pk),
            ("connection_id", self.other_connection.pk),
            ("membership_id", same_tenant_membership.pk),
            ("connection_id", same_tenant_connection.pk),
            ("name_id_format", "another-format"),
            ("subject_digest", "0" * 64),
        ):
            with self.subTest(field=field, value=value):
                self.reject_sql(
                    f"UPDATE saml_samlidentitybinding SET {field} = %s WHERE id = %s",
                    [value, binding.pk],
                    sqlstate="23514",
                )
                candidate = SamlIdentityBinding.objects.get(pk=binding.pk)
                setattr(candidate, field, value)
                with self.assertRaises(IntegrityError), transaction.atomic():
                    SamlIdentityBinding.objects.bulk_update([candidate], [field])

    def test_reference_tenant_and_user_updates_cannot_retarget_even_inactive_bindings(self):
        binding = self.binding()
        binding.save()
        for active in (True, False):
            SamlIdentityBinding.objects.filter(pk=binding.pk).update(active=active)
            for table, field, value, pk in (
                (
                    "saml_samlconnection",
                    "organization_id",
                    self.other_organization.pk,
                    self.connection.pk,
                ),
                (
                    "organizations_organizationmembership",
                    "organization_id",
                    self.other_organization.pk,
                    self.membership.pk,
                ),
                (
                    "organizations_organizationmembership",
                    "user_id",
                    self.other_user.pk,
                    self.membership.pk,
                ),
            ):
                with self.subTest(active=active, table=table, field=field):
                    self.reject_sql(
                        f"UPDATE {table} SET {field} = %s WHERE id = %s",
                        [value, pk],
                        sqlstate="23503",
                    )

    def test_snapshot_updates_are_rejected(self):
        binding = self.binding()
        binding.save()
        for field, value in (
            ("iam_organization_id", self.other_organization.pk),
            ("iam_user_id", self.other_user.pk),
            ("iam_user_id", None),
        ):
            with self.subTest(field=field, value=value):
                self.reject_sql(
                    f"UPDATE saml_samlidentitybinding SET {field} = %s WHERE id = %s",
                    [value, binding.pk],
                    sqlstate="23514",
                )

    def test_ciphertext_rotation_and_deactivation_keep_working(self):
        binding = self.binding()
        binding.save()
        binding.encrypted_name_id = "re-encrypted-same-name-id"
        binding.active = False
        binding.save()
        binding.refresh_from_db()
        self.assertEqual(binding.encrypted_name_id, "re-encrypted-same-name-id")
        self.assertFalse(binding.active)
        self.assertEqual(binding.membership_id, self.membership.pk)

    def test_non_key_reference_updates_keep_working(self):
        self.binding().save()
        OrganizationMembership.objects.filter(pk=self.membership.pk).update(status="suspended")
        SamlConnection.objects.filter(pk=self.connection.pk).update(name="Renamed")
        OrganizationMembership.objects.filter(pk=self.other_membership.pk).update(user=self.user)
        SamlConnection.objects.filter(pk=self.other_connection.pk).update(
            organization=self.organization
        )

    def test_pre_migration_schema_permits_unsafe_writes(self):
        migration = import_module("apps.saml.migrations.0003_binding_reference_integrity")
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            cursor.execute(migration.REVERSE_SQL)
            cursor.execute(*self.insert_sql(membership=self.other_membership))
            cursor.execute(*self.insert_sql())
            SamlIdentityBinding.objects.bulk_create(
                [self.binding(membership=self.other_membership)]
            )
            cursor.execute(
                "UPDATE organizations_organizationmembership SET user_id = %s WHERE id = %s",
                [self.other_user.pk, self.membership.pk],
            )
            cursor.execute(
                "UPDATE organizations_organizationmembership SET user_id = %s, "
                "organization_id = %s WHERE id = %s",
                [self.user.pk, self.other_organization.pk, self.membership.pk],
            )
            cursor.execute(
                "UPDATE saml_samlconnection SET organization_id = %s WHERE id = %s",
                [self.other_organization.pk, self.connection.pk],
            )
            self.assertEqual(SamlIdentityBinding.objects.count(), 3)
            transaction.set_rollback(True)

    def test_migration_backfills_existing_bindings_and_is_reversible(self):
        binding = self.binding()
        binding.save()
        migration = import_module("apps.saml.migrations.0003_binding_reference_integrity")
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            cursor.execute(migration.REVERSE_SQL)
            cursor.execute(migration.FORWARD_SQL)
            cursor.execute(
                "SELECT iam_organization_id, iam_user_id FROM saml_samlidentitybinding "
                "WHERE id = %s",
                [binding.pk],
            )
            self.assertEqual(cursor.fetchone(), (self.organization.pk, self.user.pk))
        self.reject_sql(
            "UPDATE organizations_organizationmembership SET user_id = %s WHERE id = %s",
            [self.other_user.pk, self.membership.pk],
            sqlstate="23503",
        )

    def test_migration_refuses_existing_cross_tenant_bindings(self):
        migration = import_module("apps.saml.migrations.0003_binding_reference_integrity")
        with self.assertRaises(IntegrityError), transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
                cursor.execute(migration.REVERSE_SQL)
                cursor.execute(*self.insert_sql(membership=self.other_membership))
                cursor.execute(migration.FORWARD_SQL)

    @contextmanager
    def committed_references(self):
        refs = {
            key: uuid4()
            for key in ("user", "other_user", "org", "other_org", "membership", "connection")
        }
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
                        "VALUES (%s, %s, 'SAML race', '', '', '', 'active', '{}', NOW(), NOW())",
                        [refs[key], str(refs[key])],
                    )
                cursor.execute(
                    "INSERT INTO organizations_organizationmembership "
                    "(id, user_id, organization_id, status, role, permissions, created_at, "
                    "updated_at) VALUES (%s, %s, %s, 'active', 'member', '[]', NOW(), NOW())",
                    [refs["membership"], refs["user"], refs["org"]],
                )
                cursor.execute(
                    "INSERT INTO saml_samlconnection (id, organization_id, name, status, "
                    "entity_id, acs_url, slo_url, idp_entity_id, idp_sso_url, idp_slo_url, "
                    "name_id_format, sign_authn_requests, sign_logout_requests, attribute_mapping, "
                    "created_at, updated_at) VALUES (%s, %s, 'Race', 'draft', %s, %s, %s, "
                    "'https://idp.example.test/metadata', 'https://idp.example.test/sso', '', "
                    "'persistent', TRUE, TRUE, '{}', NOW(), NOW())",
                    [
                        refs["connection"],
                        refs["org"],
                        *[
                            f"https://sp.example.test/{refs['connection']}/{suffix}"
                            for suffix in ("metadata", "acs", "slo")
                        ],
                    ],
                )
            yield other, refs
        finally:
            other.rollback()
            other.set_autocommit(True)
            with other.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM saml_samlidentitybinding WHERE connection_id = %s",
                    [refs["connection"]],
                )
                for table, key in (
                    ("saml_samlconnection", "connection"),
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
                other.commit()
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

    def test_concurrent_reference_updates_and_binding_inserts_cannot_both_commit(self):
        for reference in ("membership_user", "membership_org", "connection_org"):
            for reference_first in (True, False):
                with self.subTest(reference=reference, reference_first=reference_first):
                    with self.committed_references() as (first, refs):
                        changes = {
                            "membership_user": (
                                "UPDATE organizations_organizationmembership SET user_id = %s "
                                "WHERE id = %s",
                                [refs["other_user"], refs["membership"]],
                            ),
                            "membership_org": (
                                "UPDATE organizations_organizationmembership "
                                "SET organization_id = %s WHERE id = %s",
                                [refs["other_org"], refs["membership"]],
                            ),
                            "connection_org": (
                                "UPDATE saml_samlconnection SET organization_id = %s WHERE id = %s",
                                [refs["other_org"], refs["connection"]],
                            ),
                        }
                        binding = (
                            INSERT_BINDING_SQL,
                            [
                                uuid4(),
                                refs["connection"],
                                refs["membership"],
                                "persistent",
                                uuid4().hex * 2,
                                "encrypted-name-id",
                            ],
                        )
                        writes = (changes[reference], binding)
                        if not reference_first:
                            writes = writes[::-1]
                        first.set_autocommit(False)
                        with first.cursor() as cursor:
                            cursor.execute(*writes[0])
                        self.assert_committed_race_rejected(first, writes[1])
