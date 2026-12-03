import hashlib
from datetime import timedelta

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase
from django.utils import timezone
from rest_framework.exceptions import NotFound

from apps.users.models import EmailVerificationChallenge, User
from apps.users.services import request_email_verification, verify_email


class VerificationMigrationTests(TestCase):
    def test_existing_challenge_is_preserved_but_requires_email_bound_reissue(self) -> None:
        before = ("users", "0003_user_created_at_user_updated_at")
        after = ("users", "0004_emailverificationchallenge_email_and_more")
        executor = MigrationExecutor(connection)
        executor.migrate([before])
        try:
            old_apps = executor.loader.project_state([before]).apps
            old_user = old_apps.get_model("users", "User").objects.create(
                username="legacy-verification", email="legacy@example.test"
            )
            organization = old_apps.get_model("organizations", "Organization").objects.create(
                slug="legacy-verification", name="Legacy"
            )
            token = "legacy-unbound-token"
            old_challenge = old_apps.get_model(
                "users", "EmailVerificationChallenge"
            ).objects.create(
                user_id=old_user.pk,
                organization_id=organization.pk,
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                expires_at=timezone.now() + timedelta(hours=1),
            )
            connection.check_constraints()
            MigrationExecutor(connection).migrate([after])
            challenge = EmailVerificationChallenge.objects.get(pk=old_challenge.pk)
            self.assertEqual(challenge.email, "")
            self.assertEqual(challenge.purpose, "registration")
            self.assertEqual(challenge.organization_id, organization.pk)
            self.assertIsNone(challenge.invitation_id)
            with self.assertRaises(NotFound):
                verify_email(token=token)
            user = User.objects.get(pk=old_user.pk)
            self.assertFalse(user.email_verified)
            request_email_verification(user=user)
            challenge.refresh_from_db()
            self.assertIsNotNone(challenge.consumed_at)
            replacement = EmailVerificationChallenge.objects.get(
                user=user, consumed_at__isnull=True
            )
            self.assertEqual(replacement.email, user.email)
            self.assertEqual(replacement.purpose, "email")
            self.assertIsNone(replacement.organization_id)
        finally:
            connection.check_constraints()
            MigrationExecutor(connection).migrate([after])
