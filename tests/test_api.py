from django.test import TestCase

from apps.users.models import User


class FoundationApiTests(TestCase):
    def test_api_schema_is_not_public(self) -> None:
        response = self.client.get("/api/schema/")
        self.assertEqual(response.status_code, 403)

    def test_authenticated_user_can_load_openapi_schema_and_swagger_ui(self) -> None:
        user = User.objects.create_user(username="api-admin", password="test-only-password")
        self.client.force_login(user)

        schema = self.client.get("/api/schema/")
        self.assertEqual(schema.status_code, 200)
        self.assertIn(b"openapi:", schema.content)

        docs = self.client.get("/api/docs/")
        self.assertEqual(docs.status_code, 200)
        self.assertIn(b"swagger-ui", docs.content)
