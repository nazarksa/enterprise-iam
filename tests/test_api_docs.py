from django.test import TestCase

from apps.users.models import User


class ApiDocsLoginTests(TestCase):
    def test_root_redirects_to_swagger_ui(self) -> None:
        response = self.client.get("/")
        self.assertRedirects(response, "/api/docs/", fetch_redirect_response=False)

    def test_docs_without_trailing_slash_redirects_to_canonical_path(self) -> None:
        response = self.client.get("/api/docs")
        self.assertRedirects(response, "/api/docs/", status_code=301, fetch_redirect_response=False)

    def test_anonymous_swagger_redirects_to_admin_login_and_schema_stays_private(self) -> None:
        schema = self.client.get("/api/schema/")
        self.assertEqual(schema.status_code, 403)

        docs = self.client.get("/api/docs/")
        self.assertEqual(docs.status_code, 302)
        self.assertEqual(docs.url, "/admin/login/?next=/api/docs/")

    def test_admin_login_returns_to_swagger_and_allows_schema_access(self) -> None:
        password = "test-only-password"
        User.objects.create_user(
            username="docs-admin",
            password=password,
            is_staff=True,
        )

        login = self.client.post(
            "/admin/login/",
            {
                "username": "docs-admin",
                "password": password,
                "next": "/api/docs/",
            },
        )
        self.assertEqual(login.status_code, 302)
        self.assertEqual(login.url, "/api/docs/")

        docs = self.client.get("/api/docs/")
        self.assertEqual(docs.status_code, 200)
        self.assertIn(b"swagger-ui", docs.content)

        schema = self.client.get("/api/schema/")
        self.assertEqual(schema.status_code, 200)
        self.assertContains(schema, "/api/v1/organizations/")
        self.assertContains(schema, "/api/v1/users/me/")
