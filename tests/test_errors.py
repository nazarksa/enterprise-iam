import json

from django.http import HttpRequest
from django.test import SimpleTestCase, override_settings
from django.urls import path


def failing_view(_request: HttpRequest) -> None:
    raise RuntimeError("password=error-sentinel")


urlpatterns = [path("failure/", failing_view)]


@override_settings(ROOT_URLCONF=__name__, DEBUG=False)
class ApplicationErrorTests(SimpleTestCase):
    def test_view_exception_uses_safe_correlated_error_response(self) -> None:
        self.client.raise_request_exception = False
        response = self.client.get("/failure/", HTTP_X_REQUEST_ID="error-case-1")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response["Content-Type"], "application/json")
        self.assertEqual(
            json.loads(response.content),
            {
                "error": {
                    "code": "internal_error",
                    "message": "An unexpected error occurred.",
                    "request_id": "error-case-1",
                }
            },
        )
        self.assertNotIn(b"error-sentinel", response.content)
