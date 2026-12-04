import json
import logging
from unittest.mock import patch

from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase, override_settings

from apps.core.context import request_id_context
from apps.core.health import live, ready
from apps.core.logging import JsonFormatter, RedactingFilter, redact
from apps.core.middleware import RequestCorrelationMiddleware, SafeErrorMiddleware


class CoreFoundationTests(SimpleTestCase):
    def test_liveness_is_minimal_and_does_not_disclose_runtime_details(self) -> None:
        response = live(RequestFactory().get("/health/live"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.content), {"status": "ok"})

    @patch("apps.core.health.redis.Redis.from_url")
    @patch("apps.core.health.connections")
    def test_readiness_reports_only_dependency_state(self, connections, redis_factory) -> None:
        connections.__getitem__.return_value.ensure_connection.return_value = None
        redis_factory.return_value.ping.return_value = True
        response = ready(RequestFactory().get("/health/ready"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            json.loads(response.content),
            {"status": "ok", "checks": {"database": True, "redis": True}},
        )
        redis_factory.return_value.close.assert_called_once()

    @patch("apps.core.health.redis.Redis.from_url")
    @patch("apps.core.health.connections")
    def test_readiness_fails_closed_without_exposing_exception(
        self, connections, redis_factory
    ) -> None:
        connections.__getitem__.side_effect = RuntimeError("password=do-not-return")
        redis_factory.return_value.ping.return_value = False
        response = ready(RequestFactory().get("/health/ready"))
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(b"do-not-return", response.content)

    def test_request_correlation_id_is_validated_and_returned(self) -> None:
        middleware = RequestCorrelationMiddleware(lambda _request: HttpResponse("ok"))
        response = middleware(RequestFactory().get("/", HTTP_X_REQUEST_ID="trace-42"))
        self.assertEqual(response["X-Request-ID"], "trace-42")

        response = middleware(RequestFactory().get("/", HTTP_X_REQUEST_ID="invalid\nid"))
        self.assertNotIn("\n", response["X-Request-ID"])

    def test_unhandled_error_response_does_not_disclose_exception(self) -> None:
        middleware = SafeErrorMiddleware(
            lambda _request: (_ for _ in ()).throw(ValueError("secret=sentinel"))
        )
        token = request_id_context.set("test-request")
        try:
            response = middleware(RequestFactory().get("/"))
        finally:
            request_id_context.reset(token)
        self.assertEqual(response.status_code, 500)
        self.assertNotIn(b"sentinel", response.content)
        self.assertIn(b"test-request", response.content)

    def test_log_redaction_covers_credentials_tokens_and_assertions(self) -> None:
        message = redact(
            "password=pass-123 access_token=token-456 Authorization: Bearer signed.jwt "
            "assertion=xml-private"
        )
        for secret_value in ("pass-123", "token-456", "signed.jwt", "xml-private"):
            self.assertNotIn(secret_value, message)

        record = logging.LogRecord("test", logging.INFO, "", 1, "token=%s", ("top-secret",), None)
        RedactingFilter().filter(record)
        formatted = JsonFormatter().format(record)
        self.assertNotIn("top-secret", formatted)
        self.assertEqual(json.loads(formatted)["request_id"], "-")

    def test_saml_redirect_messages_and_correlation_values_are_redacted(self) -> None:
        value = redact(
            '"GET /saml/v1/connection/sls/?SAMLResponse=xml-sentinel&RelayState=state-sentinel'
            '&SigAlg=rsa-sha256&Signature=signature-sentinel HTTP/1.1" '
            "SAMLRequest=request-sentinel SAML%52esponse=encoded-sentinel"
        )
        for secret_value in (
            "xml-sentinel",
            "state-sentinel",
            "signature-sentinel",
            "request-sentinel",
            "encoded-sentinel",
        ):
            self.assertNotIn(secret_value, value)

    @override_settings(DEBUG=False, SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
    def test_secure_cookie_settings_are_explicitly_configurable(self) -> None:
        from django.conf import settings

        self.assertTrue(settings.SESSION_COOKIE_HTTPONLY)
        self.assertTrue(settings.SESSION_COOKIE_SECURE)
        self.assertTrue(settings.CSRF_COOKIE_SECURE)
