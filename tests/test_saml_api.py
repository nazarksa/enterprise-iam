from __future__ import annotations

import tempfile
from contextlib import redirect_stderr
from datetime import UTC, datetime, timedelta
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.test import Client, RequestFactory, SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from drf_spectacular.generators import SchemaGenerator
from rest_framework.test import APIClient

from apps.audit.models import AuditEvent
from apps.organizations.models import Organization, OrganizationMembership
from apps.saml.models import SamlConnection, SamlIdentityBinding
from apps.saml.views import SamlAcsView, _form
from apps.users.models import User


def make_certificate(root: Path, reference: str) -> str:
    """Independent API fixture: no signed-response builders or security-suite imports."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "saml-api-test")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    path = root / reference
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


@override_settings(
    SAML_PUBLIC_BASE_URL="https://iam.example.test",
    SAML_ALLOWED_ENDPOINT_HOSTS=["iam.example.test"],
)
class SamlAdministrationApiTests(TestCase):
    client: APIClient
    key_root: Path
    certificate: str
    next_certificate: str

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        directory = tempfile.TemporaryDirectory(dir=settings.BASE_DIR, prefix=".test-saml-api-")
        cls.addClassCleanup(directory.cleanup)
        cls.key_root = Path(directory.name)
        cls.certificate = make_certificate(cls.key_root, "first.pem")
        cls.next_certificate = make_certificate(cls.key_root, "next.pem")
        override = override_settings(SAML_PRIVATE_KEY_ROOT=cls.key_root)
        override.enable()
        cls.addClassCleanup(override.disable)

    def setUp(self) -> None:
        cache.clear()
        self.organization = Organization.objects.create(slug="saml-api", name="SAML API")
        self.other_organization = Organization.objects.create(slug="saml-other", name="Other")
        self.owner = self.member("owner", OrganizationMembership.Role.OWNER)
        self.manager = self.member("manager", OrganizationMembership.Role.IDENTITY_ADMIN)
        self.reader = self.member("reader")
        self.client = APIClient()
        self.client.force_authenticate(self.owner.user)
        self.list_url = reverse(
            "saml:connection-list", kwargs={"organization_id": self.organization.pk}
        )
        self.connection = self.new_connection(self.organization)

    def member(self, username: str, role: str = OrganizationMembership.Role.MEMBER):
        user = User.objects.create_user(username=username, email=f"{username}@example.test")
        return OrganizationMembership.objects.create(
            organization=self.organization,
            user=user,
            role=role,
            status=OrganizationMembership.Status.ACTIVE,
        )

    def new_connection(self, organization: Organization, *, name: str = "IdP") -> SamlConnection:
        connection_id = uuid4()
        origin = f"https://iam.example.test/saml/v1/{connection_id}"
        return SamlConnection.objects.create(
            id=connection_id,
            organization=organization,
            name=name,
            entity_id=f"{origin}/metadata/",
            acs_url=f"{origin}/acs/",
            slo_url=f"{origin}/sls/",
            idp_entity_id="https://idp.example.test/issuer",
            idp_sso_url="https://idp.example.test/sso/",
            idp_slo_url="https://idp.example.test/slo/",
        )

    def url(self, name="connection-detail", **kwargs) -> str:
        return reverse(
            f"saml:{name}",
            kwargs={
                "organization_id": self.organization.pk,
                "connection_id": self.connection.pk,
                **kwargs,
            },
        )

    def post(self, name: str, data: dict):
        return self.client.post(self.url(name), data, format="json")

    def trust(self, certificate: str | None = None):
        response = self.post(
            "trusted-certificates", {"certificate_pem": certificate or self.certificate}
        )
        self.assertEqual(response.status_code, 201, response.data)
        return response.data

    def signing(self, certificate: str | None = None, reference="first.pem", **values):
        return self.post(
            "signing-certificates",
            {
                "certificate_pem": certificate or self.certificate,
                "private_key_reference": reference,
                "is_active_signing": True,
                **values,
            },
        )

    def activate(self):
        self.trust()
        response = self.signing()
        self.assertEqual(response.status_code, 201, response.data)
        response = self.client.patch(self.url(), {"status": "active"}, format="json")
        self.assertEqual(response.status_code, 200, response.data)
        self.connection.refresh_from_db()

    def binding(self, membership=None, subject="private-subject"):
        return self.post(
            "identity-bindings",
            {
                "membership_id": str((membership or self.reader).pk),
                "name_id": subject,
                "name_id_format": self.connection.name_id_format,
            },
        )

    def test_org_read_does_not_authorize_saml_administration(self):
        self.client.force_authenticate(self.reader.user)
        for url in (
            self.list_url,
            self.url(),
            self.url("trusted-certificates"),
            self.url("signing-certificates"),
            self.url("identity-bindings"),
        ):
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 403)
        self.assertEqual(self.client.patch(self.url(), {"name": "denied"}).status_code, 403)
        self.assertEqual(self.client.post(self.list_url, {}).status_code, 403)
        self.assertEqual(self.post("trusted-certificates", {}).status_code, 403)
        self.assertEqual(self.post("signing-certificates", {}).status_code, 403)
        self.assertEqual(self.binding().status_code, 403)

    def test_providers_manager_can_read_and_create_draft(self):
        self.client.force_authenticate(self.manager.user)
        self.assertEqual(self.client.get(self.list_url).status_code, 200)
        response = self.client.post(
            self.list_url,
            {
                "name": "Second",
                "idp_entity_id": "https://idp.example.test/second",
                "idp_sso_url": "https://idp.example.test/sso/",
            },
            format="json",
        )
        self.assertEqual(response.status_code, 201, response.data)
        created = SamlConnection.objects.get(pk=response.data["id"])
        self.assertEqual(created.status, "draft")
        for field, route in (("entity_id", "metadata"), ("acs_url", "acs"), ("slo_url", "sls")):
            self.assertEqual(
                getattr(created, field),
                "https://iam.example.test"
                + reverse(f"saml:{route}", kwargs={"connection_id": created.pk}),
            )
        self.assertTrue(
            AuditEvent.objects.filter(
                event_type="saml.connection.created",
                actor=self.manager.user,
                organization=self.organization,
                resource_id=str(created.pk),
            ).exists()
        )

    def test_create_requires_draft_and_valid_public_origin(self):
        payload = {
            "name": "Second",
            "status": "active",
            "idp_entity_id": "https://idp.example.test/issuer",
            "idp_sso_url": "https://idp.example.test/sso/",
        }
        self.assertEqual(self.client.post(self.list_url, payload, format="json").status_code, 400)
        payload["status"] = "draft"
        for origin in (
            "",
            "https://iam.example.test/prefix",
            "https://user@iam.example.test",
            "http://iam.example.test",
            "https://iam.example.test#fragment",
        ):
            with self.subTest(origin=origin), override_settings(SAML_PUBLIC_BASE_URL=origin):
                self.assertEqual(
                    self.client.post(self.list_url, payload, format="json").status_code, 400
                )
        self.assertEqual(SamlConnection.objects.count(), 1)

    def test_stale_authenticated_user_and_inactive_tenant_are_denied(self):
        for values in ({"is_active": False}, {"lifecycle_status": "suspended"}):
            with self.subTest(values=values):
                User.objects.filter(pk=self.owner.user_id).update(**values)
                self.assertEqual(self.client.get(self.list_url).status_code, 403)
                User.objects.filter(pk=self.owner.user_id).update(
                    is_active=True, lifecycle_status="active"
                )
        self.organization.status = Organization.Status.SUSPENDED
        self.organization.save()
        self.assertEqual(self.client.get(self.list_url).status_code, 404)

    def test_nested_connection_is_tenant_scoped(self):
        foreign = self.new_connection(self.other_organization)
        original = self.connection
        self.connection = foreign
        for name in (
            "connection-detail",
            "trusted-certificates",
            "signing-certificates",
            "identity-bindings",
        ):
            with self.subTest(name=name):
                self.assertEqual(self.client.get(self.url(name)).status_code, 404)
        self.assertEqual(self.client.patch(self.url(), {"name": "denied"}).status_code, 404)
        self.assertEqual(self.post("trusted-certificates", {}).status_code, 404)
        self.assertEqual(self.post("signing-certificates", {}).status_code, 404)
        self.assertEqual(self.binding().status_code, 404)
        self.connection = original

    def test_mutation_rechecks_authorization_under_tenant_lock(self):
        from apps.saml.administration import resolve_organization

        def revoke(user, organization_id):
            OrganizationMembership.objects.filter(pk=self.owner.pk).update(role="member")
            return resolve_organization(user, organization_id)

        with patch("apps.saml.administration.resolve_organization", side_effect=revoke):
            response = self.client.patch(self.url(), {"name": "denied"}, format="json")
        self.assertEqual(response.status_code, 403)
        self.connection.refresh_from_db()
        self.assertEqual(self.connection.name, "IdP")

    def test_model_and_toolkit_validation_errors_are_safe_400(self):
        invalid_payloads: tuple[dict[str, object], ...] = (
            {"name": " "},
            {"attribute_mapping": {"givenName": []}},
            {"acs_url": "https://iam.example.test/wrong"},
            {"organization_id": str(self.other_organization.pk)},
            {"status": "active"},
        )
        for data in invalid_payloads:
            with self.subTest(data=data):
                self.assertEqual(
                    self.client.patch(self.url(), data, format="json").status_code, 400
                )
        for certificate in ("invalid PRIVATE-CERTIFICATE", "é"):
            response = self.post("trusted-certificates", {"certificate_pem": certificate})
            self.assertEqual(response.status_code, 400)
            self.assertNotIn(certificate.encode(), response.content)
        self.assertFalse(self.connection.trusted_certificates.exists())

    def test_active_identity_is_immutable_even_with_simultaneous_deactivation(self):
        self.activate()
        changes = {
            "idp_entity_id": "https://different.example.test/issuer",
            "entity_id": "https://different.example.test/sp",
            "acs_url": "https://iam.example.test/wrong/",
            "slo_url": "https://iam.example.test/wrong/",
            "name_id_format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                self.assertEqual(
                    self.client.patch(
                        self.url(), {field: value, "status": "inactive"}, format="json"
                    ).status_code,
                    400,
                )
        self.assertEqual(
            self.client.patch(self.url(), {"status": "inactive"}, format="json").status_code, 200
        )
        self.assertEqual(
            self.client.patch(
                self.url(), {"idp_entity_id": changes["idp_entity_id"]}, format="json"
            ).status_code,
            200,
        )

    def test_trust_rotation_retirement_preserves_active_configuration(self):
        self.activate()
        first = self.connection.trusted_certificates.get()
        url = self.url("trusted-certificate-detail", certificate_id=first.pk)
        self.assertEqual(self.client.patch(url, {"active": False}, format="json").status_code, 400)
        first.refresh_from_db()
        self.assertTrue(first.active)
        self.trust(self.next_certificate)
        self.assertEqual(self.client.patch(url, {"active": False}, format="json").status_code, 200)
        self.assertEqual(self.client.patch(url, {"active": True}, format="json").status_code, 400)
        self.assertTrue(
            AuditEvent.objects.filter(
                event_type="saml.trusted_certificate.retired", resource_id=str(first.pk)
            ).exists()
        )

    def test_signing_rotation_key_pair_rollback_and_secret_free_output(self):
        self.activate()
        first = self.connection.signing_certificates.get()
        for values in (
            {"reference": "first.pem"},
            {"reference": "next.pem", "publish_in_metadata": False},
        ):
            with self.subTest(values=values):
                response = self.signing(self.next_certificate, **values)
                self.assertEqual(response.status_code, 400, response.data)
                first.refresh_from_db()
                self.assertTrue(first.is_active_signing)
                self.assertEqual(self.connection.signing_certificates.count(), 1)
        response = self.signing(self.next_certificate, reference="next.pem")
        self.assertEqual(response.status_code, 201, response.data)
        first.refresh_from_db()
        self.assertFalse(first.is_active_signing)
        self.assertTrue(first.publish_in_metadata)
        for name in ("trusted-certificates", "signing-certificates"):
            response = self.client.get(self.url(name))
            self.assertEqual(response.status_code, 200)
            for secret in (
                "certificate_pem",
                "private_key_reference",
                "BEGIN CERTIFICATE",
                "first.pem",
                "next.pem",
            ):
                self.assertNotIn(secret, response.content.decode())
        self.assertEqual(self.signing(self.next_certificate, reference="next.pem").status_code, 400)
        self.assertEqual(
            self.connection.signing_certificates.filter(is_active_signing=True).count(), 1
        )

    def test_signing_retirement_requires_rotation_first(self):
        self.activate()
        first = self.connection.signing_certificates.get()
        url = self.url("signing-certificate-detail", certificate_id=first.pk)
        for data in ({"is_active_signing": False}, {"publish_in_metadata": False}, {}):
            self.assertEqual(self.client.patch(url, data, format="json").status_code, 400)
        self.assertEqual(self.signing(self.next_certificate, reference="next.pem").status_code, 201)
        response = self.client.patch(
            url, {"is_active_signing": False, "publish_in_metadata": False}, format="json"
        )
        self.assertEqual(response.status_code, 200, response.data)
        self.assertFalse(response.data["publish_in_metadata"])

    def test_child_resource_ids_cannot_be_used_under_another_connection(self):
        self.activate()
        binding = self.binding()
        self.assertEqual(binding.status_code, 201)
        children = (
            (
                "trusted-certificate-detail",
                "certificate_id",
                self.connection.trusted_certificates.get().pk,
            ),
            (
                "signing-certificate-detail",
                "certificate_id",
                self.connection.signing_certificates.get().pk,
            ),
            ("identity-binding-detail", "binding_id", binding.data["id"]),
        )
        self.connection = self.new_connection(self.organization, name="Other local connection")
        for name, field, value in children:
            with self.subTest(name=name):
                url = self.url(name, **{field: value})
                self.assertEqual(
                    self.client.patch(url, {"active": False}, format="json").status_code, 404
                )

    def test_failed_certificate_and_connection_audits_roll_back_mutations(self):
        for name, data in (
            ("trusted-certificates", {"certificate_pem": self.certificate}),
            ("connection-detail", {"name": "not-persisted"}),
        ):
            with (
                self.subTest(name=name),
                patch(
                    "apps.saml.views.record_event",
                    side_effect=DjangoValidationError("secret-key-path"),
                ),
            ):
                response = (
                    self.client.patch(self.url(), data, format="json")
                    if name == "connection-detail"
                    else self.post(name, data)
                )
                self.assertEqual(response.status_code, 400)
                self.assertNotIn(b"secret-key-path", response.content)
        self.assertFalse(self.connection.trusted_certificates.exists())
        self.connection.refresh_from_db()
        self.assertEqual(self.connection.name, "IdP")

    def test_binding_privilege_guard_includes_platform_users(self):
        self.client.force_authenticate(self.manager.user)
        self.assertEqual(self.binding(self.owner).status_code, 403)
        User.objects.filter(pk=self.reader.user_id).update(is_superuser=True)
        self.assertEqual(self.binding(self.reader).status_code, 403)
        User.objects.filter(pk=self.reader.user_id).update(is_superuser=False)
        self.assertEqual(self.binding(self.reader).status_code, 201)

    def test_binding_scope_safe_output_duplicate_and_one_way_deactivation(self):
        response = self.binding()
        self.assertEqual(response.status_code, 201, response.data)
        binding_id = response.data["id"]
        url = self.url("identity-binding-detail", binding_id=binding_id)
        for result in (
            response,
            self.client.get(url),
            self.client.get(self.url("identity-bindings")),
        ):
            for secret in ("private-subject", "encrypted_name_id", "subject_digest", '"name_id"'):
                self.assertNotIn(secret, result.content.decode())
        self.assertEqual(self.binding().status_code, 400)
        self.assertEqual(self.client.patch(url, {"active": False}, format="json").status_code, 200)
        self.assertFalse(SamlIdentityBinding.objects.get(pk=binding_id).active)
        self.assertEqual(self.client.patch(url, {"active": True}, format="json").status_code, 400)
        wrong_url = self.url("identity-binding-detail", binding_id=uuid4())
        self.assertEqual(self.client.get(wrong_url).status_code, 404)
        foreign_member = OrganizationMembership.objects.create(
            organization=self.other_organization,
            user=User.objects.create_user(username="foreign-member"),
            status=OrganizationMembership.Status.ACTIVE,
        )
        self.assertEqual(self.binding(foreign_member, subject="other-subject").status_code, 404)

    def test_inactive_binding_target_and_failed_binding_audit_are_atomic(self):
        self.reader.status = OrganizationMembership.Status.SUSPENDED
        self.reader.save()
        self.assertEqual(self.binding().status_code, 400)
        self.reader.status = OrganizationMembership.Status.ACTIVE
        self.reader.save()
        with patch(
            "apps.saml.services.record_event", side_effect=DjangoValidationError("do not leak")
        ):
            self.assertEqual(self.binding().status_code, 400)
        self.assertFalse(SamlIdentityBinding.objects.exists())


@override_settings(
    ALLOWED_HOSTS=["testserver", "iam.example.test", "other.example.test"],
    SAML_ALLOWED_ENDPOINT_HOSTS=["iam.example.test"],
)
class SamlProtocolBoundaryTests(SimpleTestCase):
    def setUp(self):
        cache.clear()
        self.factory = RequestFactory()
        self.connection_id = uuid4()
        origin = f"https://iam.example.test/saml/v1/{self.connection_id}"
        self.connection = SamlConnection(
            id=self.connection_id,
            entity_id=f"{origin}/metadata/",
            acs_url=f"{origin}/acs/",
            slo_url=f"{origin}/sls/",
            idp_entity_id="https://idp.example.test/issuer",
            idp_sso_url="https://idp.example.test/sso/",
        )

    def url(self, name):
        return reverse(f"saml:{name}", kwargs={"connection_id": self.connection_id})

    def test_duplicate_login_and_acs_parameters_never_reach_services(self):
        with patch("apps.saml.views.start_login") as start:
            response = self.client.get(self.url("login") + "?next=/a&next=/b")
            self.assertEqual(response.status_code, 400)
            start.assert_not_called()
        for body in (
            "RelayState=a&RelayState=b&SAMLResponse=x",
            "RelayState=a&SAMLResponse=x&SAMLResponse=y",
        ):
            with (
                self.subTest(body=body),
                patch("apps.saml.views.consume_login_response") as consume,
            ):
                response = self.client.post(
                    self.url("acs"), body, content_type="application/x-www-form-urlencoded"
                )
                self.assertEqual(response.status_code, 400)
                consume.assert_not_called()

    def test_acs_bounds_body_before_parsing_and_rejects_bad_lengths(self):
        for length in ("not-a-number", "-1", str(settings.SAML_MAX_MESSAGE_BYTES + 1)):
            with self.subTest(length=length):
                request = self.factory.post(
                    self.url("acs"),
                    "RelayState=a&SAMLResponse=x",
                    content_type="application/x-www-form-urlencoded",
                )
                request.META["CONTENT_LENGTH"] = length
                with patch.object(request, "read", side_effect=AssertionError("must not read")):
                    self.assertEqual(
                        SamlAcsView.as_view()(
                            request, connection_id=self.connection_id
                        ).status_code,
                        400,
                    )
        request = self.factory.post(
            self.url("acs"), "x", content_type="application/x-www-form-urlencoded"
        )
        request.META.pop("CONTENT_LENGTH", None)
        request._stream = BytesIO(b"a" * 65)
        with (
            override_settings(SAML_MAX_MESSAGE_BYTES=64),
            patch.object(request, "read", wraps=request.read) as read,
        ):
            with self.assertRaises(ValueError):
                _form(request)
            read.assert_called_once_with(65)

    def test_acs_rejects_wrong_host_scheme_port_or_path(self):
        for host, secure, path in (
            ("other.example.test", True, self.url("acs")),
            ("iam.example.test", False, self.url("acs")),
            ("iam.example.test:8443", True, self.url("acs")),
            ("iam.example.test", True, "/wrong/"),
        ):
            with self.subTest(host=host, secure=secure, path=path):
                request = self.factory.post(
                    path,
                    "RelayState=a&SAMLResponse=x",
                    content_type="application/x-www-form-urlencoded",
                    secure=secure,
                    HTTP_HOST=host,
                )
                with (
                    patch("apps.saml.views._connection", return_value=self.connection),
                    patch("apps.saml.views.consume_login_response") as consume,
                ):
                    response = SamlAcsView.as_view()(request, connection_id=self.connection_id)
                    self.assertEqual(response.status_code, 400)
                    consume.assert_not_called()

    def test_sls_rejects_duplicate_signature_or_unsolicited_request(self):
        base = "RelayState=a&SAMLResponse=x&Signature=s&SigAlg=algorithm"
        for suffix in (
            "&Signature=second",
            "&SigAlg=second",
            "&RelayState=second",
            "&SAMLResponse=y",
            "&SAMLRequest=",
        ):
            with (
                self.subTest(suffix=suffix),
                patch("apps.saml.views.consume_logout_response") as consume,
            ):
                self.assertEqual(
                    self.client.get(self.url("sls") + "?" + base + suffix).status_code, 400
                )
                consume.assert_not_called()

    def test_sls_preserves_original_redirect_query_for_service_verification(self):
        query = "SigAlg=algorithm&Signature=a%2Bb%2Fc%3D&RelayState=a&SAMLResponse=x"
        with (
            patch("apps.saml.views._connection", return_value=self.connection),
            patch("apps.saml.views.consume_logout_response", return_value="/after/") as consume,
        ):
            response = self.client.get(
                self.url("sls") + "?" + query, secure=True, HTTP_HOST="iam.example.test"
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(consume.call_args.args[0].META["QUERY_STRING"], query)
        self.assertEqual(response["Location"], "/after/")

    def test_public_initiation_and_acs_are_throttled(self):
        for name, method in (("login", "get"), ("acs", "post")):
            cache.clear()
            with self.subTest(name=name):
                responses = []
                for _ in range(11):
                    if method == "get":
                        response = self.client.get(self.url(name) + "?next=a&next=b")
                    else:
                        response = self.client.post(
                            self.url(name), "", content_type="application/x-www-form-urlencoded"
                        )
                    responses.append(response.status_code)
                self.assertEqual(responses[:10], [400] * 10)
                self.assertEqual(responses[10], 429)

    def test_logout_is_post_only_and_csrf_protected(self):
        client = Client(enforce_csrf_checks=True)
        url = reverse("saml:logout")
        self.assertEqual(client.get(url).status_code, 405)
        with patch("apps.saml.views.start_logout") as logout:
            self.assertEqual(client.post(url).status_code, 403)
            logout.assert_not_called()

    def test_acs_is_the_only_csrf_exempt_view(self):
        from apps.saml.urls import urlpatterns

        exempt = [
            pattern.name
            for pattern in urlpatterns
            if getattr(pattern.callback, "csrf_exempt", False)
            and not str(pattern.pattern).startswith("api/v1/organizations/")
        ]
        self.assertEqual(exempt, ["acs"])

    def test_protocol_errors_are_generic_no_store_and_do_not_log_payloads(self):
        payload = "assertion-private-value"
        with self.assertNoLogs("apps.saml", level="WARNING"):
            response = self.client.post(
                self.url("acs"),
                urlencode({"RelayState": payload, "SAMLResponse": payload, "SAMLRequest": payload}),
                content_type="application/x-www-form-urlencoded",
            )
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(payload.encode(), response.content)
        self.assertEqual(response["Cache-Control"], "no-store")

    def test_administration_schema_has_explicit_operations_and_no_secrets(self):
        from apps.saml.urls import urlpatterns

        patterns = [
            pattern
            for pattern in urlpatterns
            if str(pattern.pattern).startswith("api/v1/organizations/")
        ]
        warnings = StringIO()
        with redirect_stderr(warnings):
            schema = SchemaGenerator(patterns=patterns).get_schema(request=None, public=True)
        self.assertEqual(warnings.getvalue(), "")
        operations = [
            operation
            for path in schema["paths"].values()
            for method, operation in path.items()
            if method in {"get", "post", "patch"}
        ]
        self.assertEqual(len(operations), 14)
        for name in ("SamlSigningCertificate", "SamlTrustedCertificate", "SamlIdentityBinding"):
            properties = schema["components"]["schemas"][name]["properties"]
            self.assertNotIn("private_key_reference", properties)
            self.assertNotIn("certificate_pem", properties)
            self.assertNotIn("encrypted_name_id", properties)
