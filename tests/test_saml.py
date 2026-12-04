from __future__ import annotations

import base64
import tempfile
import zlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import parse_qs, unquote, urlencode, urlsplit
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.conf import settings
from django.contrib.auth.models import AnonymousUser
from django.contrib.sessions.backends.db import SessionStore
from django.core.exceptions import ValidationError as DjangoValidationError
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse
from lxml import etree
from onelogin.saml2.utils import OneLogin_Saml2_Utils
from rest_framework.exceptions import PermissionDenied

from apps.organizations.models import Organization, OrganizationMembership
from apps.saml.models import (
    SamlConnection,
    SamlIdentityBinding,
    SamlProtocolRequest,
    SamlSigningCertificate,
    SamlTrustedCertificate,
)
from apps.saml.services import (
    SamlFlowError,
    SamlRedirect,
    consume_login_response,
    consume_logout_response,
    correlation_cookie_name,
    create_identity_binding,
    start_login,
    start_logout,
)
from apps.saml.toolkit import (
    build_settings,
    certificate_fingerprint,
    configured_request_data,
    new_auth,
    validate_connection_endpoints,
    validate_settings,
)
from apps.users.models import User


class SamlToolkitTests(TestCase):
    key_root: ClassVar[Any]
    private_key_root: ClassVar[Path]
    key: ClassVar[rsa.RSAPrivateKey]
    certificate_pem: ClassVar[str]
    override: ClassVar[Any]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.key_root = tempfile.TemporaryDirectory(dir=settings.BASE_DIR, prefix=".test-saml-")
        cls.private_key_root = Path(cls.key_root.name)
        cls.key, cls.certificate_pem = cls._make_certificate()
        key_path = cls.private_key_root / "sp-signing.pem"
        key_path.write_bytes(
            cls.key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        key_path.chmod(0o600)
        cls.override = override_settings(
            SAML_PRIVATE_KEY_ROOT=cls.private_key_root,
            SAML_ALLOWED_ENDPOINT_HOSTS=["iam.example.test"],
        )
        cls.override.enable()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.override.disable()
        cls.key_root.cleanup()
        super().tearDownClass()

    @staticmethod
    def _make_certificate() -> tuple[rsa.RSAPrivateKey, str]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "saml-test")])
        now = datetime.now(UTC).replace(tzinfo=None)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        return key, certificate.public_bytes(serialization.Encoding.PEM).decode()

    def setUp(self) -> None:
        self.organization = Organization.objects.create(
            slug=f"saml-{uuid4().hex[:8]}", name="SAML test"
        )
        self.connection = SamlConnection.objects.create(
            organization=self.organization,
            name="Keycloak",
            entity_id=f"https://iam.example.test/saml/v1/{uuid4()}/metadata/",
            acs_url=f"https://iam.example.test/saml/v1/{uuid4()}/acs/",
            slo_url=f"https://iam.example.test/saml/v1/{uuid4()}/sls/",
            idp_entity_id="https://idp.example.test/realms/enterprise",
            idp_sso_url="https://idp.example.test/realms/enterprise/protocol/saml",
            idp_slo_url="https://idp.example.test/realms/enterprise/protocol/saml",
        )
        self.connection.acs_url = reverse("saml:acs", kwargs={"connection_id": self.connection.pk})
        self.connection.slo_url = reverse("saml:sls", kwargs={"connection_id": self.connection.pk})
        self.connection.entity_id = reverse(
            "saml:metadata", kwargs={"connection_id": self.connection.pk}
        )
        self.connection.acs_url = f"https://iam.example.test{self.connection.acs_url}"
        self.connection.slo_url = f"https://iam.example.test{self.connection.slo_url}"
        self.connection.entity_id = f"https://iam.example.test{self.connection.entity_id}"
        self.connection.save()
        SamlTrustedCertificate.objects.create(
            connection=self.connection,
            certificate_pem=self.certificate_pem,
            fingerprint_sha256=certificate_fingerprint(self.certificate_pem),
        )
        SamlSigningCertificate.objects.create(
            connection=self.connection,
            certificate_pem=self.certificate_pem,
            fingerprint_sha256=certificate_fingerprint(self.certificate_pem),
            private_key_reference="sp-signing.pem",
            is_active_signing=True,
        )
        self.connection.status = SamlConnection.Status.ACTIVE
        self.connection.save()

    def test_strict_settings_and_metadata_use_tenant_endpoints_and_public_certificates(
        self,
    ) -> None:
        validate_settings(self.connection)
        from onelogin.saml2.settings import OneLogin_Saml2_Settings

        settings_obj = OneLogin_Saml2_Settings(settings=build_settings(self.connection))
        metadata = settings_obj.get_sp_metadata()
        metadata_text = metadata.decode("utf-8") if isinstance(metadata, bytes) else metadata
        self.assertEqual(settings_obj.validate_metadata(metadata), [])
        self.assertIn(self.connection.entity_id, metadata_text)
        self.assertIn(self.connection.acs_url, metadata_text)
        self.assertIn("X509Certificate", metadata_text)
        self.assertNotIn("PRIVATE KEY", metadata_text)

    def test_sp_initiated_login_request_is_signed_and_correlated(self) -> None:
        auth = new_auth(self.connection, configured_request_data(self.connection))
        redirect_url = auth.login(return_to="state-token")
        query = parse_qs(urlsplit(redirect_url).query)
        raw_query_parts = urlsplit(redirect_url).query.split("&")
        request_xml = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -zlib.MAX_WBITS)
        request_root = etree.fromstring(request_xml)
        signed_query = auth._build_sign_query(
            query["SAMLRequest"][0],
            query["RelayState"][0],
            query["SigAlg"][0],
            "SAMLRequest",
        )
        raw_signature = unquote(raw_query_parts[2].split("=", 1)[1])

        self.assertIn("SAMLRequest", query)
        self.assertIn("SigAlg", query)
        self.assertIn("Signature", query)
        self.assertIsNotNone(auth.get_last_request_id())
        self.assertIn("state-token", query["RelayState"])
        self.assertEqual(request_root.get("Destination"), self.connection.idp_sso_url)
        self.assertEqual(request_root.get("ID"), auth.get_last_request_id())
        self.assertTrue(
            OneLogin_Saml2_Utils.validate_binary_sign(
                signed_query,
                base64.b64decode(raw_signature),
                self.certificate_pem,
                query["SigAlg"][0],
            ),
            msg=f"signed query parts: {[part.split('=', 1)[0] for part in raw_query_parts]}",
        )

    def test_metadata_endpoint_is_public_and_contains_this_connections_metadata(self) -> None:
        response = self.client.get(
            reverse("saml:metadata", kwargs={"connection_id": self.connection.pk})
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/samlmetadata+xml")
        self.assertContains(response, self.connection.entity_id)
        self.assertContains(response, self.connection.acs_url)

    def test_registered_acs_and_slo_paths_reject_other_hosts_and_paths(self) -> None:
        self.connection.acs_url = f"https://attacker.example/saml/v1/{self.connection.pk}/acs/"

        with self.assertRaises(ValueError):
            validate_connection_endpoints(self.connection)

    def test_nameid_binding_is_hashed_and_encrypted_and_never_auto_links_by_email(self) -> None:
        user = User.objects.create_user(username=f"user-{uuid4().hex}", email="user@example.test")
        membership = OrganizationMembership.objects.create(
            organization=self.organization,
            user=user,
            status=OrganizationMembership.Status.ACTIVE,
            role=OrganizationMembership.Role.MEMBER,
        )
        binding = create_identity_binding(
            connection=self.connection,
            membership=membership,
            name_id="stable-provider-subject",
            name_id_format=self.connection.name_id_format,
            actor=user,
        )

        self.assertNotEqual(binding.subject_digest, "stable-provider-subject")
        self.assertNotEqual(binding.encrypted_name_id, "stable-provider-subject")
        self.assertNotIn("stable-provider-subject", str(binding.__dict__))

    def test_identity_binding_rejects_cross_tenant_membership(self) -> None:
        user = User.objects.create_user(username=f"user-{uuid4().hex}", email="user@example.test")
        other_organization = Organization.objects.create(
            slug=f"other-{uuid4().hex[:8]}", name="Other tenant"
        )
        membership = OrganizationMembership.objects.create(
            organization=other_organization,
            user=user,
            status=OrganizationMembership.Status.ACTIVE,
            role=OrganizationMembership.Role.MEMBER,
        )

        with self.assertRaises(PermissionDenied):
            create_identity_binding(
                connection=self.connection,
                membership=membership,
                name_id="stable-provider-subject",
                name_id_format=self.connection.name_id_format,
                actor=user,
            )

    def test_connection_creation_does_not_allow_a_status_without_certificates(self) -> None:
        connection = SamlConnection(
            organization=self.organization,
            name="Missing keys",
            status=SamlConnection.Status.ACTIVE,
            entity_id=f"https://iam.example.test/entity/{uuid4()}",
            acs_url=f"https://iam.example.test/saml/v1/{uuid4()}/acs/",
            slo_url=f"https://iam.example.test/saml/v1/{uuid4()}/sls/",
            idp_entity_id="https://idp.example.test/realm",
            idp_sso_url="https://idp.example.test/sso",
        )
        with self.assertRaises(DjangoValidationError):
            connection.full_clean()

    def _active_binding(self) -> User:
        user = User.objects.create_user(username=f"user-{uuid4().hex}", email="user@example.test")
        membership = OrganizationMembership.objects.create(
            organization=self.organization,
            user=user,
            status=OrganizationMembership.Status.ACTIVE,
            role=OrganizationMembership.Role.MEMBER,
        )
        create_identity_binding(
            connection=self.connection,
            membership=membership,
            name_id="stable-provider-subject",
            name_id_format=self.connection.name_id_format,
            actor=user,
        )
        return user

    def _signed_response(
        self,
        request_id: str,
        *,
        name_id: str = "stable-provider-subject",
        issuer: str | None = None,
        audience: str | None = None,
        destination: str | None = None,
        recipient: str | None = None,
        in_response_to: str | None = None,
        not_before: datetime | None = None,
        not_on_or_after: datetime | None = None,
        include_attributes: bool = True,
        signing_key: rsa.RSAPrivateKey | None = None,
        signing_certificate: str | None = None,
        sign_assertion: bool = True,
        sign_response: bool = True,
        mutate: Callable[[etree._Element], None] | None = None,
        signature_algorithm: str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        digest_algorithm: str = "http://www.w3.org/2001/04/xmlenc#sha256",
    ) -> str:
        from lxml import etree

        protocol_ns = "urn:oasis:names:tc:SAML:2.0:protocol"
        assertion_ns = "urn:oasis:names:tc:SAML:2.0:assertion"
        root = etree.Element(
            f"{{{protocol_ns}}}Response",
            nsmap={"samlp": protocol_ns, "saml": assertion_ns},
            ID=f"_{uuid4().hex}",
            Version="2.0",
            IssueInstant=(datetime.now(UTC) - timedelta(seconds=1))
            .isoformat()
            .replace("+00:00", "Z"),
            Destination=destination or self.connection.acs_url,
            InResponseTo=in_response_to or request_id,
        )
        response_issuer = etree.SubElement(root, f"{{{assertion_ns}}}Issuer")
        response_issuer.text = issuer or self.connection.idp_entity_id
        status = etree.SubElement(root, f"{{{protocol_ns}}}Status")
        status_code = etree.SubElement(status, f"{{{protocol_ns}}}StatusCode")
        status_code.set("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")

        assertion = etree.SubElement(
            root,
            f"{{{assertion_ns}}}Assertion",
            ID=f"_{uuid4().hex}",
            Version="2.0",
            IssueInstant=(datetime.now(UTC) - timedelta(seconds=1))
            .isoformat()
            .replace("+00:00", "Z"),
        )
        assertion_issuer = etree.SubElement(assertion, f"{{{assertion_ns}}}Issuer")
        assertion_issuer.text = issuer or self.connection.idp_entity_id
        subject = etree.SubElement(assertion, f"{{{assertion_ns}}}Subject")
        name_id_element = etree.SubElement(
            subject,
            f"{{{assertion_ns}}}NameID",
            Format=self.connection.name_id_format,
        )
        name_id_element.text = name_id
        confirmation = etree.SubElement(
            subject,
            f"{{{assertion_ns}}}SubjectConfirmation",
            Method="urn:oasis:names:tc:SAML:2.0:cm:bearer",
        )
        confirmation_data = etree.SubElement(
            confirmation,
            f"{{{assertion_ns}}}SubjectConfirmationData",
            Recipient=recipient or self.connection.acs_url,
            InResponseTo=in_response_to or request_id,
            NotOnOrAfter=(not_on_or_after or datetime.now(UTC) + timedelta(minutes=5))
            .isoformat()
            .replace("+00:00", "Z"),
        )
        del confirmation_data
        conditions = etree.SubElement(
            assertion,
            f"{{{assertion_ns}}}Conditions",
            NotBefore=(not_before or datetime.now(UTC) - timedelta(minutes=1))
            .isoformat()
            .replace("+00:00", "Z"),
            NotOnOrAfter=(not_on_or_after or datetime.now(UTC) + timedelta(minutes=5))
            .isoformat()
            .replace("+00:00", "Z"),
        )
        audience_restriction = etree.SubElement(
            conditions, f"{{{assertion_ns}}}AudienceRestriction"
        )
        audience_element = etree.SubElement(audience_restriction, f"{{{assertion_ns}}}Audience")
        audience_element.text = audience or self.connection.entity_id
        authn_statement = etree.SubElement(
            assertion,
            f"{{{assertion_ns}}}AuthnStatement",
            AuthnInstant=(datetime.now(UTC) - timedelta(seconds=1))
            .isoformat()
            .replace("+00:00", "Z"),
            SessionIndex=f"_{uuid4().hex}",
        )
        authn_context = etree.SubElement(authn_statement, f"{{{assertion_ns}}}AuthnContext")
        context_class = etree.SubElement(authn_context, f"{{{assertion_ns}}}AuthnContextClassRef")
        context_class.text = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        if include_attributes:
            attribute_statement = etree.SubElement(
                assertion, f"{{{assertion_ns}}}AttributeStatement"
            )
            attribute = etree.SubElement(
                attribute_statement,
                f"{{{assertion_ns}}}Attribute",
                Name="givenName",
            )
            attribute_value = etree.SubElement(attribute, f"{{{assertion_ns}}}AttributeValue")
            attribute_value.text = "Saml"

        if mutate:
            mutate(root)
        key = signing_key or self.key
        cert = signing_certificate or self.certificate_pem
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8")
        if sign_assertion:
            signed_assertion = OneLogin_Saml2_Utils.add_sign(
                etree.tostring(assertion),
                key_pem,
                cert,
                sign_algorithm=signature_algorithm,
                digest_algorithm=digest_algorithm,
            )
            root.replace(assertion, etree.fromstring(signed_assertion))
        signed_response = etree.tostring(root)
        if sign_response:
            signed_response = OneLogin_Saml2_Utils.add_sign(
                signed_response,
                key_pem,
                cert,
                sign_algorithm=signature_algorithm,
                digest_algorithm=digest_algorithm,
            )
        return base64.b64encode(signed_response).decode("ascii")

    def _consume_signed_response(self, response_value: str) -> tuple[str, User, str]:
        user = self._active_binding()
        flow = start_login(str(self.connection.pk))
        protocol_request = SamlProtocolRequest.objects.get(
            connection=self.connection, kind=SamlProtocolRequest.Kind.LOGIN
        )
        signed_response = response_value or self._signed_response(protocol_request.request_id)
        request = RequestFactory().post(
            reverse("saml:acs", kwargs={"connection_id": self.connection.pk}),
            data={"SAMLResponse": signed_response, "RelayState": flow.relay_state},
        )
        request.COOKIES[correlation_cookie_name(flow.relay_state)] = flow.browser_binding
        request.user = AnonymousUser()
        request.session = SessionStore()
        return_path = consume_login_response(
            request,
            str(self.connection.pk),
            relay_state=flow.relay_state,
            saml_response=signed_response,
        )
        return return_path, user, flow.relay_state

    def test_signed_response_creates_session_for_explicitly_prebound_tenant_membership(
        self,
    ) -> None:
        self.connection.attribute_mapping = {"givenName": "first_name"}
        self.connection.save()
        user = self._active_binding()
        flow = start_login(str(self.connection.pk), "/api/docs/")
        protocol_request = SamlProtocolRequest.objects.get(
            connection=self.connection, kind=SamlProtocolRequest.Kind.LOGIN
        )
        signed_response = self._signed_response(protocol_request.request_id)
        request = RequestFactory().post(
            reverse("saml:acs", kwargs={"connection_id": self.connection.pk}),
            data={"SAMLResponse": signed_response, "RelayState": flow.relay_state},
        )
        request.COOKIES[correlation_cookie_name(flow.relay_state)] = flow.browser_binding
        request.user = AnonymousUser()
        request.session = SessionStore()

        return_path = consume_login_response(
            request,
            str(self.connection.pk),
            relay_state=flow.relay_state,
            saml_response=signed_response,
        )

        self.assertEqual(return_path, "/api/docs/")
        self.assertEqual(request.user.pk, user.pk)
        self.assertEqual(request.session["iam_saml_organization_id"], str(self.organization.pk))
        self.assertEqual(request.session["iam_saml_membership_id"], str(user.memberships.get().pk))
        user.refresh_from_db()
        self.assertEqual(user.first_name, "Saml")

    def _login_attempt(self):
        flow = start_login(str(self.connection.pk), "/api/v1/users/me/")
        pending = SamlProtocolRequest.objects.filter(connection=self.connection).latest(
            "created_at"
        )
        request = RequestFactory().post(self.connection.acs_url)
        request.COOKIES[correlation_cookie_name(flow.relay_state)] = flow.browser_binding
        request.user = AnonymousUser()
        request.session = SessionStore()
        return request, flow, pending

    def _consume(self, request, flow, response: str) -> str:
        return consume_login_response(
            request, str(self.connection.pk), relay_state=flow.relay_state, saml_response=response
        )

    def test_signed_negative_protocol_profiles(self) -> None:
        self._active_binding()
        rogue_key, rogue_certificate = self._make_certificate()
        cases: dict[str, dict[str, Any]] = {
            "untrusted_certificate": {
                "signing_key": rogue_key,
                "signing_certificate": rogue_certificate,
            },
            "expired": {"not_on_or_after": datetime.now(UTC) - timedelta(minutes=5)},
            "not_yet_valid": {"not_before": datetime.now(UTC) + timedelta(minutes=3)},
            "audience": {"audience": "https://other.example.test/sp"},
            "issuer": {"issuer": "https://other.example.test/idp"},
            "destination": {"destination": self.connection.acs_url + "other/"},
            "recipient": {"recipient": self.connection.acs_url + "other/"},
            "in_response_to": {"in_response_to": "_unsolicited"},
            "missing_attributes": {"include_attributes": False},
            "unbound_subject": {"name_id": "same-email-is-not-an-identity@example.test"},
            "unsigned_assertion": {"sign_assertion": False},
            "unsigned_response": {"sign_response": False},
            "unsigned_both": {"sign_assertion": False, "sign_response": False},
            "sha1": {
                "signature_algorithm": "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
                "digest_algorithm": "http://www.w3.org/2000/09/xmldsig#sha1",
            },
        }
        for label, kwargs in cases.items():
            with self.subTest(case=label):
                request, flow, pending = self._login_attempt()
                response = self._signed_response(pending.request_id, **kwargs)
                with self.assertRaises(SamlFlowError):
                    self._consume(request, flow, response)
                self.assertFalse(request.user.is_authenticated)
                self.assertNotIn("_auth_user_id", request.session)

    def test_signed_missing_and_conflicting_claims_fail_closed(self) -> None:
        self._active_binding()
        ns = {
            "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
            "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
        }

        def remove(root, path, attribute=None):
            node = root.xpath(path, namespaces=ns)[0]
            if attribute:
                del node.attrib[attribute]
            else:
                node.getparent().remove(node)

        mutations = {
            "response_correlation": lambda r: r.attrib.pop("InResponseTo"),
            "response_destination": lambda r: r.attrib.pop("Destination"),
            "response_issuer": lambda r: remove(r, "./saml:Issuer"),
            "assertion_issuer": lambda r: remove(r, "./saml:Assertion/saml:Issuer"),
            "conditions": lambda r: remove(r, ".//saml:Conditions"),
            "not_before": lambda r: remove(r, ".//saml:Conditions", "NotBefore"),
            "not_after": lambda r: remove(r, ".//saml:Conditions", "NotOnOrAfter"),
            "confirmation_correlation": lambda r: remove(
                r, ".//saml:SubjectConfirmationData", "InResponseTo"
            ),
            "confirmation_recipient": lambda r: remove(
                r, ".//saml:SubjectConfirmationData", "Recipient"
            ),
            "subject": lambda r: remove(r, ".//saml:NameID"),
            "freshness": lambda r: r.set("IssueInstant", "2020-01-01T00:00:00Z"),
            "future_freshness": lambda r: r.set("IssueInstant", "2099-01-01T00:00:00Z"),
            "qualifier": lambda r: r.xpath(".//saml:NameID", namespaces=ns)[0].set(
                "SPNameQualifier", "https://other.example.test/sp"
            ),
        }
        for label, mutation in mutations.items():
            with self.subTest(case=label):
                request, flow, pending = self._login_attempt()
                value = self._signed_response(pending.request_id, mutate=mutation)
                with self.assertRaises(SamlFlowError):
                    self._consume(request, flow, value)
                self.assertFalse(request.user.is_authenticated)

    def test_tampering_wrapping_malformed_xml_and_xxe_are_rejected_without_logging_payloads(
        self,
    ) -> None:
        self._active_binding()
        request, flow, pending = self._login_attempt()
        signed = self._signed_response(pending.request_id)
        decoded = base64.b64decode(signed)
        ns = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}
        wrapping = etree.fromstring(decoded)
        assertion = wrapping.xpath("./saml:Assertion", namespaces=ns)[0]
        from copy import deepcopy

        wrapping.append(deepcopy(assertion))
        attacks = [
            base64.b64encode(
                decoded.replace(b"stable-provider-subject", b"ATTACK-PAYLOAD-SENTINEL")
            ).decode(),
            base64.b64encode(etree.tostring(wrapping)).decode(),
            base64.b64encode(b"<broken-ATTACK-PAYLOAD-SENTINEL").decode(),
            base64.b64encode(
                b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///ATTACK-PAYLOAD-SENTINEL">]><x>&e;</x>'
            ).decode(),
            "not-base64-ATTACK-PAYLOAD-SENTINEL",
        ]
        for value in attacks:
            with (
                self.subTest(attack=attacks.index(value)),
                self.assertLogs("apps.saml.services", level="WARNING") as captured,
            ):
                with self.assertRaises(SamlFlowError):
                    self._consume(request, flow, value)
                self.assertNotIn("ATTACK-PAYLOAD-SENTINEL", " ".join(captured.output))
                self.assertNotIn(value, " ".join(captured.output))
                self.assertFalse(request.user.is_authenticated)

    def test_request_replay_and_browser_correlation(self) -> None:
        self._active_binding()
        request, flow, pending = self._login_attempt()
        value = self._signed_response(pending.request_id)
        request.COOKIES.clear()
        with self.assertRaises(SamlFlowError):
            self._consume(request, flow, value)
        request.COOKIES[correlation_cookie_name(flow.relay_state)] = "a" * 43
        with self.assertRaises(SamlFlowError):
            self._consume(request, flow, value)
        request.COOKIES[correlation_cookie_name(flow.relay_state)] = flow.browser_binding
        self._consume(request, flow, value)
        replay_request = RequestFactory().post(self.connection.acs_url)
        replay_request.COOKIES.update(request.COOKIES)
        replay_request.user = AnonymousUser()
        replay_request.session = SessionStore()
        with self.assertRaises(SamlFlowError):
            self._consume(replay_request, flow, value)
        self.assertFalse(replay_request.user.is_authenticated)

    def test_replay_identifiers_are_global_and_atomic(self) -> None:
        from apps.saml.services import _record_replay_markers

        _record_replay_markers(self.connection, ["_replay-response", "_replay-assertion"])
        with self.assertRaises(SamlFlowError):
            _record_replay_markers(self.connection, ["_replay-assertion"])

    def test_pending_expiration_relay_state_and_connection_mismatch(self) -> None:
        self._active_binding()
        request, flow, pending = self._login_attempt()
        value = self._signed_response(pending.request_id)
        with self.assertRaises(SamlFlowError):
            consume_login_response(
                request, str(uuid4()), relay_state=flow.relay_state, saml_response=value
            )
        with self.assertRaises(SamlFlowError):
            consume_login_response(
                request, str(self.connection.pk), relay_state="wrong-state", saml_response=value
            )
        SamlProtocolRequest.objects.filter(pk=pending.pk).update(
            expires_at=datetime.now(UTC) - timedelta(seconds=1)
        )
        with self.assertRaises(SamlFlowError):
            self._consume(request, flow, value)
        self.assertFalse(request.user.is_authenticated)

    def test_certificate_overlap_accepts_new_signer_then_retirement_rejects_it(self) -> None:
        self._active_binding()
        new_key, new_certificate = self._make_certificate()
        trusted = SamlTrustedCertificate.objects.create(
            connection=self.connection,
            certificate_pem=new_certificate,
            fingerprint_sha256=certificate_fingerprint(new_certificate),
        )
        request, flow, pending = self._login_attempt()
        self._consume(
            request,
            flow,
            self._signed_response(
                pending.request_id, signing_key=new_key, signing_certificate=new_certificate
            ),
        )
        trusted.active = False
        trusted.save()
        request, flow, pending = self._login_attempt()
        with self.assertRaises(SamlFlowError):
            self._consume(
                request,
                flow,
                self._signed_response(
                    pending.request_id, signing_key=new_key, signing_certificate=new_certificate
                ),
            )

    def test_mfa_required_and_inactive_memberships_cannot_authenticate(self) -> None:
        from apps.organizations.models import AuthenticationPolicy

        user = self._active_binding()
        request, flow, pending = self._login_attempt()
        user.memberships.update(status=OrganizationMembership.Status.SUSPENDED)
        with self.assertRaises(SamlFlowError):
            self._consume(request, flow, self._signed_response(pending.request_id))
        AuthenticationPolicy.objects.create(organization=self.organization, mfa_required=True)
        with self.assertRaises(SamlFlowError):
            start_login(str(self.connection.pk))

    def test_saml_session_is_tenant_bound_and_revalidated(self) -> None:
        from django.test import Client

        user = self._active_binding()
        other = Organization.objects.create(slug=f"other-{uuid4().hex[:8]}", name="Other")
        OrganizationMembership.objects.create(
            organization=other, user=user, role="owner", status="active"
        )
        request, flow, pending = self._login_attempt()
        self._consume(request, flow, self._signed_response(pending.request_id))
        request.session.save()
        client = Client()
        client.cookies[settings.SESSION_COOKIE_NAME] = request.session.session_key
        self.assertEqual(client.get("/api/v1/users/me/").status_code, 200)
        self.assertEqual(client.get(f"/api/v1/organizations/{other.pk}/").status_code, 404)
        self.assertEqual(
            client.get(
                "/api/v1/platform/users/00000000-0000-0000-0000-000000000001/history/"
            ).status_code,
            404,
        )
        self.assertEqual(client.get("/admin/").status_code, 404)
        SamlIdentityBinding.objects.filter(connection=self.connection).update(active=False)
        self.assertEqual(client.get("/api/v1/users/me/").status_code, 401)

    def _logout_response_request(
        self, flow: SamlRedirect, pending: SamlProtocolRequest, **attributes: str
    ):
        protocol = "urn:oasis:names:tc:SAML:2.0:protocol"
        assertion = "urn:oasis:names:tc:SAML:2.0:assertion"
        values = {
            "ID": f"_{uuid4().hex}",
            "Version": "2.0",
            "IssueInstant": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "Destination": self.connection.slo_url,
            "InResponseTo": pending.request_id,
        }
        values.update(attributes)
        root = etree.Element(
            f"{{{protocol}}}LogoutResponse", nsmap={"samlp": protocol, "saml": assertion}, **values
        )
        etree.SubElement(root, f"{{{assertion}}}Issuer").text = self.connection.idp_entity_id
        status = etree.SubElement(root, f"{{{protocol}}}Status")
        etree.SubElement(
            status, f"{{{protocol}}}StatusCode", Value="urn:oasis:names:tc:SAML:2.0:status:Success"
        )
        parameters = {
            "SAMLResponse": OneLogin_Saml2_Utils.deflate_and_base64_encode(etree.tostring(root)),
            "RelayState": flow.relay_state,
        }
        auth = new_auth(
            self.connection, configured_request_data(self.connection, logout_response=True)
        )
        auth.add_response_signature(parameters, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
        request = RequestFactory().get(f"{self.connection.slo_url}?{urlencode(parameters)}")
        request.COOKIES[correlation_cookie_name(flow.relay_state)] = flow.browser_binding
        return request

    def test_signed_logout_roundtrip_clears_session_and_consumes_request(self) -> None:
        self._active_binding()
        request, login_flow, pending = self._login_attempt()
        self._consume(request, login_flow, self._signed_response(pending.request_id))
        flow = start_logout(request, "/api/docs/")
        self.assertIsNotNone(flow)
        assert flow is not None
        self.assertFalse(request.user.is_authenticated)
        self.assertNotIn("_auth_user_id", request.session)
        pending = SamlProtocolRequest.objects.get(kind="logout")
        callback = self._logout_response_request(flow, pending)
        self.assertEqual(
            consume_logout_response(
                callback, str(self.connection.pk), relay_state=flow.relay_state
            ),
            "/api/docs/",
        )
        with self.assertRaises(SamlFlowError):
            consume_logout_response(callback, str(self.connection.pk), relay_state=flow.relay_state)

    def test_logout_invalid_signature_destination_and_correlation_fail_closed(self) -> None:
        self._active_binding()
        for attrs in (
            {"Destination": self.connection.slo_url + "other/"},
            {"InResponseTo": "_other"},
            {"IssueInstant": "2020-01-01T00:00:00Z"},
            {},
        ):
            with self.subTest(attributes=attrs):
                request, flow, pending = self._login_attempt()
                self._consume(request, flow, self._signed_response(pending.request_id))
                logout_flow = start_logout(request)
                self.assertIsNotNone(logout_flow)
                assert logout_flow is not None
                pending = SamlProtocolRequest.objects.filter(kind="logout").latest("created_at")
                callback = self._logout_response_request(logout_flow, pending, **attrs)
                if not attrs:
                    params = callback.GET.copy()
                    params["Signature"] = "invalid"
                    callback = RequestFactory().get(
                        f"{self.connection.slo_url}?{params.urlencode()}"
                    )
                    callback.COOKIES[correlation_cookie_name(logout_flow.relay_state)] = (
                        logout_flow.browser_binding
                    )
                with self.assertRaises(SamlFlowError):
                    consume_logout_response(
                        callback, str(self.connection.pk), relay_state=logout_flow.relay_state
                    )

    def test_dangerous_signature_transforms_and_external_references_rejected_before_xmlsec(
        self,
    ) -> None:
        from apps.saml.toolkit import validate_inbound_message

        request, flow, pending = self._login_attempt()
        del request, flow
        xml = base64.b64decode(self._signed_response(pending.request_id))
        ds = {"ds": "http://www.w3.org/2000/09/xmldsig#"}
        for label, replacement in (
            ("xslt", "http://www.w3.org/TR/1999/REC-xslt-19991116"),
            ("xpath", "http://www.w3.org/TR/1999/REC-xpath-19991116"),
            ("external", "https://attacker.example/payload"),
            ("xpointer", "#xpointer(/)"),
        ):
            with self.subTest(case=label):
                root = etree.fromstring(xml)
                if label in {"xslt", "xpath"}:
                    root.xpath(".//ds:Transform", namespaces=ds)[0].set("Algorithm", replacement)
                else:
                    root.xpath(".//ds:Reference", namespaces=ds)[0].set("URI", replacement)
                with self.assertRaises(ValueError):
                    validate_inbound_message(base64.b64encode(etree.tostring(root)).decode())


class SamlIdentityBindingModelTests(TestCase):
    def test_binding_model_declares_tenant_membership_and_connection_relationships(self) -> None:
        self.assertEqual(
            {field.name for field in SamlIdentityBinding._meta.fields},
            {
                "id",
                "created_at",
                "updated_at",
                "connection",
                "membership",
                "name_id_format",
                "subject_digest",
                "encrypted_name_id",
                "active",
            },
        )
