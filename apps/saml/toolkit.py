"""Strict adapter for the OneLogin python3-saml Service Provider toolkit."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import stat
import zlib
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings
from django.http.request import validate_host
from django.urls import reverse
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.settings import OneLogin_Saml2_Settings
from onelogin.saml2.utils import OneLogin_Saml2_Utils
from onelogin.saml2.xml_utils import OneLogin_Saml2_XML

from apps.saml.models import SamlConnection, SamlSigningCertificate, SamlTrustedCertificate

PRIVATE_KEY_REFERENCE_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
MAX_PRIVATE_KEY_BYTES = 16_384
APPROVED_SIGNATURE_ALGORITHMS = {
    f"http://www.w3.org/2001/04/xmldsig-more#rsa-sha{bits}" for bits in (256, 384, 512)
}
APPROVED_DIGEST_ALGORITHMS = {
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
}
CANONICALIZATION_ALGORITHMS = {
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
}
ENVELOPED_SIGNATURE_TRANSFORM = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
XML_ID_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.-]{0,255}\Z")


def validate_inbound_message(value: str, *, redirect_binding: bool = False) -> None:
    """Bound input and reject dangerous XML features; the toolkit verifies all signatures."""
    limit = settings.SAML_MAX_MESSAGE_BYTES
    if not value or len(value) > limit:
        raise ValueError("Invalid SAML message size.")
    try:
        decoded = base64.b64decode(value, validate=True)
        if redirect_binding:
            decoder = zlib.decompressobj(-zlib.MAX_WBITS)
            decoded = decoder.decompress(decoded, limit + 1)
            if len(decoded) > limit or not decoder.eof or decoder.unused_data:
                raise ValueError("Invalid SAML Redirect message.")
        if len(decoded) > limit:
            raise ValueError("Invalid SAML message size.")
        root = OneLogin_Saml2_XML.to_etree(decoded)
    except (binascii.Error, zlib.error, UnicodeError) as exc:
        raise ValueError("Invalid SAML encoding.") from exc
    protocol = "{urn:oasis:names:tc:SAML:2.0:protocol}"
    assertion_tag = "{urn:oasis:names:tc:SAML:2.0:assertion}Assertion"
    ds = "{http://www.w3.org/2000/09/xmldsig#}"
    expected_root = "LogoutResponse" if redirect_binding else "Response"
    if root.tag != protocol + expected_root:
        raise ValueError("Unsupported SAML message type.")
    pending = [(root, 1)]
    node_count = 0
    while pending:
        node, depth = pending.pop()
        node_count += 1
        if node_count > 10_000 or depth > 64:
            raise ValueError("SAML XML structure exceeds the processing limits.")
        pending.extend((child, depth + 1) for child in node)
    identifiers = [node.get("ID") for node in root.iter() if node.get("ID") is not None]
    if any(not XML_ID_RE.fullmatch(value) for value in identifiers) or len(identifiers) != len(
        set(identifiers)
    ):
        raise ValueError("Invalid or duplicated SAML identifiers.")
    assertions = list(root.iter(assertion_tag))
    if redirect_binding:
        if assertions:
            raise ValueError("Assertions are not permitted in logout responses.")
    elif len(assertions) != 1 or assertions[0].getparent() is not root:
        raise ValueError("Exactly one direct assertion is required.")
    for node in root.iter():
        if node.tag in {
            ds + "RetrievalMethod",
            "{http://www.w3.org/2009/xmldsig11#}KeyInfoReference",
        } or str(node.tag).startswith(
            ("{http://www.w3.org/2001/04/xmlenc#}", "{http://www.w3.org/2009/xmlenc11#}")
        ):
            raise ValueError("Indirect keys and encrypted SAML messages are not supported.")
        if node.tag in {ds + "Transform", ds + "CanonicalizationMethod"}:
            allowed = CANONICALIZATION_ALGORITHMS | (
                {ENVELOPED_SIGNATURE_TRANSFORM} if node.tag == ds + "Transform" else set()
            )
            if node.get("Algorithm") not in allowed:
                raise ValueError("Unsupported XML transform.")
        if (
            node.tag == ds + "SignatureMethod"
            and node.get("Algorithm") not in APPROVED_SIGNATURE_ALGORITHMS
        ):
            raise ValueError("Unsupported signature algorithm.")
        if (
            node.tag == ds + "DigestMethod"
            and node.get("Algorithm") not in APPROVED_DIGEST_ALGORITHMS
        ):
            raise ValueError("Unsupported digest algorithm.")
    signatures = list(root.iter(ds + "Signature"))
    if not redirect_binding and len(signatures) != 2:
        raise ValueError("Both response and assertion signatures are required.")
    if not redirect_binding and (
        sum(signature.getparent() is root for signature in signatures) != 1
        or sum(signature.getparent() is assertions[0] for signature in signatures) != 1
    ):
        raise ValueError("Response and assertion must each have one direct signature.")
    for signature in signatures:
        parent = signature.getparent()
        if parent is not root and (redirect_binding or parent is not assertions[0]):
            raise ValueError("Signature is outside the permitted signed elements.")
        references = list(signature.iter(ds + "Reference"))
        if (
            len(references) != 1
            or not parent.get("ID")
            or references[0].get("URI") != "#" + parent.get("ID")
        ):
            raise ValueError("Only exact same-document signature references are permitted.")


def certificate_fingerprint(certificate_pem: str) -> str:
    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("Invalid X.509 certificate.") from exc
    key = certificate.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("SAML certificates must use RSA keys of at least 2048 bits.")
    return certificate.fingerprint(hashes.SHA256()).hex()


def validate_private_key_reference(reference: str) -> None:
    if not PRIVATE_KEY_REFERENCE_RE.fullmatch(reference) or reference in {".", ".."}:
        raise ValueError("Private key reference must be a secret-file name, not a path.")


def _read_private_key(reference: str) -> bytes:
    validate_private_key_reference(reference)
    root = Path(settings.SAML_PRIVATE_KEY_ROOT).resolve(strict=True)
    candidate = root / reference
    if candidate.is_symlink():
        raise ValueError("Private key references cannot be symbolic links.")
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(
            "Private key reference is outside the configured secret directory."
        ) from exc
    file_stat = resolved.stat()
    if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_mode & 0o027:
        raise ValueError("Private key file permissions or type are unsafe.")
    if file_stat.st_size > MAX_PRIVATE_KEY_BYTES:
        raise ValueError("Private key file exceeds the configured size limit.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(resolved, flags)
    try:
        content = os.read(descriptor, MAX_PRIVATE_KEY_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(content) > MAX_PRIVATE_KEY_BYTES:
        raise ValueError("Private key file exceeds the configured size limit.")
    return content


def _validate_key_pair(certificate_pem: str, private_key_reference: str) -> bytes:
    key_data = _read_private_key(private_key_reference)
    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
        private_key = serialization.load_pem_private_key(key_data, password=None)
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise ValueError("Configured signing certificate or private key is invalid.") from exc
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < 2048:
        raise ValueError("SAML signing keys must use RSA with at least 2048 bits.")
    certificate_public = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_public = private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if certificate_public != private_public:
        raise ValueError("Signing certificate does not match its private key.")
    return key_data


def _pem_body(certificate_pem: str) -> str:
    return "".join(
        line.strip() for line in certificate_pem.splitlines() if not line.startswith("-----")
    )


def _certificate_is_current(certificate_pem: str, valid_until: datetime | None) -> bool:
    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return False
    now = datetime.now(UTC)
    return certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc and (
        valid_until is None or valid_until > now
    )


def active_trusted_certificates(connection: SamlConnection) -> list[SamlTrustedCertificate]:
    return [
        certificate
        for certificate in connection.trusted_certificates.filter(active=True).order_by(
            "created_at"
        )
        if _certificate_is_current(certificate.certificate_pem, certificate.valid_until)
    ]


def active_signing_certificate(connection: SamlConnection) -> SamlSigningCertificate:
    certificate = connection.signing_certificates.get(is_active_signing=True)
    if not _certificate_is_current(certificate.certificate_pem, certificate.valid_until):
        raise ValueError("Active SAML signing certificate is not currently valid.")
    return certificate


def build_settings(connection: SamlConnection) -> dict[str, object]:
    signing_certificate = active_signing_certificate(connection)
    trusted_certificates = active_trusted_certificates(connection)
    if not trusted_certificates:
        raise ValueError("No currently valid IdP signing certificates are configured.")
    private_key = _validate_key_pair(
        signing_certificate.certificate_pem, signing_certificate.private_key_reference
    ).decode("utf-8")
    trusted_values = [_pem_body(item.certificate_pem) for item in trusted_certificates]
    sp_values: list[str] = []
    for certificate in connection.signing_certificates.filter(publish_in_metadata=True).order_by(
        "created_at"
    ):
        if _certificate_is_current(certificate.certificate_pem, certificate.valid_until):
            sp_values.append(certificate.certificate_pem)
    if not sp_values:
        sp_values = [signing_certificate.certificate_pem]
    return {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": connection.entity_id,
            "assertionConsumerService": {
                "url": connection.acs_url,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            },
            "singleLogoutService": {
                "url": connection.slo_url,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            },
            "x509cert": signing_certificate.certificate_pem,
            "x509certNew": next(
                (value for value in sp_values if value != signing_certificate.certificate_pem), ""
            ),
            "NameIDFormat": connection.name_id_format,
            "privateKey": private_key,
        },
        "idp": {
            "entityId": connection.idp_entity_id,
            "singleSignOnService": {
                "url": connection.idp_sso_url,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            },
            "singleLogoutService": (
                {
                    "url": connection.idp_slo_url,
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
                }
                if connection.idp_slo_url
                else {}
            ),
            "x509certMulti": {"signing": trusted_values},
        },
        "security": {
            "authnRequestsSigned": connection.sign_authn_requests,
            "logoutRequestSigned": connection.sign_logout_requests,
            "logoutResponseSigned": True,
            "wantMessagesSigned": True,
            "wantAssertionsSigned": True,
            "wantNameId": True,
            "wantAttributeStatement": True,
            "rejectDeprecatedAlgorithm": True,
            "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
            "requestedAuthnContext": False,
            "allowRepeatAttributeName": False,
            "failOnMissingInResponseTo": True,
        },
    }


def new_auth(connection: SamlConnection, request_data: dict[str, object]) -> OneLogin_Saml2_Auth:
    return OneLogin_Saml2_Auth(request_data, old_settings=build_settings(connection))


def validate_settings(connection: SamlConnection) -> None:
    OneLogin_Saml2_Settings(settings=build_settings(connection))


def validate_connection_endpoints(connection: SamlConnection) -> None:
    endpoint_hosts = getattr(settings, "SAML_ALLOWED_ENDPOINT_HOSTS", settings.ALLOWED_HOSTS)
    for field, route_name in (("acs_url", "acs"), ("slo_url", "sls")):
        parsed = urlsplit(getattr(connection, field))
        expected_path = reverse(f"saml:{route_name}", kwargs={"connection_id": connection.pk})
        scheme_valid = parsed.scheme == "https" or (
            settings.ENVIRONMENT != "production"
            and parsed.scheme == "http"
            and parsed.hostname in {"localhost", "127.0.0.1"}
        )
        if (
            not scheme_valid
            or not parsed.hostname
            or not validate_host(parsed.hostname, endpoint_hosts)
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path != expected_path
        ):
            raise ValueError(f"Invalid registered SAML {field}.")
    for field in ("entity_id", "idp_entity_id", "idp_sso_url", "idp_slo_url"):
        value = getattr(connection, field)
        if not value:
            continue
        parsed = urlsplit(value)
        is_local_http = (
            settings.ENVIRONMENT != "production"
            and parsed.scheme == "http"
            and parsed.hostname in {"localhost", "127.0.0.1"}
        )
        if (
            (parsed.scheme != "https" and not is_local_http)
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.fragment
        ):
            raise ValueError(f"Invalid SAML {field}.")


def configured_request_data(
    connection: SamlConnection,
    *,
    get_data: dict[str, str] | None = None,
    post_data: dict[str, str] | None = None,
    logout_response: bool = False,
    query_string: str = "",
) -> dict[str, object]:
    parsed = urlsplit(connection.slo_url if logout_response else connection.acs_url)
    return {
        "https": "on" if parsed.scheme == "https" else "off",
        "http_host": parsed.netloc,
        "script_name": parsed.path,
        "get_data": get_data or {},
        "post_data": post_data or {},
        "query_string": query_string,
        "validate_signature_from_qs": True,
    }


def digest_identifier(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def validate_response_profile(
    auth: OneLogin_Saml2_Auth, connection: SamlConnection, request_id: str
) -> None:
    """Apply the platform's narrower profile only after toolkit signature validation."""
    if not auth.is_authenticated() or auth.get_errors():
        raise ValueError("An authenticated toolkit response is required.")
    root = OneLogin_Saml2_XML.to_etree(auth.get_last_response_xml())
    if root.get("Destination") != connection.acs_url or root.get("InResponseTo") != request_id:
        raise ValueError("Response destination or correlation mismatch.")
    assertions = OneLogin_Saml2_XML.query(root, "/samlp:Response/saml:Assertion")
    if len(assertions) != 1:
        raise ValueError("Exactly one unencrypted assertion is required.")
    assertion = assertions[0]
    for node in (root, assertion):
        issuers = OneLogin_Saml2_XML.query(node, "./saml:Issuer")
        if len(issuers) != 1 or issuers[0].text != connection.idp_entity_id:
            raise ValueError("A trusted issuer is required.")
        _validate_issue_instant(node.get("IssueInstant"))
    conditions = OneLogin_Saml2_XML.query(assertion, "./saml:Conditions")
    if len(conditions) != 1:
        raise ValueError("Assertion conditions are required.")
    now = datetime.now(UTC).timestamp()
    not_before = _required_timestamp(conditions[0].get("NotBefore"))
    not_after = _required_timestamp(conditions[0].get("NotOnOrAfter"))
    if not_before > now + 60 or not_after <= now or not_after <= not_before:
        raise ValueError("Assertion is outside the permitted time window.")
    if not_after - not_before > settings.SAML_MAX_ASSERTION_AGE_SECONDS + 60:
        raise ValueError("Assertion validity window is too long.")
    restrictions = OneLogin_Saml2_XML.query(conditions[0], "./saml:AudienceRestriction")
    if not restrictions or any(
        connection.entity_id
        not in [node.text for node in OneLogin_Saml2_XML.query(item, "./saml:Audience")]
        for item in restrictions
    ):
        raise ValueError("Every audience restriction must include this SP.")
    confirmations = OneLogin_Saml2_XML.query(assertion, "./saml:Subject/saml:SubjectConfirmation")
    valid_confirmation = False
    for confirmation in confirmations:
        if confirmation.get("Method") != "urn:oasis:names:tc:SAML:2.0:cm:bearer":
            continue
        data = OneLogin_Saml2_XML.query(confirmation, "./saml:SubjectConfirmationData")
        if len(data) != 1:
            continue
        item = data[0]
        if item.get("Recipient") != connection.acs_url or item.get("InResponseTo") != request_id:
            continue
        if _required_timestamp(item.get("NotOnOrAfter")) <= now:
            continue
        if item.get("NotBefore") and _required_timestamp(item.get("NotBefore")) > now:
            continue
        valid_confirmation = True
    if not valid_confirmation:
        raise ValueError("A correlated exact-recipient subject confirmation is required.")
    if auth.get_nameid_nq() not in (None, "", connection.idp_entity_id):
        raise ValueError("NameID qualifier mismatch.")
    if auth.get_nameid_spnq() not in (None, "", connection.entity_id):
        raise ValueError("NameID SP qualifier mismatch.")


def _required_timestamp(value: str | None) -> float:
    if not value:
        raise ValueError("Required SAML timestamp is missing.")
    return float(OneLogin_Saml2_Utils.parse_SAML_to_time(value))


def _validate_issue_instant(value: str | None) -> None:
    instant = _required_timestamp(value)
    now = datetime.now(UTC).timestamp()
    if instant > now + 60 or instant < now - settings.SAML_MAX_ASSERTION_AGE_SECONDS:
        raise ValueError("Message is outside the permitted freshness window.")


def validate_logout_response_profile(
    auth: OneLogin_Saml2_Auth, connection: SamlConnection, request_id: str
) -> None:
    root = OneLogin_Saml2_XML.to_etree(auth.get_last_response_xml())
    if root.get("Destination") != connection.slo_url or root.get("InResponseTo") != request_id:
        raise ValueError("Logout response destination or correlation mismatch.")
    issuers = OneLogin_Saml2_XML.query(root, "./saml:Issuer")
    if len(issuers) != 1 or issuers[0].text != connection.idp_entity_id:
        raise ValueError("Logout response issuer mismatch.")
    _validate_issue_instant(root.get("IssueInstant"))
