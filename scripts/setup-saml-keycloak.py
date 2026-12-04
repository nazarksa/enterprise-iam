#!/usr/bin/env python3
"""Provision only the isolated local Phase 3 SAML fixture; never the enterprise realm."""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import secrets
import shlex
import stat
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
REALM = "phase3-saml-test"
OWNER = "enterprise-iam-phase3-saml-test-v1"
USERNAME = "phase3-saml-browser"
EMAIL = "phase3-saml-browser@example.test"
NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
SUBJECT_ATTRIBUTE = "phase3SamlSubject"
STATE_PATH = ROOT / ".saml-test" / "state.json"


class SetupError(Exception):
    """Only fixed, non-sensitive messages may be supplied."""


def require(condition: object, message: str) -> None:
    if not condition:
        raise SetupError(message)


def load_environment() -> None:
    path = ROOT / ".env"
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.removeprefix("export ").partition("=")
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key.strip()):
            continue
        parts = shlex.split(value, comments=True)
        require(len(parts) <= 1, "Unsupported dotenv value; use quoted values.")
        value = parts[0] if parts else ""
        value = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}",
                       lambda match: os.environ.get(match[1], ""), value)
        os.environ.setdefault(key.strip(), value)


def local_url(value: str, *, origin: bool = False) -> str:
    parsed = urlsplit(value)
    require(
        parsed.scheme in {"http", "https"}
        and parsed.hostname in {"localhost", "127.0.0.1"}
        and not parsed.username and not parsed.password and not parsed.query
        and not parsed.fragment and (not origin or parsed.path in {"", "/"}),
        "Only loopback development URLs without credentials or queries are allowed.",
    )
    return value.rstrip("/")


def private_directory(path: Path) -> None:
    require(not path.is_symlink(), "Secret directories cannot be symbolic links.")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(path.is_dir() and not path.stat().st_mode & 0o077,
            "Secret directories must have mode 0700.")


def read_private(path: Path) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077,
                "Secret files must be regular files with mode 0600.")
        require(info.st_size <= 65536, "Secret file is too large.")
        return os.read(descriptor, 65537)
    finally:
        os.close(descriptor)


def write_new_private(path: Path, content: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)


def save_state(state: dict) -> None:
    temporary = STATE_PATH.with_suffix(".tmp")
    write_new_private(temporary, (json.dumps(state, indent=2) + "\n").encode())
    os.replace(temporary, STATE_PATH)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SetupError("Unexpected HTTP redirect; check the public Keycloak URL.")


class Keycloak:
    def __init__(self, base: str):
        self.base = base
        self.token = ""
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def request(self, method: str, path: str, payload=None, *, form=False, missing=False):
        require(path == "/realms/master/protocol/openid-connect/token"
                or path == "/admin/realms" and method == "POST"
                or path == f"/admin/realms/{REALM}"
                or path.startswith(f"/admin/realms/{REALM}/"),
                "Refusing an operation outside the isolated test realm.")
        data = None
        headers = {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if payload is not None:
            data = (urlencode(payload) if form else json.dumps(payload)).encode()
            headers["Content-Type"] = (
                "application/x-www-form-urlencoded" if form else "application/json"
            )
        request = Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=30) as response:
                body = response.read(2_000_001)
        except HTTPError as exc:
            if missing and exc.code == 404:
                return None
            raise SetupError(f"Keycloak Admin REST failed (HTTP {exc.code}).") from None
        require(len(body) <= 2_000_000, "Keycloak response exceeded the size limit.")
        return json.loads(body) if body else {}

    def login(self):
        username = os.environ.get("KEYCLOAK_BOOTSTRAP_ADMIN") or os.environ.get(
            "KC_BOOTSTRAP_ADMIN_USERNAME"
        )
        password = os.environ.get("KEYCLOAK_BOOTSTRAP_PASSWORD") or os.environ.get(
            "KC_BOOTSTRAP_ADMIN_PASSWORD"
        )
        require(username and password and password != "replace-with-random",
                "Keycloak bootstrap credentials are required in environment or dotenv.")
        result = self.request("POST", "/realms/master/protocol/openid-connect/token", {
            "client_id": "admin-cli", "grant_type": "password",
            "username": username, "password": password,
        }, form=True)
        self.token = result["access_token"]

    def configure(self, state: dict, sp_certificate: str) -> list[str]:
        prefix = f"/admin/realms/{REALM}"
        realm = self.request("GET", prefix, missing=True)
        if realm is None:
            self.request("POST", "/admin/realms", {
                "realm": REALM, "enabled": True, "sslRequired": "none",
                "registrationAllowed": False, "resetPasswordAllowed": False,
                "loginWithEmailAllowed": False, "defaultSignatureAlgorithm": "RS256",
                "attributes": {"phase3Owner": OWNER},
            })
        else:
            require(realm.get("attributes", {}).get("phase3Owner") == OWNER,
                    "Existing test realm is not owned by this setup script.")
            require(realm.get("enabled"), "The test realm is disabled.")

        profile = self.request("GET", prefix + "/users/profile")
        attributes = profile.setdefault("attributes", [])
        attribute = next((item for item in attributes if item["name"] == SUBJECT_ATTRIBUTE), None)
        subject_profile = {
            "name": SUBJECT_ATTRIBUTE, "displayName": "Phase 3 stable SAML subject",
            "permissions": {"view": ["admin"], "edit": ["admin"]},
            "multivalued": False,
        }
        if attribute is None:
            attributes.append(subject_profile)
        else:
            attribute.update(subject_profile)
        self.request("PUT", prefix + "/users/profile", profile)

        endpoint = state["app_base"] + f"/saml/v1/{state['connection_id']}"
        pem_body = "".join(line for line in sp_certificate.splitlines()
                           if not line.startswith("-----"))
        client = {
            "clientId": endpoint + "/metadata/", "name": OWNER,
            "description": OWNER, "protocol": "saml", "enabled": True,
            "redirectUris": [endpoint + "/acs/"], "fullScopeAllowed": False,
            "baseUrl": state["app_base"], "frontchannelLogout": True,
            "attributes": {
                "saml.assertion.signature": "true", "saml.server.signature": "true",
                "saml.signature.algorithm": "RSA_SHA256",
                "saml.server.signature.keyinfo.ext": "true",
                "saml.client.signature": "true", "saml.signing.certificate": pem_body,
                "saml.force.post.binding": "false", "saml.encrypt": "false",
                "saml_name_id_format": "persistent", "saml_force_name_id_format": "true",
                "saml.authnstatement": "true", "saml.onetimeuse.condition": "false",
                "saml_assertion_consumer_url_post": endpoint + "/acs/",
                "saml_single_logout_service_url_redirect": endpoint + "/sls/",
                "saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer": "CERT_SUBJECT",
            },
            "protocolMappers": [
                {
                    "name": "phase3-stable-persistent-nameid", "protocol": "saml",
                    "protocolMapper": "saml-user-attribute-nameid-mapper",
                    "consentRequired": False,
                    "config": {"user.attribute": SUBJECT_ATTRIBUTE,
                               "mapper.nameid.format": NAME_ID_FORMAT},
                },
                {
                    "name": "phase3-givenName", "protocol": "saml",
                    "protocolMapper": "saml-user-property-mapper", "consentRequired": False,
                    "config": {"user.attribute": "firstName", "attribute.name": "givenName",
                               "attribute.nameformat": "Basic"},
                },
            ],
        }
        clients = self.request("GET", prefix + "/clients?" + urlencode({
            "clientId": client["clientId"],
        }))
        require(len(clients) <= 1, "Ambiguous SAML test client.")
        if clients:
            require(clients[0].get("description") == OWNER,
                    "Existing SAML client is not owned by this setup script.")
            self.request("PUT", prefix + f"/clients/{clients[0]['id']}", client)
        else:
            self.request("POST", prefix + "/clients", client)

        users = self.request("GET", prefix + "/users?" + urlencode({
            "username": USERNAME, "exact": "true",
        }))
        require(len(users) <= 1, "Ambiguous SAML test user.")
        user = {
            "username": USERNAME, "enabled": True, "email": EMAIL,
            "emailVerified": True, "firstName": "Phase3", "lastName": "Browser",
            "requiredActions": [],
            "attributes": {SUBJECT_ATTRIBUTE: [state["subject"]], "phase3Owner": [OWNER]},
        }
        if users:
            require(users[0].get("attributes", {}).get(SUBJECT_ATTRIBUTE) == [state["subject"]],
                    "Existing IdP user does not match the saved stable subject.")
            user_id = users[0]["id"]
            self.request("PUT", prefix + f"/users/{user_id}", user)
        else:
            self.request("POST", prefix + "/users", user)
            user_id = self.request("GET", prefix + "/users?" + urlencode({
                "username": USERNAME, "exact": "true",
            }))[0]["id"]
        self.request("PUT", prefix + f"/users/{user_id}/reset-password", {
            "type": "password", "temporary": False, "value": state["password"],
        })
        keys = self.request("GET", prefix + "/keys")["keys"]
        certificates = [item["certificate"] for item in keys
                        if item.get("status") == "ACTIVE" and item.get("use") == "SIG"
                        and item.get("algorithm") == "RS256" and item.get("certificate")]
        require(certificates, "No active RSA-SHA256 IdP signing certificate was returned.")
        return ["-----BEGIN CERTIFICATE-----\n" + "\n".join(
            value[index:index + 64] for index in range(0, len(value), 64)
        ) + "\n-----END CERTIFICATE-----\n" for value in certificates]


def provision_django(state: dict, certificate: str, trusted: list[str], key_reference: str):
    from cryptography import x509
    from django.db import transaction
    from django.utils import timezone

    from apps.organizations.models import Organization, OrganizationMembership
    from apps.saml.models import SamlConnection, SamlSigningCertificate, SamlTrustedCertificate
    from apps.saml.services import create_identity_binding
    from apps.saml.toolkit import build_settings, certificate_fingerprint, validate_connection_endpoints
    from apps.users.models import User

    with transaction.atomic():
        organization, created = Organization.objects.get_or_create(
            slug=REALM,
            defaults={"id": state["organization_id"], "name": "Phase 3 SAML browser test",
                      "description": OWNER, "status": "active"},
        )
        require(str(organization.pk) == state["organization_id"]
                and organization.description == OWNER and organization.status == "active",
                "Existing Django organization does not match this fixture.")
        user, created = User.objects.get_or_create(username=USERNAME, defaults={
            "id": state["user_id"], "email": EMAIL, "is_active": True,
            "lifecycle_status": "active", "email_verified": True,
            "email_verified_at": timezone.now(), "first_name": "Phase3", "last_name": "Browser",
        })
        require(str(user.pk) == state["user_id"] and user.email == EMAIL
                and user.is_active and user.lifecycle_status == "active" and user.email_verified
                and not user.is_staff and not user.is_superuser,
                "Existing Django user does not match this fixture.")
        if created:
            user.set_unusable_password()
            user.save()
        membership, _ = OrganizationMembership.objects.get_or_create(
            organization=organization, user=user,
            defaults={"status": "active", "role": "member", "joined_at": timezone.now()},
        )
        require(membership.status == "active" and membership.role == "member",
                "Existing membership does not match this fixture.")
        endpoint = state["app_base"] + f"/saml/v1/{state['connection_id']}"
        idp = state["keycloak_base"] + f"/realms/{REALM}"
        values = {
            "name": "Phase 3 isolated Keycloak", "organization": organization,
            "entity_id": endpoint + "/metadata/", "acs_url": endpoint + "/acs/",
            "slo_url": endpoint + "/sls/", "idp_entity_id": idp,
            "idp_sso_url": idp + "/protocol/saml", "idp_slo_url": idp + "/protocol/saml",
            "attribute_mapping": {"givenName": "first_name"}, "name_id_format": NAME_ID_FORMAT,
            "sign_authn_requests": True, "sign_logout_requests": True,
        }
        connection, created = SamlConnection.objects.get_or_create(
            pk=state["connection_id"], defaults=values,
        )
        require(all(getattr(connection, key) == value for key, value in values.items()),
                "Existing SAML connection differs from the saved test fixture.")
        fingerprint = certificate_fingerprint(certificate)
        signing, _ = SamlSigningCertificate.objects.get_or_create(
            connection=connection, fingerprint_sha256=fingerprint,
            defaults={"certificate_pem": certificate, "private_key_reference": key_reference,
                      "is_active_signing": True, "publish_in_metadata": True,
                      "valid_until": x509.load_pem_x509_certificate(
                          certificate.encode()).not_valid_after_utc},
        )
        require(signing.private_key_reference == key_reference and signing.is_active_signing,
                "Existing SP signing certificate differs from this fixture.")
        signing.full_clean()
        fingerprints = []
        for pem in trusted:
            fingerprint = certificate_fingerprint(pem)
            fingerprints.append(fingerprint)
            item, _ = SamlTrustedCertificate.objects.update_or_create(
                connection=connection, fingerprint_sha256=fingerprint,
                defaults={"certificate_pem": pem, "active": True,
                          "valid_until": x509.load_pem_x509_certificate(
                              pem.encode()).not_valid_after_utc},
            )
            item.full_clean()
        connection.trusted_certificates.exclude(fingerprint_sha256__in=fingerprints).update(active=False)
        bindings = connection.identity_bindings.all()
        if bindings.exists():
            from apps.saml.services import _decrypt_identity_value

            require(bindings.count() == 1, "Unexpected identity bindings on test connection.")
            binding = bindings.get()
            require(binding.membership_id == membership.pk and binding.active
                    and binding.name_id_format == NAME_ID_FORMAT
                    and _decrypt_identity_value(binding.encrypted_name_id) == state["subject"],
                    "Existing identity binding does not match the saved subject.")
        else:
            create_identity_binding(connection=connection, membership=membership,
                                    name_id=state["subject"], name_id_format=NAME_ID_FORMAT, actor=user)
        validate_connection_endpoints(connection)
        build_settings(connection)
        connection.status = "active"
        connection.save()


def run() -> None:
    load_environment()
    require(os.environ.get("DJANGO_ENV", "development") == "development"
            and os.environ.get("DJANGO_SETTINGS_MODULE", "enterprise_iam.settings_development")
            == "enterprise_iam.settings_development", "This script is for local development only.")
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "enterprise_iam.settings_development")
    app_base = local_url(os.environ.get("SAML_PUBLIC_BASE_URL", "http://localhost:8080"), origin=True)
    keycloak_base = local_url(os.environ.get("SAML_TEST_KEYCLOAK_URL", "http://localhost:8080/auth"))
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    sys.path.insert(0, str(ROOT))
    import django
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from django.conf import settings

    django.setup()
    require(settings.DEBUG, "Django DEBUG must be enabled for this local-only fixture.")
    private_directory(STATE_PATH.parent)
    key_root = Path(settings.SAML_PRIVATE_KEY_ROOT)
    require(not any(parent.is_symlink() for parent in (key_root, *key_root.parents)),
            "Private-key root cannot traverse symbolic links.")
    private_directory(key_root)
    if STATE_PATH.exists():
        state = json.loads(read_private(STATE_PATH))
        require(state.get("owner") == OWNER and state.get("app_base") == app_base
                and state.get("keycloak_base") == keycloak_base,
                "Saved state belongs to another fixture or URL; do not overwrite it.")
    else:
        state = {"owner": OWNER, "app_base": app_base, "keycloak_base": keycloak_base,
                 "connection_id": str(uuid.uuid4()), "organization_id": str(uuid.uuid4()),
                 "user_id": str(uuid.uuid4()), "subject": str(uuid.uuid4()),
                 "username": USERNAME, "password": secrets.token_urlsafe(32)}
        save_state(state)
    key_reference = f"phase3-{state['connection_id']}.pem"
    key_path = key_root / key_reference
    certificate_path = STATE_PATH.parent / "sp-certificate.pem"
    if not key_path.exists() and not certificate_path.exists():
        require(not state.get("ready"), "Previously provisioned signing material is missing.")
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, OWNER)])
        certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(datetime.now(UTC) - timedelta(minutes=5))
                       .not_valid_after(datetime.now(UTC) + timedelta(days=30))
                       .sign(key, hashes.SHA256()))
        write_new_private(key_path, key.private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        write_new_private(certificate_path, certificate.public_bytes(serialization.Encoding.PEM))
    require(key_path.exists() and certificate_path.exists(),
            "Incomplete signing material; restore it rather than silently rotating the identity.")
    read_private(key_path)
    certificate = read_private(certificate_path).decode("ascii")
    client = Keycloak(keycloak_base)
    client.login()
    trusted = client.configure(state, certificate)
    provision_django(state, certificate, trusted, key_reference)
    state["ready"] = True
    save_state(state)
    endpoint = app_base + f"/saml/v1/{state['connection_id']}"
    print(f"connection_url={endpoint}/metadata/")
    print(f"login_url={endpoint}/login/")


if __name__ == "__main__":
    try:
        run()
    except SetupError as exc:
        print(f"Setup refused: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    except Exception:
        print("Setup failed; check local configuration, fixture ownership and services. "
              "Sensitive exception details were suppressed.", file=sys.stderr)
        raise SystemExit(1) from None