from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.functions import Lower
from urllib.parse import urlsplit

from apps.core.models import UUIDTimestampedModel
from apps.organizations.models import Organization, OrganizationMembership


class SamlConnection(UUIDTimestampedModel):
    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        ACTIVE = "active", "Active"
        INACTIVE = "inactive", "Inactive"

    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="saml_connections"
    )
    name = models.CharField(max_length=200)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.DRAFT)
    entity_id = models.URLField(max_length=512)
    acs_url = models.URLField(max_length=512)
    slo_url = models.URLField(max_length=512)
    idp_entity_id = models.URLField(max_length=512)
    idp_sso_url = models.URLField(max_length=512)
    idp_slo_url = models.URLField(max_length=512, blank=True)
    attribute_mapping = models.JSONField(default=dict, blank=True)
    name_id_format = models.CharField(
        max_length=128,
        default="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    )
    sign_authn_requests = models.BooleanField(default=True)
    sign_logout_requests = models.BooleanField(default=True)

    class Meta:
        ordering = ["organization_id", "name"]
        constraints = [
            models.UniqueConstraint(Lower("name"), "organization", name="saml_conn_name_ci_uniq"),
            models.UniqueConstraint(fields=["entity_id"], name="saml_conn_entity_uniq"),
            models.UniqueConstraint(fields=["acs_url"], name="saml_conn_acs_uniq"),
            models.UniqueConstraint(fields=["slo_url"], name="saml_conn_slo_uniq"),
            models.CheckConstraint(
                condition=models.Q(status__in=("draft", "active", "inactive")),
                name="saml_conn_status_valid",
            ),
        ]
        indexes = [models.Index(fields=["organization", "status"], name="saml_conn_org_status_idx")]

    def clean(self) -> None:
        super().clean()
        if self.organization_id and self.organization.status != Organization.Status.ACTIVE:
            if self.status == self.Status.ACTIVE:
                raise ValidationError({"status": "An inactive organization cannot use SAML."})
        for field in ("entity_id", "acs_url", "slo_url", "idp_entity_id", "idp_sso_url"):
            value = getattr(self, field)
            parsed = urlsplit(value) if value else None
            local_http = bool(
                parsed
                and parsed.scheme == "http"
                and parsed.hostname in {"localhost", "127.0.0.1"}
            )
            if value and (
                not parsed
                or (parsed.scheme != "https" and not local_http)
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.fragment
            ):
                raise ValidationError({field: "SAML endpoints must use HTTPS."})
        if self.idp_slo_url:
            parsed = urlsplit(self.idp_slo_url)
            local_http = parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}
            if (
                (parsed.scheme != "https" and not local_http)
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.fragment
            ):
                raise ValidationError({"idp_slo_url": "SAML endpoints must use HTTPS."})
        if not isinstance(self.attribute_mapping, dict) or any(
            target not in {"first_name", "last_name"}
            for target in self.attribute_mapping.values()
        ):
            raise ValidationError(
                {"attribute_mapping": "Only first_name and last_name may be mapped."}
            )
        if self.status == self.Status.ACTIVE and not self.trusted_certificates.filter(active=True).exists():
            raise ValidationError({"status": "An active IdP signing certificate is required."})
        if self.status == self.Status.ACTIVE and not self.signing_certificates.filter(
            is_active_signing=True
        ).exists():
            raise ValidationError({"status": "An active SP signing certificate is required."})

    def save(self, *args, **kwargs):
        self.name = self.name.strip()
        self.full_clean()
        return super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.organization.slug}: {self.name}"


class SamlTrustedCertificate(UUIDTimestampedModel):
    connection = models.ForeignKey(
        SamlConnection, on_delete=models.CASCADE, related_name="trusted_certificates"
    )
    certificate_pem = models.TextField()
    fingerprint_sha256 = models.CharField(max_length=64)
    active = models.BooleanField(default=True)
    valid_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["connection", "fingerprint_sha256"], name="saml_trusted_cert_conn_fp_uniq"
            )
        ]

    def clean(self) -> None:
        super().clean()
        from apps.saml.toolkit import certificate_fingerprint

        try:
            fingerprint = certificate_fingerprint(self.certificate_pem)
        except ValueError as exc:
            raise ValidationError({"certificate_pem": "A valid PEM X.509 certificate is required."}) from exc
        if self.fingerprint_sha256 and self.fingerprint_sha256 != fingerprint:
            raise ValidationError({"fingerprint_sha256": "Certificate fingerprint does not match."})
        self.fingerprint_sha256 = fingerprint


class SamlSigningCertificate(UUIDTimestampedModel):
    connection = models.ForeignKey(
        SamlConnection, on_delete=models.CASCADE, related_name="signing_certificates"
    )
    certificate_pem = models.TextField()
    fingerprint_sha256 = models.CharField(max_length=64)
    private_key_reference = models.CharField(max_length=128)
    is_active_signing = models.BooleanField(default=False)
    publish_in_metadata = models.BooleanField(default=True)
    valid_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["connection", "fingerprint_sha256"], name="saml_sign_cert_conn_fp_uniq"
            ),
            models.UniqueConstraint(
                fields=["connection"],
                condition=models.Q(is_active_signing=True),
                name="saml_one_active_sign_cert_uniq",
            ),
        ]

    def clean(self) -> None:
        super().clean()
        from apps.saml.toolkit import certificate_fingerprint, validate_private_key_reference

        try:
            fingerprint = certificate_fingerprint(self.certificate_pem)
            validate_private_key_reference(self.private_key_reference)
        except ValueError as exc:
            raise ValidationError({"certificate_pem": str(exc)}) from exc
        if self.fingerprint_sha256 and self.fingerprint_sha256 != fingerprint:
            raise ValidationError({"fingerprint_sha256": "Certificate fingerprint does not match."})
        self.fingerprint_sha256 = fingerprint


class SamlIdentityBinding(UUIDTimestampedModel):
    connection = models.ForeignKey(
        SamlConnection, on_delete=models.PROTECT, related_name="identity_bindings"
    )
    membership = models.ForeignKey(
        OrganizationMembership, on_delete=models.PROTECT, related_name="saml_identity_bindings"
    )
    name_id_format = models.CharField(max_length=128)
    subject_digest = models.CharField(max_length=64)
    encrypted_name_id = models.TextField()
    active = models.BooleanField(default=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["connection", "name_id_format", "subject_digest"],
                name="saml_identity_subject_uniq",
            )
        ]
        indexes = [models.Index(fields=["connection", "membership", "active"])]

    def clean(self) -> None:
        super().clean()
        if (
            self.connection_id
            and self.membership_id
            and self.connection.organization_id != self.membership.organization_id
        ):
            raise ValidationError({"membership": "Membership must belong to this connection's organization."})


class SamlProtocolRequest(UUIDTimestampedModel):
    class Kind(models.TextChoices):
        LOGIN = "login", "Login"
        LOGOUT = "logout", "Logout"

    connection = models.ForeignKey(
        SamlConnection, on_delete=models.CASCADE, related_name="protocol_requests"
    )
    kind = models.CharField(max_length=8, choices=Kind.choices)
    request_id = models.CharField(max_length=256, unique=True)
    relay_state_digest = models.CharField(max_length=64)
    browser_binding_digest = models.CharField(max_length=64)
    return_path = models.CharField(max_length=512, default="/")
    expires_at = models.DateTimeField(db_index=True)
    consumed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["connection", "kind", "expires_at"])]


class SamlReplayMarker(models.Model):
    identifier_digest = models.CharField(max_length=64, primary_key=True)
    connection = models.ForeignKey(
        SamlConnection, on_delete=models.CASCADE, related_name="replay_markers"
    )
    expires_at = models.DateTimeField(db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)