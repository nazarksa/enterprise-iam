from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.functions import Lower

from apps.core.models import UUIDTimestampedModel
from apps.core.security import reject_sensitive_configuration
from apps.organizations.models import Organization

SENSITIVE_CONFIG_KEYS = {
    "password",
    "secret",
    "clientsecret",
    "privatekey",
    "token",
    "accesstoken",
    "refreshtoken",
    "credential",
}
APPLICATION_STATUSES = ("active", "inactive")
APPLICATION_PROTOCOLS = ("oidc", "saml", "scim")
IDENTITY_PROVIDER_STATUSES = ("draft", "valid", "active", "inactive", "error")
IDENTITY_PROVIDER_STATUS_CHOICES = (
    ("draft", "Draft"),
    ("valid", "Validated"),
    ("active", "Active"),
    ("inactive", "Inactive"),
    ("error", "Error"),
)
IDENTITY_PROVIDER_TYPES = ("keycloak", "saml", "oidc")


class Application(UUIDTimestampedModel):
    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        INACTIVE = "inactive", "Inactive"

    class Protocol(models.TextChoices):
        OIDC = "oidc", "OpenID Connect"
        SAML = "saml", "SAML 2.0"
        SCIM = "scim", "SCIM 2.0"

    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="applications"
    )
    slug = models.SlugField(max_length=100)
    name = models.CharField(max_length=200)
    protocol = models.CharField(max_length=8, choices=Protocol.choices)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.INACTIVE)
    external_id = models.CharField(max_length=255, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(Lower("slug"), "organization", name="app_org_slug_ci_uniq"),
            models.UniqueConstraint(fields=["id", "organization"], name="app_id_org_uniq"),
            models.CheckConstraint(
                condition=models.Q(status__in=APPLICATION_STATUSES), name="app_status_valid"
            ),
            models.CheckConstraint(
                condition=models.Q(protocol__in=APPLICATION_PROTOCOLS), name="app_protocol_valid"
            ),
        ]
        indexes = [models.Index(fields=["organization", "status"], name="app_org_status_idx")]

    def save(self, *args, **kwargs):
        self.slug = self.slug.strip().lower()
        self.full_clean()
        return super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.name


class IdentityProvider(UUIDTimestampedModel):
    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        VALID = "valid", "Validated"
        ACTIVE = "active", "Active"
        INACTIVE = "inactive", "Inactive"
        ERROR = "error", "Error"

    class ProviderType(models.TextChoices):
        KEYCLOAK = "keycloak", "Keycloak"
        SAML = "saml", "SAML"
        OIDC = "oidc", "OpenID Connect"

    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="identity_providers"
    )
    application = models.ForeignKey(
        Application,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="identity_providers",
    )
    name = models.CharField(max_length=200)
    provider_type = models.CharField(max_length=16, choices=ProviderType.choices)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.DRAFT)
    configuration = models.JSONField(default=dict, blank=True)
    secret_reference = models.CharField(max_length=512, blank=True)
    external_id = models.CharField(max_length=255, blank=True)
    last_validated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(Lower("name"), "organization", name="idp_org_name_ci_uniq"),
            models.CheckConstraint(
                condition=models.Q(status__in=IDENTITY_PROVIDER_STATUSES), name="idp_status_valid"
            ),
            models.CheckConstraint(
                condition=models.Q(provider_type__in=IDENTITY_PROVIDER_TYPES),
                name="idp_type_valid",
            ),
        ]
        indexes = [models.Index(fields=["organization", "status"], name="idp_org_status_idx")]

    def clean(self) -> None:
        super().clean()
        application = self.application if self.application_id else None
        if application is not None and self.organization_id != application.organization_id:
            raise ValidationError(
                {"application": "Application must belong to the same organization."}
            )
        if not isinstance(self.configuration, dict):
            raise ValidationError({"configuration": "Configuration must be a JSON object."})
        try:
            reject_sensitive_configuration(self.configuration)
        except ValidationError as exc:
            raise ValidationError({"configuration": exc.messages}) from exc

    def save(self, *args, **kwargs):
        self.full_clean()
        return super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.name
