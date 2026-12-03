from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models

from apps.core.models import UUIDTimestampedModel

FORBIDDEN_AUDIT_KEYS = {
    "password",
    "secret",
    "token",
    "assertion",
    "privatekey",
    "credential",
}


def validate_audit_metadata(value: object) -> None:
    if not isinstance(value, dict):
        raise ValidationError("Audit metadata must be a JSON object.")
    for key, item in value.items():
        normalized = "".join(character for character in key.lower() if character.isalnum())
        if any(normalized == key or normalized.endswith(key) for key in FORBIDDEN_AUDIT_KEYS):
            raise ValidationError("Sensitive values must not be stored in audit metadata.")
        if isinstance(item, dict):
            validate_audit_metadata(item)
        elif isinstance(item, list):
            for nested in item:
                if isinstance(nested, dict):
                    validate_audit_metadata(nested)


class AuditEvent(UUIDTimestampedModel):
    """Append-only, including QuerySet/SQL UPDATE, DELETE and TRUNCATE.

    PostgreSQL triggers enforce this independently of model methods, also blocking
    ORM SET_NULL changes on hard deletion of an actor or organization. Use lifecycle
    deactivation instead. Table owners/superusers can disable or drop the guard;
    application connections must not have those privileges. Retention/erasure needs
    separately authorized privileged maintenance, not an application bypass flag.
    """

    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="iam_audit_events",
    )
    organization = models.ForeignKey(
        "organizations.Organization",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_events",
    )
    event_type = models.CharField(max_length=100)
    resource_type = models.CharField(max_length=100)
    resource_id = models.CharField(max_length=64, blank=True)
    request_id = models.CharField(max_length=64, blank=True)
    metadata = models.JSONField(default=dict, blank=True, validators=[validate_audit_metadata])

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["organization", "created_at"], name="audit_org_created_idx"),
            models.Index(fields=["event_type", "created_at"], name="audit_event_created_idx"),
        ]

    def save(self, *args, **kwargs):
        if self.pk and type(self).objects.filter(pk=self.pk).exists():
            raise ValidationError("Audit events are immutable.")
        self.full_clean()
        return super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValidationError("Audit events are immutable.")
