import uuid

from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone

USER_LIFECYCLE_STATUS_CHOICES = (
    ("active", "Active"),
    ("pending_verification", "Pending email verification"),
    ("suspended", "Suspended"),
    ("deactivated", "Deactivated"),
)


class User(AbstractUser):
    class LifecycleStatus(models.TextChoices):
        ACTIVE = "active", "Active"
        PENDING_VERIFICATION = "pending_verification", "Pending email verification"
        SUSPENDED = "suspended", "Suspended"
        DEACTIVATED = "deactivated", "Deactivated"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(blank=True, db_index=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False, db_index=True)
    updated_at = models.DateTimeField(default=timezone.now)
    lifecycle_status = models.CharField(
        max_length=24, choices=LifecycleStatus.choices, default=LifecycleStatus.ACTIVE
    )
    email_verified = models.BooleanField(default=False)
    email_verified_at = models.DateTimeField(null=True, blank=True)
    session_version = models.PositiveIntegerField(default=1)

    class Meta:
        db_table = "iam_user"
        indexes = [models.Index(fields=["lifecycle_status", "is_active"])]

    def get_session_auth_hash(self) -> str:
        return f"{super().get_session_auth_hash()}:{self.lifecycle_status}:{self.session_version}"


class EmailVerificationChallenge(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="email_challenges")
    organization = models.ForeignKey(
        "organizations.Organization",
        on_delete=models.CASCADE,
        related_name="email_challenges",
        null=True,
        blank=True,
    )
    email = models.EmailField(default="")
    purpose = models.CharField(
        max_length=16,
        default="registration",
        choices=[("registration", "Registration"), ("email", "Email")],
    )
    invitation = models.ForeignKey(
        "organizations.OrganizationInvitation", null=True, blank=True, on_delete=models.CASCADE
    )
    token_digest = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [models.Index(fields=["user", "expires_at"])]
        constraints = [
            models.UniqueConstraint(
                fields=["user"],
                condition=models.Q(consumed_at__isnull=True),
                name="user_pending_email_challenge_uniq",
            )
        ]
