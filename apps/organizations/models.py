from django.conf import settings
from django.core.validators import RegexValidator
from django.db import models
from django.db.models.functions import Lower
from django.utils import timezone

from apps.core.models import UUIDTimestampedModel

ORGANIZATION_STATUSES = ("active", "suspended", "deactivated")
MEMBERSHIP_STATUSES = ("invited", "active", "suspended", "deactivated")
MEMBERSHIP_ROLES = (
    "owner",
    "admin",
    "security_admin",
    "identity_admin",
    "application_admin",
    "auditor",
    "member",
)
ORGANIZATION_STATUS_CHOICES = (
    ("active", "Active"),
    ("suspended", "Suspended"),
    ("deactivated", "Deactivated"),
)
MEMBERSHIP_STATUS_CHOICES = (
    ("invited", "Invited"),
    ("active", "Active"),
    ("suspended", "Suspended"),
    ("deactivated", "Deactivated"),
)
MEMBERSHIP_ROLE_LABELS = {
    "owner": "Organization owner",
    "admin": "Organization administrator",
    "security_admin": "Security administrator",
    "identity_admin": "Identity administrator",
    "application_admin": "Application administrator",
    "auditor": "Auditor",
    "member": "Standard user",
}
MEMBERSHIP_ROLE_CHOICES = tuple((role, MEMBERSHIP_ROLE_LABELS[role]) for role in MEMBERSHIP_ROLES)
INVITATION_STATUS_CHOICES = (
    ("pending", "Pending"),
    ("accepted", "Accepted"),
    ("revoked", "Revoked"),
    ("expired", "Expired"),
)


class Organization(UUIDTimestampedModel):
    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        SUSPENDED = "suspended", "Suspended"
        DEACTIVATED = "deactivated", "Deactivated"

    slug = models.SlugField(
        max_length=100,
        validators=[RegexValidator(r"^[a-z0-9]+(?:-[a-z0-9]+)*$", "Use a lowercase slug.")],
    )
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    website = models.URLField(blank=True)
    contact_email = models.EmailField(blank=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.ACTIVE)
    settings = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["slug"]
        constraints = [
            models.UniqueConstraint(Lower("slug"), name="organization_slug_ci_uniq"),
            models.CheckConstraint(
                condition=models.Q(status__in=ORGANIZATION_STATUSES),
                name="organization_status_valid",
            ),
        ]
        indexes = [models.Index(fields=["status", "created_at"], name="org_status_created_idx")]

    def save(self, *args, **kwargs):
        self.slug = self.slug.strip().lower()
        self.full_clean()
        return super().save(*args, **kwargs)

    @property
    def is_active(self) -> bool:
        return self.status == self.Status.ACTIVE

    def __str__(self) -> str:
        return self.name


class OrganizationDomain(UUIDTimestampedModel):
    organization = models.ForeignKey(Organization, on_delete=models.PROTECT, related_name="domains")
    domain = models.CharField(
        max_length=253,
        validators=[
            RegexValidator(
                r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
                "Enter a valid DNS domain name.",
            )
        ],
    )
    registration_enabled = models.BooleanField(default=False)

    class Meta:
        ordering = ["domain"]
        constraints = [
            models.UniqueConstraint(Lower("domain"), name="org_domain_ci_uniq"),
        ]
        indexes = [models.Index(fields=["organization", "registration_enabled"])]

    def save(self, *args, **kwargs):
        self.domain = self.domain.strip().rstrip(".").encode("idna").decode("ascii").lower()
        self.full_clean()
        return super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.domain


class AuthenticationPolicy(UUIDTimestampedModel):
    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="authentication_policy"
    )
    self_registration_enabled = models.BooleanField(default=False)
    require_verified_email = models.BooleanField(default=True)
    session_timeout_minutes = models.PositiveSmallIntegerField(default=60)
    mfa_required = models.BooleanField(default=False)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(session_timeout_minutes__gte=5)
                & models.Q(session_timeout_minutes__lte=1440),
                name="auth_policy_timeout_range",
            )
        ]


class OrganizationInvitation(UUIDTimestampedModel):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        ACCEPTED = "accepted", "Accepted"
        REVOKED = "revoked", "Revoked"
        EXPIRED = "expired", "Expired"

    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="invitations"
    )
    email = models.EmailField()
    role = models.CharField(max_length=32, choices=MEMBERSHIP_ROLE_CHOICES)
    token_digest = models.CharField(max_length=64, unique=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    expires_at = models.DateTimeField()
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        on_delete=models.SET_NULL,
        related_name="sent_organization_invitations",
    )
    accepted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="accepted_organization_invitations",
    )
    accepted_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["organization", "status", "expires_at"]),
            models.Index(fields=["email", "status"]),
        ]

    def save(self, *args, **kwargs):
        self.email = self.email.strip().lower()
        self.full_clean()
        return super().save(*args, **kwargs)

    @property
    def is_expired(self) -> bool:
        return self.expires_at <= timezone.now()


class OrganizationMembership(UUIDTimestampedModel):
    class Status(models.TextChoices):
        INVITED = "invited", "Invited"
        ACTIVE = "active", "Active"
        SUSPENDED = "suspended", "Suspended"
        DEACTIVATED = "deactivated", "Deactivated"

    class Role(models.TextChoices):
        OWNER = "owner", "Organization owner"
        ADMIN = "admin", "Organization administrator"
        SECURITY_ADMIN = "security_admin", "Security administrator"
        IDENTITY_ADMIN = "identity_admin", "Identity administrator"
        APPLICATION_ADMIN = "application_admin", "Application administrator"
        AUDITOR = "auditor", "Auditor"
        MEMBER = "member", "Standard user"

    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="memberships"
    )
    user = models.ForeignKey("users.User", on_delete=models.PROTECT, related_name="memberships")
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.INVITED)
    role = models.CharField(max_length=32, choices=Role.choices, default=Role.MEMBER)
    permissions = models.JSONField(default=list, blank=True)
    joined_at = models.DateTimeField(null=True, blank=True)
    deactivated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "user"], name="organization_membership_unique"
            ),
            models.CheckConstraint(
                condition=models.Q(status__in=MEMBERSHIP_STATUSES),
                name="membership_status_valid",
            ),
            models.CheckConstraint(
                condition=models.Q(role__in=MEMBERSHIP_ROLES), name="membership_role_valid"
            ),
        ]
        indexes = [
            models.Index(fields=["organization", "status"], name="member_org_status_idx"),
            models.Index(fields=["user", "status"], name="member_user_status_idx"),
        ]

    def clean(self) -> None:
        super().clean()
        if not isinstance(self.permissions, list) or not all(
            isinstance(permission, str) and permission for permission in self.permissions
        ):
            from django.core.exceptions import ValidationError

            raise ValidationError({"permissions": "Permissions must be a list of non-empty codes."})

    def save(self, *args, **kwargs):
        self.full_clean()
        return super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.user_id} @ {self.organization_id}"
