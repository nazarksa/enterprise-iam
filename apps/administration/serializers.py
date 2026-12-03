from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers

from apps.audit.models import AuditEvent
from apps.authorization.models import Permission, Role, RoleAssignment
from apps.core.security import reject_sensitive_configuration
from apps.integrations.models import IdentityProvider
from apps.organizations.models import (
    AuthenticationPolicy,
    Organization,
    OrganizationDomain,
    OrganizationInvitation,
    OrganizationMembership,
)
from apps.users.models import User


class OrganizationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Organization
        fields = [
            "id",
            "slug",
            "name",
            "description",
            "website",
            "contact_email",
            "status",
            "settings",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "status", "created_at", "updated_at"]

    def validate_settings(self, value: object) -> dict:
        if not isinstance(value, dict):
            raise serializers.ValidationError("Settings must be a JSON object.")
        try:
            reject_sensitive_configuration(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.messages) from exc
        return value

    def validate_slug(self, value: str) -> str:
        return value.strip().lower()


class DomainSerializer(serializers.ModelSerializer):
    domain = serializers.CharField(max_length=253)

    class Meta:
        model = OrganizationDomain
        fields = ["id", "domain", "registration_enabled", "created_at", "updated_at"]
        read_only_fields = ["id", "created_at", "updated_at"]

    def validate_domain(self, value: str) -> str:
        try:
            return value.strip().rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise serializers.ValidationError("Enter a valid DNS domain name.") from exc


class AuthenticationPolicySerializer(serializers.ModelSerializer):
    session_timeout_minutes = serializers.IntegerField(min_value=5, max_value=1440)

    class Meta:
        model = AuthenticationPolicy
        fields = [
            "self_registration_enabled",
            "require_verified_email",
            "session_timeout_minutes",
            "mfa_required",
        ]

    def validate_mfa_required(self, value: bool) -> bool:
        if value:
            raise serializers.ValidationError("MFA requires the deferred Keycloak integration.")
        return value


class UserSummarySerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = [
            "id",
            "username",
            "email",
            "first_name",
            "last_name",
            "lifecycle_status",
            "email_verified",
            "date_joined",
        ]
        read_only_fields = fields


class MembershipSerializer(serializers.ModelSerializer):
    user = UserSummarySerializer(read_only=True)

    class Meta:
        model = OrganizationMembership
        fields = ["id", "user", "status", "role", "permissions", "joined_at", "updated_at"]
        read_only_fields = fields


class InvitationCreateSerializer(serializers.Serializer):
    email = serializers.EmailField()
    role = serializers.ChoiceField(choices=OrganizationMembership.Role.choices)


class InvitationSerializer(serializers.ModelSerializer):
    invited_by_id = serializers.UUIDField(read_only=True, allow_null=True)
    accepted_by_id = serializers.UUIDField(read_only=True, allow_null=True)

    class Meta:
        model = OrganizationInvitation
        fields = [
            "id",
            "email",
            "role",
            "status",
            "expires_at",
            "invited_by_id",
            "accepted_by_id",
            "accepted_at",
            "created_at",
        ]
        read_only_fields = fields


class UserRegistrationSerializer(serializers.Serializer):
    organization_id = serializers.UUIDField()
    username = serializers.RegexField(r"^[\w.@+-]{1,150}$", max_length=150)
    email = serializers.EmailField()
    password = serializers.CharField(
        write_only=True, trim_whitespace=False, min_length=12, max_length=128
    )
    invitation_token = serializers.CharField(write_only=True, max_length=128, required=False)


class EmailVerificationSerializer(serializers.Serializer):
    token = serializers.CharField(write_only=True, max_length=128)


class UserProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = [
            "id",
            "username",
            "email",
            "first_name",
            "last_name",
            "lifecycle_status",
            "email_verified",
        ]
        read_only_fields = ["id", "username", "email", "lifecycle_status", "email_verified"]


class UserLifecycleSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=User.LifecycleStatus.choices)


class OrganizationStatusSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=Organization.Status.choices)


class MembershipChangeSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=OrganizationMembership.Status.choices, required=False)
    role = serializers.ChoiceField(choices=OrganizationMembership.Role.choices, required=False)
    permissions = serializers.ListField(
        child=serializers.CharField(max_length=100), required=False, allow_empty=True
    )

    def validate(self, attrs: dict) -> dict:
        if not attrs:
            raise serializers.ValidationError("At least one membership field is required.")
        return attrs


class OrganizationSettingsSerializer(serializers.Serializer):
    settings = serializers.JSONField()

    def validate_settings(self, value: object) -> dict:
        if not isinstance(value, dict):
            raise serializers.ValidationError("Settings must be a JSON object.")
        try:
            reject_sensitive_configuration(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.messages) from exc
        return value


class RoleSerializer(serializers.ModelSerializer):
    permissions: "serializers.SlugRelatedField[Permission]" = serializers.SlugRelatedField(
        many=True, read_only=True, slug_field="code"
    )

    class Meta:
        model = Role
        fields = ["id", "code", "name", "description", "scope", "permissions"]
        read_only_fields = fields


class RoleWriteSerializer(serializers.Serializer):
    code = serializers.SlugField(max_length=64)
    name = serializers.CharField(max_length=100)
    description = serializers.CharField(max_length=255, allow_blank=True, required=False)
    scope = serializers.ChoiceField(choices=["organization", "application"])
    permissions = serializers.ListField(child=serializers.CharField(max_length=100), max_length=100)


class PermissionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Permission
        fields = ["id", "code", "description", "scope"]
        read_only_fields = fields


class RoleAssignmentCreateSerializer(serializers.Serializer):
    membership_id = serializers.UUIDField()
    role_id = serializers.UUIDField()
    application_id = serializers.UUIDField(required=False)


class PlatformRoleAssignmentCreateSerializer(serializers.Serializer):
    role_id = serializers.UUIDField()


class RoleAssignmentSerializer(serializers.ModelSerializer):
    role: "serializers.SlugRelatedField[Role]" = serializers.SlugRelatedField(
        read_only=True, slug_field="code"
    )
    user_id = serializers.UUIDField(read_only=True)
    application_id = serializers.UUIDField(read_only=True, allow_null=True)

    class Meta:
        model = RoleAssignment
        fields = ["id", "user_id", "role", "application_id", "created_at"]
        read_only_fields = fields


class IdentityProviderSerializer(serializers.ModelSerializer):
    application_id = serializers.UUIDField(allow_null=True, required=False)

    class Meta:
        model = IdentityProvider
        fields = [
            "id",
            "name",
            "provider_type",
            "application_id",
            "status",
            "configuration",
            "external_id",
            "last_validated_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "status", "last_validated_at", "created_at", "updated_at"]

    def validate_configuration(self, value: object) -> dict:
        if not isinstance(value, dict):
            raise serializers.ValidationError("Configuration must be a JSON object.")
        try:
            reject_sensitive_configuration(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.messages) from exc
        return value

    def validate_application_id(self, value):
        organization = self.context.get("organization")
        if value is not None and (
            organization is None or not organization.applications.filter(pk=value).exists()
        ):
            raise serializers.ValidationError("Application not found.")
        return value

    def to_representation(self, instance):
        data = super().to_representation(instance)
        try:
            reject_sensitive_configuration(data["configuration"])
        except DjangoValidationError:
            data["configuration"] = {}
        return data


class AuditEventSerializer(serializers.ModelSerializer):
    actor_id = serializers.UUIDField(read_only=True, allow_null=True)

    class Meta:
        model = AuditEvent
        fields = [
            "id",
            "actor_id",
            "event_type",
            "resource_type",
            "resource_id",
            "request_id",
            "metadata",
            "created_at",
        ]
        read_only_fields = fields
