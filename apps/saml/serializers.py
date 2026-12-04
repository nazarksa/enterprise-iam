from rest_framework import serializers

from apps.organizations.models import OrganizationMembership
from apps.saml.models import (
    SamlConnection,
    SamlIdentityBinding,
    SamlSigningCertificate,
    SamlTrustedCertificate,
)


class SamlConnectionSerializer(serializers.ModelSerializer):
    organization_id = serializers.UUIDField(read_only=True)

    class Meta:
        model = SamlConnection
        fields = [
            "id",
            "organization_id",
            "name",
            "status",
            "entity_id",
            "acs_url",
            "slo_url",
            "idp_entity_id",
            "idp_sso_url",
            "idp_slo_url",
            "name_id_format",
            "attribute_mapping",
            "sign_authn_requests",
            "sign_logout_requests",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "organization_id", "created_at", "updated_at"]
        extra_kwargs = {
            "entity_id": {"required": False},
            "acs_url": {"required": False},
            "slo_url": {"required": False},
        }

    def validate(self, attrs: dict) -> dict:
        if "organization" in self.initial_data or "organization_id" in self.initial_data:
            raise serializers.ValidationError("The organization is fixed by the request path.")
        return attrs

    def validate_attribute_mapping(self, value: object) -> dict[str, str]:
        if not isinstance(value, dict) or len(value) > 32:
            raise serializers.ValidationError("Provide a JSON object with at most 32 mappings.")
        if any(
            not isinstance(source, str)
            or not source.strip()
            or len(source) > 256
            or not isinstance(target, str)
            or target not in {"first_name", "last_name"}
            for source, target in value.items()
        ):
            raise serializers.ValidationError(
                "Only named SAML attributes may map to first_name or last_name."
            )
        return value


class SamlTrustedCertificateInputSerializer(serializers.ModelSerializer):
    class Meta:
        model = SamlTrustedCertificate
        fields = ["certificate_pem", "active", "valid_until"]

    def validate_certificate_pem(self, value: str) -> str:
        if len(value) > 16_384:
            raise serializers.ValidationError("Certificate exceeds the size limit.")
        return value


class SamlTrustedCertificateSerializer(serializers.ModelSerializer):
    class Meta:
        model = SamlTrustedCertificate
        fields = ["id", "fingerprint_sha256", "active", "valid_until", "created_at"]
        read_only_fields = fields


class SamlSigningCertificateInputSerializer(serializers.ModelSerializer):
    class Meta:
        model = SamlSigningCertificate
        fields = [
            "certificate_pem",
            "private_key_reference",
            "is_active_signing",
            "publish_in_metadata",
            "valid_until",
        ]
        extra_kwargs = {"private_key_reference": {"write_only": True}}

    def validate_certificate_pem(self, value: str) -> str:
        if len(value) > 16_384:
            raise serializers.ValidationError("Certificate exceeds the size limit.")
        return value


class SamlSigningCertificateSerializer(serializers.ModelSerializer):
    class Meta:
        model = SamlSigningCertificate
        fields = [
            "id",
            "fingerprint_sha256",
            "is_active_signing",
            "publish_in_metadata",
            "valid_until",
            "created_at",
        ]
        read_only_fields = fields


class SamlIdentityBindingCreateSerializer(serializers.Serializer):
    membership_id = serializers.UUIDField()
    name_id = serializers.CharField(max_length=512, write_only=True, trim_whitespace=False)
    name_id_format = serializers.CharField(max_length=128)


class SamlTrustedCertificateRetirementSerializer(serializers.Serializer):
    active = serializers.BooleanField(required=True)

    def validate_active(self, value: bool) -> bool:
        if value:
            raise serializers.ValidationError("Retired certificates cannot be reactivated.")
        return value


class SamlSigningCertificateRetirementSerializer(serializers.Serializer):
    is_active_signing = serializers.BooleanField(required=False)
    publish_in_metadata = serializers.BooleanField(required=False)

    def validate(self, attrs: dict) -> dict:
        if not attrs or any(attrs.values()):
            raise serializers.ValidationError("Only certificate retirement is supported.")
        return attrs


class SamlIdentityBindingDeactivationSerializer(serializers.Serializer):
    active = serializers.BooleanField(required=True)

    def validate_active(self, value: bool) -> bool:
        if value:
            raise serializers.ValidationError("Deactivated bindings cannot be reactivated.")
        return value


class SamlIdentityBindingSerializer(serializers.ModelSerializer):
    membership_id = serializers.UUIDField(read_only=True)
    user_id = serializers.UUIDField(source="membership.user_id", read_only=True)

    class Meta:
        model = SamlIdentityBinding
        fields = ["id", "membership_id", "user_id", "name_id_format", "active", "created_at"]
        read_only_fields = fields


class SamlMembershipChoiceSerializer(serializers.ModelSerializer):
    user_id = serializers.UUIDField(read_only=True)

    class Meta:
        model = OrganizationMembership
        fields = ["id", "user_id", "status", "role"]
        read_only_fields = fields
