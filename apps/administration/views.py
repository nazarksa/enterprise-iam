from uuid import UUID

from django.db import IntegrityError, transaction
from django.db.models import Q, QuerySet
from django.shortcuts import get_object_or_404
from django.utils.decorators import method_decorator
from drf_spectacular.utils import OpenApiResponse, extend_schema, inline_serializer
from rest_framework import serializers, status
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.audit.models import AuditEvent
from apps.audit.services import record_event
from apps.authorization.models import Role, RoleAssignment
from apps.authorization.permissions import HasOrganizationPermission, IsActiveUser
from apps.authorization.services import (
    assign_platform_role,
    assign_role,
    get_permissions_for_organization,
    get_roles_for_organization,
    require_permission,
    resolve_organization,
)
from apps.integrations.models import Application, IdentityProvider
from apps.organizations.models import (
    AuthenticationPolicy,
    Organization,
    OrganizationDomain,
    OrganizationInvitation,
    OrganizationMembership,
)
from apps.organizations.services import (
    accept_invitation,
    change_membership,
    create_domain,
    create_invitation,
    create_organization,
    set_organization_status,
)
from apps.users.models import User
from apps.users.services import (
    change_user_lifecycle,
    register_user,
    request_email_verification,
    update_user_profile,
    verify_email,
)

from .serializers import (
    AuditEventSerializer,
    AuthenticationPolicySerializer,
    DomainSerializer,
    EmailVerificationSerializer,
    IdentityProviderSerializer,
    InvitationCreateSerializer,
    InvitationSerializer,
    MembershipChangeSerializer,
    MembershipSerializer,
    OrganizationSerializer,
    OrganizationSettingsSerializer,
    OrganizationStatusSerializer,
    PermissionSerializer,
    PlatformRoleAssignmentCreateSerializer,
    RoleAssignmentCreateSerializer,
    RoleAssignmentSerializer,
    RoleSerializer,
    RoleWriteSerializer,
    UserLifecycleSerializer,
    UserProfileSerializer,
    UserRegistrationSerializer,
    UserSummarySerializer,
)
from .services import (
    delete_role,
    revoke_invitation,
    revoke_role_assignment,
    save_role,
    save_tenant_record,
)
from .throttles import IdentityActionThrottle


class BoundedPagination(LimitOffsetPagination):
    default_limit = 25
    max_limit = 100


def page_response(request, queryset: QuerySet, serializer_class: type, context=None) -> Response:
    paginator = BoundedPagination()
    if not queryset.ordered:
        queryset = queryset.order_by("pk")
    page = paginator.paginate_queryset(queryset, request, view=None)
    serializer = serializer_class(page, many=True, context=context)
    return paginator.get_paginated_response(serializer.data)


def page_schema(serializer_class: type, name: str):
    return inline_serializer(
        name=f"{name}Page",
        fields={
            "count": serializers.IntegerField(),
            "next": serializers.URLField(allow_null=True),
            "previous": serializers.URLField(allow_null=True),
            "results": serializer_class(many=True),
        },
    )


def organization_for_request(request, organization_id: UUID) -> Organization:
    return resolve_organization(request.user, organization_id)


@method_decorator(transaction.atomic, name="dispatch")
class AdministrativeAPIView(APIView):
    permission_classes = [IsActiveUser]

    def handle_exception(self, exc):
        response = super().handle_exception(exc)
        transaction.set_rollback(True)
        return response


class TenantAPIView(AdministrativeAPIView):
    permission_classes = [IsActiveUser, HasOrganizationPermission]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            Organization.objects.select_for_update().get(pk=kwargs["organization_id"])
            self.check_permissions(request)


class OrganizationCollectionView(AdministrativeAPIView):
    @extend_schema(
        operation_id="organizations_list",
        responses={200: page_schema(OrganizationSerializer, "Organization")},
    )
    def get(self, request):
        organizations = Organization.objects.filter(
            memberships__user=request.user,
            memberships__status=OrganizationMembership.Status.ACTIVE,
            status=Organization.Status.ACTIVE,
        ).distinct()
        return page_response(request, organizations, OrganizationSerializer)

    @extend_schema(
        operation_id="organizations_create",
        request=OrganizationSerializer,
        responses={201: OrganizationSerializer},
    )
    def post(self, request):
        serializer = OrganizationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            organization = create_organization(actor=request.user, values=serializer.validated_data)
        except IntegrityError as exc:
            raise ValidationError({"slug": "This organization slug is unavailable."}) from exc
        return Response(OrganizationSerializer(organization).data, status=status.HTTP_201_CREATED)


class OrganizationDetailView(TenantAPIView):
    @extend_schema(operation_id="organizations_retrieve", responses=OrganizationSerializer)
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.read", organization)
        return Response(OrganizationSerializer(organization).data)

    @extend_schema(
        operation_id="organizations_update",
        request=OrganizationSerializer(partial=True),
        responses=OrganizationSerializer,
    )
    def patch(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.update", organization)
        serializer = OrganizationSerializer(organization, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        organization = save_tenant_record(
            actor=request.user,
            organization=organization,
            instance=organization,
            values=serializer.validated_data,
            permission_code="org.update",
            event_type="organization.profile.updated",
        )
        return Response(OrganizationSerializer(organization).data)


class OrganizationLifecycleView(TenantAPIView):
    @extend_schema(
        operation_id="organizations_lifecycle_update",
        request=OrganizationStatusSerializer,
        responses=OrganizationSerializer,
    )
    def patch(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        serializer = OrganizationStatusSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        updated = set_organization_status(
            actor=request.user,
            organization=organization,
            status=serializer.validated_data["status"],
        )
        return Response(OrganizationSerializer(updated).data)


class PlatformOrganizationLifecycleView(AdministrativeAPIView):
    @extend_schema(
        operation_id="platform_organizations_lifecycle_update",
        request=OrganizationStatusSerializer,
        responses=OrganizationSerializer,
    )
    def patch(self, request, organization_id: UUID):
        require_permission(request.user, "platform.organizations.manage")
        organization = get_object_or_404(Organization, pk=organization_id)
        serializer = OrganizationStatusSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        new_status = serializer.validated_data["status"]
        with transaction.atomic():
            organization = Organization.objects.select_for_update().get(pk=organization.pk)
            organization.status = new_status
            organization.save(update_fields=["status", "updated_at"])
            record_event(
                event_type="organization.platform_status.changed",
                resource_type="organization",
                resource_id=str(organization.pk),
                actor=request.user,
                organization_id=organization.pk,
                metadata={"status": new_status},
            )
        return Response(OrganizationSerializer(organization).data)


class OrganizationDomainCollectionView(TenantAPIView):
    @extend_schema(
        operation_id="organization_domains_list",
        responses={200: page_schema(DomainSerializer, "OrganizationDomain")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.read", organization)
        domains = OrganizationDomain.objects.filter(organization=organization)
        return page_response(request, domains, DomainSerializer)

    @extend_schema(
        operation_id="organization_domains_create",
        request=DomainSerializer,
        responses={201: DomainSerializer},
    )
    def post(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        serializer = DomainSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        domain = create_domain(
            actor=request.user,
            organization=organization,
            domain=serializer.validated_data["domain"],
            registration_enabled=serializer.validated_data.get("registration_enabled", False),
        )
        return Response(DomainSerializer(domain).data, status=status.HTTP_201_CREATED)


class OrganizationDomainDetailView(TenantAPIView):
    @extend_schema(
        operation_id="organization_domains_update",
        request=DomainSerializer(partial=True),
        responses=DomainSerializer,
    )
    def patch(self, request, organization_id: UUID, domain_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.domains.manage", organization)
        domain = get_object_or_404(OrganizationDomain, pk=domain_id, organization=organization)
        serializer = DomainSerializer(domain, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        domain = save_tenant_record(
            actor=request.user,
            organization=organization,
            instance=domain,
            values=serializer.validated_data,
            permission_code="org.domains.manage",
            event_type="organization.domain.updated",
        )
        return Response(DomainSerializer(domain).data)

    @extend_schema(
        operation_id="organization_domains_delete",
        responses={204: OpenApiResponse(description="Domain removed.")},
    )
    def delete(self, request, organization_id: UUID, domain_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.domains.manage", organization)
        domain = get_object_or_404(OrganizationDomain, pk=domain_id, organization=organization)
        record_event(
            event_type="organization.domain.deleted",
            resource_type="organization_domain",
            resource_id=str(domain.pk),
            actor=request.user,
            organization_id=organization.pk,
        )
        domain.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class OrganizationSettingsView(TenantAPIView):
    @extend_schema(
        operation_id="organization_settings_retrieve", responses=OrganizationSettingsSerializer
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.read", organization)
        return Response({"settings": organization.settings})

    @extend_schema(
        operation_id="organization_settings_update",
        request=OrganizationSettingsSerializer,
        responses=OrganizationSettingsSerializer,
    )
    def patch(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.settings.manage", organization)
        serializer = OrganizationSettingsSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        organization = save_tenant_record(
            actor=request.user,
            organization=organization,
            instance=organization,
            values=serializer.validated_data,
            permission_code="org.settings.manage",
            event_type="organization.settings.updated",
        )
        return Response({"settings": organization.settings})


class AuthenticationPolicyView(TenantAPIView):
    @extend_schema(
        operation_id="organization_authentication_policy_retrieve",
        responses=AuthenticationPolicySerializer,
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.read", organization)
        policy = AuthenticationPolicy.objects.filter(organization=organization).first()
        if policy is None:
            policy = AuthenticationPolicy(organization=organization)
        return Response(AuthenticationPolicySerializer(policy).data)

    @extend_schema(
        operation_id="organization_authentication_policy_update",
        request=AuthenticationPolicySerializer(partial=True),
        responses=AuthenticationPolicySerializer,
    )
    def patch(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "org.authentication_policy.manage", organization)
        policy = AuthenticationPolicy.objects.filter(organization=organization).first()
        if policy is None:
            policy = AuthenticationPolicy(organization=organization)
        serializer = AuthenticationPolicySerializer(policy, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        policy = save_tenant_record(
            actor=request.user,
            organization=organization,
            instance=policy,
            values=serializer.validated_data,
            permission_code="org.authentication_policy.manage",
            event_type="organization.authentication_policy.updated",
        )
        return Response(AuthenticationPolicySerializer(policy).data)


class OrganizationMembershipCollectionView(TenantAPIView):
    @extend_schema(
        operation_id="organization_members_list",
        responses={200: page_schema(MembershipSerializer, "OrganizationMembership")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "members.read", organization)
        memberships = OrganizationMembership.objects.filter(
            organization=organization
        ).select_related("user")
        membership_status = request.query_params.get("status")
        if membership_status in OrganizationMembership.Status.values:
            memberships = memberships.filter(status=membership_status)
        elif membership_status:
            raise ValidationError({"status": "Unsupported membership status filter."})
        query = request.query_params.get("search", "").strip()
        if query:
            memberships = memberships.filter(
                Q(user__username__icontains=query)
                | Q(user__email__icontains=query)
                | Q(user__first_name__icontains=query)
                | Q(user__last_name__icontains=query)
            )
        return page_response(request, memberships, MembershipSerializer)


class OrganizationMembershipDetailView(TenantAPIView):
    @extend_schema(operation_id="organization_members_retrieve", responses=MembershipSerializer)
    def get(self, request, organization_id: UUID, membership_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "members.read", organization)
        membership = get_object_or_404(
            OrganizationMembership.objects.select_related("user"),
            pk=membership_id,
            organization=organization,
        )
        return Response(MembershipSerializer(membership).data)

    @extend_schema(
        operation_id="organization_members_update",
        request=MembershipChangeSerializer,
        responses=MembershipSerializer,
    )
    def patch(self, request, organization_id: UUID, membership_id: UUID):
        organization = organization_for_request(request, organization_id)
        serializer = MembershipChangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        membership = change_membership(
            actor=request.user,
            organization=organization,
            membership_id=str(membership_id),
            status=serializer.validated_data.get("status"),
            role_code=serializer.validated_data.get("role"),
            permission_codes=serializer.validated_data.get("permissions"),
        )
        return Response(MembershipSerializer(membership).data)


class InvitationCollectionView(TenantAPIView):
    @extend_schema(
        operation_id="organization_invitations_list",
        responses={200: page_schema(InvitationSerializer, "OrganizationInvitation")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "members.read", organization)
        invitations = OrganizationInvitation.objects.filter(organization=organization)
        return page_response(request, invitations, InvitationSerializer)

    @extend_schema(
        operation_id="organization_invitations_create",
        request=InvitationCreateSerializer,
        responses={201: InvitationSerializer},
    )
    def post(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        serializer = InvitationCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        invitation = create_invitation(
            actor=request.user,
            organization=organization,
            email=serializer.validated_data["email"],
            role_code=serializer.validated_data["role"],
        )
        return Response(InvitationSerializer(invitation).data, status=status.HTTP_201_CREATED)


class InvitationAcceptanceView(AdministrativeAPIView):
    @extend_schema(
        operation_id="invitations_accept",
        request=EmailVerificationSerializer,
        responses=MembershipSerializer,
    )
    def post(self, request):
        token = request.data.get("token")
        if not isinstance(token, str) or not token:
            raise ValidationError({"token": "A valid invitation token is required."})
        membership = accept_invitation(user=request.user, token=token)
        return Response(MembershipSerializer(membership).data, status=status.HTTP_200_OK)


class UserRegistrationView(APIView):
    permission_classes = [AllowAny]
    throttle_classes = [IdentityActionThrottle]

    @extend_schema(
        operation_id="users_register",
        request=UserRegistrationSerializer,
        responses={
            202: inline_serializer(
                name="RegistrationAcceptedResponse", fields={"detail": serializers.CharField()}
            )
        },
    )
    def post(self, request):
        serializer = UserRegistrationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        register_user(**serializer.validated_data)
        return Response(
            {"detail": "If eligible, an email verification message has been sent."},
            status=status.HTTP_202_ACCEPTED,
        )


class EmailVerificationView(APIView):
    permission_classes = [AllowAny]
    throttle_classes = [IdentityActionThrottle]

    @extend_schema(
        operation_id="users_verify_email",
        request=EmailVerificationSerializer,
        responses={
            200: inline_serializer(
                name="EmailVerifiedResponse",
                fields={"verified": serializers.BooleanField(), "user_id": serializers.UUIDField()},
            )
        },
    )
    def post(self, request):
        serializer = EmailVerificationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = verify_email(token=serializer.validated_data["token"])
        return Response({"verified": True, "user_id": str(user.pk)})


class CurrentUserView(AdministrativeAPIView):
    @extend_schema(operation_id="users_me_retrieve", responses=UserProfileSerializer)
    def get(self, request):
        return Response(UserProfileSerializer(request.user).data)

    @extend_schema(
        operation_id="users_me_update",
        request=UserProfileSerializer(partial=True),
        responses=UserProfileSerializer,
    )
    def patch(self, request):
        serializer = UserProfileSerializer(request.user, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        user = update_user_profile(
            user=request.user,
            first_name=serializer.validated_data.get("first_name", request.user.first_name),
            last_name=serializer.validated_data.get("last_name", request.user.last_name),
        )
        return Response(UserProfileSerializer(user).data)


class OrganizationUserDirectoryView(TenantAPIView):
    @extend_schema(
        operation_id="organization_users_list",
        responses={200: page_schema(MembershipSerializer, "OrganizationUser")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "users.read", organization)
        memberships = OrganizationMembership.objects.filter(
            organization=organization
        ).select_related("user")
        membership_status = request.query_params.get("membership_status")
        if membership_status:
            if membership_status not in OrganizationMembership.Status.values:
                raise ValidationError({"membership_status": "Unsupported membership status."})
            memberships = memberships.filter(status=membership_status)
        user_status = request.query_params.get("user_status")
        if user_status:
            if user_status not in User.LifecycleStatus.values:
                raise ValidationError({"user_status": "Unsupported user status."})
            memberships = memberships.filter(user__lifecycle_status=user_status)
        query = request.query_params.get("search", "").strip()
        if query:
            memberships = memberships.filter(
                Q(user__username__icontains=query)
                | Q(user__email__icontains=query)
                | Q(user__first_name__icontains=query)
                | Q(user__last_name__icontains=query)
            )
        return page_response(request, memberships, MembershipSerializer)


class PlatformUserLifecycleView(AdministrativeAPIView):
    @extend_schema(
        operation_id="platform_users_lifecycle_update",
        request=UserLifecycleSerializer,
        responses=UserSummarySerializer,
    )
    def patch(self, request, user_id: UUID):
        serializer = UserLifecycleSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = change_user_lifecycle(
            actor=request.user,
            user_id=str(user_id),
            status=serializer.validated_data["status"],
        )
        return Response(UserSummarySerializer(user).data)


class PlatformUserRoleAssignmentView(AdministrativeAPIView):
    @extend_schema(
        operation_id="platform_users_roles_create",
        request=PlatformRoleAssignmentCreateSerializer,
        responses={201: RoleAssignmentSerializer},
    )
    def post(self, request, user_id: UUID):
        serializer = PlatformRoleAssignmentCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        target = get_object_or_404(User, pk=user_id)
        role = get_object_or_404(
            Role, pk=serializer.validated_data["role_id"], scope=Role.Scope.PLATFORM
        )
        assignment = assign_platform_role(actor=request.user, target=target, role=role)
        record_event(
            event_type="authorization.platform_role.assigned",
            resource_type="role_assignment",
            resource_id=str(assignment.pk),
            actor=request.user,
            metadata={"role": role.code, "user_id": str(target.pk)},
        )
        return Response(RoleAssignmentSerializer(assignment).data, status=status.HTTP_201_CREATED)


class PlatformRoleAssignmentDetailView(AdministrativeAPIView):
    @extend_schema(
        operation_id="platform_role_assignments_delete",
        responses={204: OpenApiResponse(description="Platform role assignment revoked.")},
    )
    def delete(self, request, assignment_id: int):
        if not request.user.is_superuser:
            raise PermissionDenied("Only a platform super administrator can revoke platform roles.")
        assignment = get_object_or_404(
            RoleAssignment.objects.select_related("role"),
            pk=assignment_id,
            organization__isnull=True,
        )
        record_event(
            event_type="authorization.platform_role.revoked",
            resource_type="role_assignment",
            resource_id=str(assignment.pk),
            actor=request.user,
            metadata={"role": assignment.role.code, "user_id": str(assignment.user_id)},
        )
        assignment.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class RoleCollectionView(TenantAPIView):
    @extend_schema(
        operation_id="organization_roles_list",
        responses={200: page_schema(RoleSerializer, "Role")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "roles.read", organization)
        roles = get_roles_for_organization(organization)
        return page_response(request, roles, RoleSerializer)

    @extend_schema(
        operation_id="organization_roles_create",
        request=RoleWriteSerializer,
        responses={201: RoleSerializer},
    )
    def post(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        serializer = RoleWriteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        role = save_role(
            actor=request.user, organization=organization, values=serializer.validated_data
        )
        return Response(RoleSerializer(role).data, status=201)


class RoleDetailView(TenantAPIView):
    @extend_schema(operation_id="organization_roles_retrieve", responses=RoleSerializer)
    def get(self, request, organization_id: UUID, role_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "roles.read", organization)
        role = get_object_or_404(get_roles_for_organization(organization), pk=role_id)
        return Response(RoleSerializer(role).data)

    @extend_schema(
        operation_id="organization_roles_update",
        request=RoleWriteSerializer(partial=True),
        responses=RoleSerializer,
    )
    def patch(self, request, organization_id: UUID, role_id: UUID):
        organization = organization_for_request(request, organization_id)
        role = get_object_or_404(get_roles_for_organization(organization), pk=role_id)
        serializer = RoleWriteSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        role = save_role(
            actor=request.user,
            organization=organization,
            role=role,
            values=serializer.validated_data,
        )
        return Response(RoleSerializer(role).data)

    @extend_schema(operation_id="organization_roles_delete", responses={204: None})
    def delete(self, request, organization_id: UUID, role_id: UUID):
        organization = organization_for_request(request, organization_id)
        role = get_object_or_404(get_roles_for_organization(organization), pk=role_id)
        delete_role(actor=request.user, organization=organization, role=role)
        return Response(status=204)


class InvitationDetailView(TenantAPIView):
    @extend_schema(operation_id="organization_invitations_retrieve", responses=InvitationSerializer)
    def get(self, request, organization_id: UUID, invitation_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "members.read", organization)
        invitation = get_object_or_404(
            OrganizationInvitation, organization=organization, pk=invitation_id
        )
        return Response(InvitationSerializer(invitation).data)

    @extend_schema(operation_id="organization_invitations_revoke", responses={204: None})
    def delete(self, request, organization_id: UUID, invitation_id: UUID):
        organization = organization_for_request(request, organization_id)
        revoke_invitation(
            actor=request.user, organization=organization, invitation_id=str(invitation_id)
        )
        return Response(status=204)


class EmailVerificationRequestView(AdministrativeAPIView):
    @extend_schema(
        operation_id="users_request_email_verification",
        request=None,
        responses={202: OpenApiResponse(description="Verification request accepted.")},
    )
    def post(self, request):
        request_email_verification(user=request.user)
        return Response(status=202)


class OrganizationUserDetailView(TenantAPIView):
    @extend_schema(operation_id="organization_users_retrieve", responses=MembershipSerializer)
    def get(self, request, organization_id: UUID, user_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "users.read", organization)
        membership = get_object_or_404(
            OrganizationMembership.objects.select_related("user"),
            organization=organization,
            user_id=user_id,
        )
        return Response(MembershipSerializer(membership).data)


class UserHistoryView(TenantAPIView):
    @extend_schema(
        operation_id="organization_users_history_list",
        responses={200: page_schema(AuditEventSerializer, "UserHistory")},
    )
    def get(self, request, organization_id: UUID, user_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "audit.read", organization)
        membership = get_object_or_404(
            OrganizationMembership, organization=organization, user_id=user_id
        )
        events = AuditEvent.objects.filter(organization=organization).filter(
            Q(resource_type="user", resource_id=str(user_id))
            | Q(resource_type="membership", resource_id=str(membership.pk))
            | Q(metadata__user_id=str(user_id))
        )
        return page_response(request, events, AuditEventSerializer)


class PlatformUserHistoryView(AdministrativeAPIView):
    @extend_schema(
        operation_id="platform_users_history_list",
        responses={200: page_schema(AuditEventSerializer, "PlatformUserHistory")},
    )
    def get(self, request, user_id: UUID):
        require_permission(request.user, "platform.users.manage")
        user = get_object_or_404(User, pk=user_id)
        events = AuditEvent.objects.filter(resource_type="user", resource_id=str(user.pk))
        return page_response(request, events, AuditEventSerializer)


class PermissionCollectionView(TenantAPIView):
    @extend_schema(
        operation_id="organization_permissions_list",
        responses={200: page_schema(PermissionSerializer, "Permission")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "permissions.read", organization)
        permissions = get_permissions_for_organization(organization)
        return page_response(request, permissions, PermissionSerializer)


class RoleAssignmentCollectionView(TenantAPIView):
    @extend_schema(
        operation_id="organization_role_assignments_list",
        responses={200: page_schema(RoleAssignmentSerializer, "RoleAssignment")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "roles.read", organization)
        assignments = RoleAssignment.objects.filter(organization=organization).select_related(
            "role", "user", "application"
        )
        return page_response(request, assignments, RoleAssignmentSerializer)

    @extend_schema(
        operation_id="organization_role_assignments_create",
        request=RoleAssignmentCreateSerializer,
        responses={201: RoleAssignmentSerializer},
    )
    def post(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        serializer = RoleAssignmentCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        membership = get_object_or_404(
            OrganizationMembership,
            pk=serializer.validated_data["membership_id"],
            organization=organization,
        )
        role = get_object_or_404(
            Role,
            pk=serializer.validated_data["role_id"],
            scope__in=[Role.Scope.ORGANIZATION, Role.Scope.APPLICATION],
        )
        application = None
        if serializer.validated_data.get("application_id"):
            application = get_object_or_404(
                Application,
                pk=serializer.validated_data["application_id"],
                organization=organization,
            )
        assignment = assign_role(
            actor=request.user,
            role=role,
            membership=membership,
            application=application,
        )
        record_event(
            event_type="authorization.role.assigned",
            resource_type="role_assignment",
            resource_id=str(assignment.pk),
            actor=request.user,
            organization_id=organization.pk,
            metadata={"role": role.code, "user_id": str(membership.user_id)},
        )
        return Response(RoleAssignmentSerializer(assignment).data, status=status.HTTP_201_CREATED)


class RoleAssignmentDetailView(TenantAPIView):
    @extend_schema(
        operation_id="organization_role_assignments_delete",
        responses={204: OpenApiResponse(description="Role assignment revoked.")},
    )
    def delete(self, request, organization_id: UUID, assignment_id: int):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "roles.assign", organization)
        assignment = get_object_or_404(
            RoleAssignment.objects.select_related("role"),
            pk=assignment_id,
            organization=organization,
        )
        revoke_role_assignment(actor=request.user, organization=organization, assignment=assignment)
        return Response(status=status.HTTP_204_NO_CONTENT)


class IdentityProviderCollectionView(TenantAPIView):
    @extend_schema(
        operation_id="organization_identity_providers_list",
        responses={200: page_schema(IdentityProviderSerializer, "IdentityProvider")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "providers.read", organization)
        providers = IdentityProvider.objects.filter(organization=organization).select_related(
            "application"
        )
        return page_response(request, providers, IdentityProviderSerializer)

    @extend_schema(
        operation_id="organization_identity_providers_create",
        request=IdentityProviderSerializer,
        responses={201: IdentityProviderSerializer},
    )
    def post(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "providers.manage", organization)
        serializer = IdentityProviderSerializer(
            data=request.data, context={"organization": organization}
        )
        serializer.is_valid(raise_exception=True)
        provider = save_tenant_record(
            actor=request.user,
            organization=organization,
            instance=IdentityProvider(organization=organization),
            values=serializer.validated_data,
            permission_code="providers.manage",
            event_type="organization.identity_provider.created",
        )
        return Response(IdentityProviderSerializer(provider).data, status=status.HTTP_201_CREATED)


class IdentityProviderDetailView(TenantAPIView):
    @extend_schema(
        operation_id="organization_identity_providers_retrieve",
        responses=IdentityProviderSerializer,
    )
    def get(self, request, organization_id: UUID, provider_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "providers.read", organization)
        provider = get_object_or_404(IdentityProvider, pk=provider_id, organization=organization)
        return Response(IdentityProviderSerializer(provider).data)

    @extend_schema(
        operation_id="organization_identity_providers_update",
        request=IdentityProviderSerializer(partial=True),
        responses=IdentityProviderSerializer,
    )
    def patch(self, request, organization_id: UUID, provider_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "providers.manage", organization)
        provider = get_object_or_404(IdentityProvider, pk=provider_id, organization=organization)
        serializer = IdentityProviderSerializer(
            provider, data=request.data, partial=True, context={"organization": organization}
        )
        serializer.is_valid(raise_exception=True)
        provider = save_tenant_record(
            actor=request.user,
            organization=organization,
            instance=provider,
            values=serializer.validated_data,
            permission_code="providers.manage",
            event_type="organization.identity_provider.updated",
        )
        return Response(IdentityProviderSerializer(provider).data)

    @extend_schema(operation_id="organization_identity_providers_deactivate", responses={204: None})
    def delete(self, request, organization_id: UUID, provider_id: UUID):
        organization = organization_for_request(request, organization_id)
        provider = get_object_or_404(IdentityProvider, pk=provider_id, organization=organization)
        save_tenant_record(
            actor=request.user,
            organization=organization,
            instance=provider,
            values={"status": IdentityProvider.Status.INACTIVE},
            permission_code="providers.manage",
            event_type="organization.identity_provider.deactivated",
        )
        return Response(status=204)


class AuditEventCollectionView(TenantAPIView):
    @extend_schema(
        operation_id="organization_audit_events_list",
        responses={200: page_schema(AuditEventSerializer, "AuditEvent")},
    )
    def get(self, request, organization_id: UUID):
        organization = organization_for_request(request, organization_id)
        require_permission(request.user, "audit.read", organization)
        events = AuditEvent.objects.filter(organization=organization).select_related("actor")
        event_type = request.query_params.get("event_type")
        if event_type:
            events = events.filter(event_type=event_type)
        return page_response(request, events, AuditEventSerializer)
