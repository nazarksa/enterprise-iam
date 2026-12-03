from django.conf import settings
from django.contrib.auth import authenticate, login, logout
from django.middleware.csrf import get_token
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed, NotFound
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.administration.serializers import UserProfileSerializer
from apps.administration.throttles import IdentityActionThrottle
from apps.audit.services import record_event


class SessionLoginSerializer(serializers.Serializer):
    username = serializers.CharField(max_length=150)
    password = serializers.CharField(write_only=True, max_length=128, trim_whitespace=False)


class CsrfSerializer(serializers.Serializer):
    csrf_token = serializers.CharField()


@method_decorator(ensure_csrf_cookie, name="dispatch")
@method_decorator(csrf_protect, name="dispatch")
class LocalSessionView(APIView):
    permission_classes = [AllowAny]
    throttle_classes = [IdentityActionThrottle]

    @extend_schema(operation_id="local_session_csrf", responses=CsrfSerializer)
    def get(self, request):
        if not settings.IAM_LOCAL_LOGIN_ENABLED:
            raise NotFound()
        return Response({"csrf_token": get_token(request)})

    @extend_schema(
        operation_id="local_session_login",
        request=SessionLoginSerializer,
        responses=UserProfileSerializer,
    )
    def post(self, request):
        if not settings.IAM_LOCAL_LOGIN_ENABLED:
            raise NotFound()
        serializer = SessionLoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = authenticate(request, **serializer.validated_data)
        if user is None or user.lifecycle_status != "active":
            record_event(event_type="authentication.local_login.failed", resource_type="session")
            raise AuthenticationFailed("Invalid credentials.")
        login(request, user)
        request.session["iam_authenticated_at"] = timezone.now().timestamp()
        request.session.set_expiry(3600)
        record_event(
            event_type="authentication.local_login.succeeded",
            resource_type="user",
            resource_id=str(user.pk),
            actor=user,
        )
        return Response(UserProfileSerializer(user).data)

    @extend_schema(operation_id="local_session_logout", responses={204: OpenApiResponse()})
    def delete(self, request):
        if request.user.is_authenticated:
            record_event(
                event_type="authentication.local_logout",
                resource_type="user",
                resource_id=str(request.user.pk),
                actor=request.user,
            )
        logout(request)
        return Response(status=204)
