"""
URL configuration for enterprise_iam project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/6.1/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""

from django.contrib import admin
from django.contrib.auth.decorators import login_required
from django.urls import include, path
from django.views.generic import RedirectView
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView
from rest_framework.permissions import IsAuthenticated

from apps.authentication.views import LocalSessionView

urlpatterns = [
    path("", RedirectView.as_view(pattern_name="swagger-ui", permanent=False), name="index"),
    path("admin/", admin.site.urls),
    path("", include("apps.core.urls")),
    path("", include("apps.administration.urls")),
    path("", include("apps.saml.urls")),
    path("api/v1/auth/session/", LocalSessionView.as_view(), name="local-session"),
    path(
        "api/schema/",
        SpectacularAPIView.as_view(permission_classes=[IsAuthenticated]),
        name="schema",
    ),
    path(
        "api/docs/",
        login_required(
            SpectacularSwaggerView.as_view(
                url_name="schema",
                permission_classes=[IsAuthenticated],
            ),
            login_url="admin:login",
        ),
        name="swagger-ui",
    ),
]
