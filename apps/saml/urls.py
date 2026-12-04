from django.urls import path

from apps.saml.views import (
    OrganizationSamlConnectionDetailView,
    OrganizationSamlConnectionsView,
    SamlAcsView,
    SamlIdentityBindingCollectionView,
    SamlIdentityBindingDetailView,
    SamlLoginView,
    SamlLogoutView,
    SamlMetadataView,
    SamlSigningCertificateCollectionView,
    SamlSigningCertificateDetailView,
    SamlSlsView,
    SamlTrustedCertificateCollectionView,
    SamlTrustedCertificateDetailView,
)

app_name = "saml"

urlpatterns = [
    path("saml/v1/<uuid:connection_id>/metadata/", SamlMetadataView.as_view(), name="metadata"),
    path("saml/v1/<uuid:connection_id>/login/", SamlLoginView.as_view(), name="login"),
    path("saml/v1/<uuid:connection_id>/acs/", SamlAcsView.as_view(), name="acs"),
    path("saml/v1/<uuid:connection_id>/sls/", SamlSlsView.as_view(), name="sls"),
    path("api/v1/saml/logout/", SamlLogoutView.as_view(), name="logout"),
    path(
        "api/v1/organizations/<uuid:organization_id>/saml/connections/",
        OrganizationSamlConnectionsView.as_view(),
        name="connection-list",
    ),
    path(
        "api/v1/organizations/<uuid:organization_id>/saml/connections/<uuid:connection_id>/",
        OrganizationSamlConnectionDetailView.as_view(),
        name="connection-detail",
    ),
    path(
        "api/v1/organizations/<uuid:organization_id>/saml/connections/<uuid:connection_id>/trusted-certificates/",
        SamlTrustedCertificateCollectionView.as_view(),
        name="trusted-certificates",
    ),
    path(
        "api/v1/organizations/<uuid:organization_id>/saml/connections/<uuid:connection_id>/signing-certificates/",
        SamlSigningCertificateCollectionView.as_view(),
        name="signing-certificates",
    ),
    path(
        "api/v1/organizations/<uuid:organization_id>/saml/connections/<uuid:connection_id>/trusted-certificates/<uuid:certificate_id>/",
        SamlTrustedCertificateDetailView.as_view(),
        name="trusted-certificate-detail",
    ),
    path(
        "api/v1/organizations/<uuid:organization_id>/saml/connections/<uuid:connection_id>/signing-certificates/<uuid:certificate_id>/",
        SamlSigningCertificateDetailView.as_view(),
        name="signing-certificate-detail",
    ),
    path(
        "api/v1/organizations/<uuid:organization_id>/saml/connections/<uuid:connection_id>/identity-bindings/",
        SamlIdentityBindingCollectionView.as_view(),
        name="identity-bindings",
    ),
    path(
        "api/v1/organizations/<uuid:organization_id>/saml/connections/<uuid:connection_id>/identity-bindings/<uuid:binding_id>/",
        SamlIdentityBindingDetailView.as_view(),
        name="identity-binding-detail",
    ),
]
