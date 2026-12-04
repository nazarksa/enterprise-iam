"""Base Django settings with environment variables as the configuration interface."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
if os.getenv("DJANGO_ENV", "development").strip().lower() != "production":
    load_dotenv(BASE_DIR / ".env", override=False)


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_list(name: str, default: str = "") -> list[str]:
    return [item.strip() for item in os.getenv(name, default).split(",") if item.strip()]


def secret(name: str, default: str | None = None, required: bool = False) -> str:
    file_path = os.getenv(f"{name}_FILE")
    value: str | None
    if file_path:
        try:
            value = Path(file_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ImproperlyConfigured(
                f"Unable to read configured secret file for {name}."
            ) from exc
    else:
        value = os.environ.get(name)
        if value is None:
            value = default
    if required and not value:
        raise ImproperlyConfigured(
            f"{name} must be provided through the environment or {name}_FILE."
        )
    return value or ""


ENVIRONMENT = os.getenv("DJANGO_ENV", "development").strip().lower()
if ENVIRONMENT not in {"development", "testing", "production"}:
    raise ImproperlyConfigured("DJANGO_ENV must be development, testing, or production.")
DEBUG = env_bool("DJANGO_DEBUG", ENVIRONMENT == "development")
SECRET_KEY = secret(
    "DJANGO_SECRET_KEY",
    default=(
        "development-only-not-for-production-6Yw9hXv4x2XkLq7g"
        if ENVIRONMENT != "production"
        else None
    ),
    required=ENVIRONMENT == "production",
)
if ENVIRONMENT == "production" and len(SECRET_KEY) < 50:
    raise ImproperlyConfigured("Production Django secret keys must contain at least 50 characters.")
ALLOWED_HOSTS = env_list(
    "DJANGO_ALLOWED_HOSTS",
    "localhost,127.0.0.1,web" if ENVIRONMENT != "production" else "",
)
if ENVIRONMENT == "production" and (DEBUG or not ALLOWED_HOSTS):
    raise ImproperlyConfigured("Production requires DEBUG=False and explicit DJANGO_ALLOWED_HOSTS.")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "corsheaders",
    "rest_framework",
    "drf_spectacular",
    "apps.core.apps.CoreConfig",
    "apps.tenants.apps.TenantsConfig",
    "apps.organizations.apps.OrganizationsConfig",
    "apps.users.apps.UsersConfig",
    "apps.authentication.apps.AuthenticationConfig",
    "apps.keycloak.apps.KeycloakConfig",
    "apps.saml.apps.SamlConfig",
    "apps.oidc.apps.OidcConfig",
    "apps.scim.apps.ScimConfig",
    "apps.authorization.apps.AuthorizationConfig",
    "apps.mfa.apps.MfaConfig",
    "apps.sessions.apps.SessionsConfig",
    "apps.audit.apps.AuditConfig",
    "apps.integrations.apps.IntegrationsConfig",
    "apps.administration.apps.AdministrationConfig",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "apps.core.middleware.RequestCorrelationMiddleware",
    "apps.core.middleware.SafeErrorMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "apps.saml.middleware.SamlTenantSessionMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "enterprise_iam.urls"
WSGI_APPLICATION = "enterprise_iam.wsgi.application"
ASGI_APPLICATION = "enterprise_iam.asgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]


def database_config() -> dict[str, object]:
    database_url = os.getenv(
        "DATABASE_URL",
        "postgresql://iam:iam@127.0.0.1:5432/enterprise_iam",
    )
    parsed = urlparse(database_url)
    if parsed.scheme in {"postgres", "postgresql", "postgresql+psycopg"}:
        config: dict[str, object] = {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": unquote(parsed.path.lstrip("/")),
            "USER": unquote(parsed.username or ""),
            "PASSWORD": unquote(parsed.password or ""),
            "HOST": parsed.hostname or "localhost",
            "PORT": str(parsed.port or 5432),
            "CONN_MAX_AGE": int(os.getenv("DB_CONN_MAX_AGE", "60")),
            "CONN_HEALTH_CHECKS": True,
        }
        if parsed.query:
            config["OPTIONS"] = {key: values[-1] for key, values in parse_qs(parsed.query).items()}
        return config
    if parsed.scheme == "sqlite" and ENVIRONMENT != "production":
        return {"ENGINE": "django.db.backends.sqlite3", "NAME": unquote(parsed.path)}
    raise ImproperlyConfigured(
        "DATABASE_URL must use PostgreSQL (SQLite is allowed only outside production)."
    )


DATABASES = {"default": database_config()}
if (
    ENVIRONMENT == "production"
    and DATABASES["default"]["ENGINE"] != "django.db.backends.postgresql"
):
    raise ImproperlyConfigured("Production must use PostgreSQL.")

AUTH_USER_MODEL = "users.User"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = ENVIRONMENT == "production"
CSRF_COOKIE_SECURE = ENVIRONMENT == "production"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
SECURE_SSL_REDIRECT = env_bool("DJANGO_SECURE_SSL_REDIRECT", ENVIRONMENT == "production")
SECURE_REDIRECT_EXEMPT = [r"^health/(live|ready)$"]
SECURE_PROXY_SSL_HEADER = (
    ("HTTP_X_FORWARDED_PROTO", "https") if ENVIRONMENT == "production" else None
)
SECURE_HSTS_SECONDS = 31_536_000 if ENVIRONMENT == "production" else 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = ENVIRONMENT == "production"
SECURE_HSTS_PRELOAD = ENVIRONMENT == "production"
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")
CORS_ALLOWED_ORIGINS = env_list("CORS_ALLOWED_ORIGINS")
CORS_ALLOW_CREDENTIALS = False

REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
CACHE_URL = os.getenv("CACHE_URL", "redis://127.0.0.1:6379/2")
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": CACHE_URL,
    }
}
CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", REDIS_URL)
CELERY_RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", REDIS_URL)
CELERY_TASK_ACKS_LATE = True
CELERY_TASK_REJECT_ON_WORKER_LOST = True
CELERY_TASK_ALWAYS_EAGER = False
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.SessionAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "EXCEPTION_HANDLER": "apps.core.exceptions.api_exception_handler",
    "DEFAULT_THROTTLE_RATES": {"anon": "30/min", "user": "120/min", "identity_actions": "10/min"},
}
SPECTACULAR_SETTINGS = {
    "TITLE": "Enterprise IAM API",
    "DESCRIPTION": (
        "Tenant-scoped organization and user management APIs. "
        "Tenant-bound SAML SP login/logout with Keycloak; OIDC and SCIM remain pending."
    ),
    "VERSION": "0.1.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "SERVE_AUTHENTICATION": ["rest_framework.authentication.SessionAuthentication"],
    "SERVE_PERMISSIONS": ["rest_framework.permissions.IsAuthenticated"],
    "ENUM_NAME_OVERRIDES": {
        "OrganizationStatusEnum": "apps.organizations.models.ORGANIZATION_STATUS_CHOICES",
        "MembershipStatusEnum": "apps.organizations.models.MEMBERSHIP_STATUS_CHOICES",
        "InvitationStatusEnum": "apps.organizations.models.INVITATION_STATUS_CHOICES",
        "IdentityProviderStatusEnum": "apps.integrations.models.IDENTITY_PROVIDER_STATUS_CHOICES",
        "RoleEnum": "apps.organizations.models.MEMBERSHIP_ROLE_CHOICES",
        "UserLifecycleStatusEnum": "apps.users.models.USER_LIFECYCLE_STATUS_CHOICES",
        "AuthorizationScopeEnum": [
            ("platform", "Platform"),
            ("organization", "Organization"),
            ("application", "Application"),
        ],
        "TenantRoleScopeEnum": ["organization", "application"],
        "SamlConnectionStatusEnum": "apps.saml.models.SamlConnection.Status.choices",
    },
}

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {"redact": {"()": "apps.core.logging.RedactingFilter"}},
    "formatters": {"json": {"()": "apps.core.logging.JsonFormatter"}},
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "filters": ["redact"],
            "formatter": "json",
        }
    },
    "root": {"handlers": ["console"], "level": LOG_LEVEL},
    "loggers": {
        "django": {"handlers": ["console"], "level": LOG_LEVEL, "propagate": False},
        "django.request": {"handlers": ["console"], "level": "WARNING", "propagate": False},
    },
}

MAILERS = {
    "default": {
        "BACKEND": os.getenv("EMAIL_BACKEND", "django.core.mail.backends.smtp.EmailBackend"),
        "HOST": os.getenv("EMAIL_HOST", "localhost"),
        "PORT": int(os.getenv("EMAIL_PORT", "25")),
        "USE_TLS": env_bool("EMAIL_USE_TLS"),
        "USE_SSL": env_bool("EMAIL_USE_SSL"),
        "USERNAME": secret("EMAIL_HOST_USER"),
        "PASSWORD": secret("EMAIL_HOST_PASSWORD"),
        "TIMEOUT": 10,
    }
}
DEFAULT_FROM_EMAIL = os.getenv("DEFAULT_FROM_EMAIL", "no-reply@example.test")
IAM_LOCAL_LOGIN_ENABLED = env_bool("IAM_LOCAL_LOGIN_ENABLED", ENVIRONMENT != "production")
SAML_PRIVATE_KEY_ROOT = Path(os.getenv("SAML_PRIVATE_KEY_ROOT", BASE_DIR / "secrets" / "saml"))
SAML_PUBLIC_BASE_URL = os.getenv(
    "SAML_PUBLIC_BASE_URL", "http://localhost:8080" if ENVIRONMENT != "production" else ""
).rstrip("/")
SAML_ALLOWED_ENDPOINT_HOSTS = env_list("SAML_ALLOWED_ENDPOINT_HOSTS", ",".join(ALLOWED_HOSTS))
SAML_MAX_MESSAGE_BYTES = int(os.getenv("SAML_MAX_MESSAGE_BYTES", "1048576"))
SAML_REQUEST_TTL_SECONDS = int(os.getenv("SAML_REQUEST_TTL_SECONDS", "300"))
SAML_MAX_ASSERTION_AGE_SECONDS = int(os.getenv("SAML_MAX_ASSERTION_AGE_SECONDS", "600"))
SAML_CORRELATION_COOKIE_SAMESITE = "None" if ENVIRONMENT == "production" else "Lax"
SAML_CORRELATION_COOKIE_SECURE = ENVIRONMENT == "production"
