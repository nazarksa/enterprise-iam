"""Production settings with unsafe development defaults explicitly disabled."""

import os

from django.core.exceptions import ImproperlyConfigured

from .settings import *  # noqa: F403

DEBUG = False
if os.getenv("DJANGO_ENV") != "production":
    raise ImproperlyConfigured("Set DJANGO_ENV=production when loading production settings.")
if not (os.getenv("DJANGO_SECRET_KEY") or os.getenv("DJANGO_SECRET_KEY_FILE")):
    raise ImproperlyConfigured("Production requires DJANGO_SECRET_KEY or DJANGO_SECRET_KEY_FILE.")
if not os.getenv("DJANGO_ALLOWED_HOSTS"):
    raise ImproperlyConfigured("Production requires an explicit DJANGO_ALLOWED_HOSTS allowlist.")
if DATABASES["default"]["ENGINE"] != "django.db.backends.postgresql":  # noqa: F405
    raise ImproperlyConfigured("Production must use PostgreSQL.")
