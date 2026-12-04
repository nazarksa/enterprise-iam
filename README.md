# Enterprise IAM & SSO foundation

## Current state

Phase 1 establishes the Django/database/container foundation. Phase 2 adds tenant administration APIs, invitations, user lifecycle and email verification, centralized RBAC, and administrative audit history. See [PHASE_2_REPORT.md](PHASE_2_REPORT.md) for current validation evidence and limitations. This is **not production-ready**: Keycloak login, SAML/OIDC adapters, SCIM, IdP brokering and production operations remain unimplemented.

Python 3.12+ is required. Django and DRF are pinned in `pyproject.toml` and `uv.lock`; Celery, Redis, PostgreSQL, OpenAPI, lint/type/test and dependency-audit tooling are included. `pip-audit` reported no known vulnerabilities for the resolved Python dependency set on the Phase 1 validation date; that is not a substitute for ongoing scanning or container-image review.

## Local development

### Run the full application in Docker

```bash
uv sync --python 3.12 --group dev
```

Only when `.env` does not already exist, create it before starting Docker:

```bash
uv run --python 3.12 python scripts/init-dev-env.py
```

The initializer creates a mode-`0600` `.env` with random local-only credentials and refuses to overwrite an existing file; keep existing credentials and skip this step if `.env` is already present. Start the full Docker application with:

```bash
docker compose up --build --detach
```

Local HTTP is bound to `127.0.0.1:8080`; Django liveness/readiness are `/health/live` and `/health/ready`, and Keycloak is at `/auth` with the imported development realm `enterprise`. The development Keycloak bootstrap account and password are in the ignored local `.env`; do not reuse them outside local development.

Open Django admin at `http://localhost:8080/admin/` and Swagger UI at `http://localhost:8080/api/docs/`. Swagger redirects signed-out users to the Django admin login and returns them to the docs after login; `/api/schema/` remains private and returns 403 when requested without an authenticated session. IAM records are registered in Django admin as a read-only inspection surface for active Django superusers; organization and user changes must continue through the authorized APIs. Create a Django superuser if needed:

```bash
docker compose exec web python manage.py createsuperuser
```

Ordinary staff users and organization administrators do not receive IAM admin access. The admin excludes password hashes, invitation/verification token digests, provider configuration/secret references, organization settings and audit metadata.

When running the full Docker application, rebuild and recreate `web` after changing application code so the image includes the update: `docker compose up --build --detach web`.

### Run Django locally with Docker services

This mode keeps PostgreSQL, Redis, Keycloak, and Nginx in Docker while running Django and Celery from the local Python environment. It uses the same Docker volumes and `.env` credentials as the full-Docker mode.

```bash
docker compose -f docker-compose.yml -f docker-compose.override.yml -f docker-compose.local.yml up --detach --wait
DJANGO_SETTINGS_MODULE=enterprise_iam.settings_development uv run --python 3.12 python manage.py runserver 0.0.0.0:8000
```

Open the application through Nginx at `http://localhost:8080`; Keycloak remains at `http://localhost:8080/auth`. Nginx sends application and static-file requests to the local Django server and Keycloak requests to the Docker service. Bind Django to `0.0.0.0:8000` so Docker Desktop can reach it; the default development allowed-host list accepts requests made through `localhost`. When accessing the local Django server directly, open `http://localhost:8000/` or `http://localhost:8000/api/docs/`; `/` redirects to Swagger UI and `/api/docs` redirects to the canonical `/api/docs/` path.

Use the same origin for admin login and Swagger so the session cookie is shared: `http://localhost:8080` when going through Nginx, or `http://localhost:8000` when accessing Django directly. Signed-out Swagger visitors are sent to Django admin login. The machine-readable OpenAPI schema is at `/api/schema/` and remains private to authenticated users. Create a Django staff administrator with the local environment when needed:

```bash
DJANGO_SETTINGS_MODULE=enterprise_iam.settings_development uv run --python 3.12 python manage.py createsuperuser
```

In PyCharm, create a Django/server run configuration for `manage.py` with parameters `runserver 0.0.0.0:8000`, the project root as the working directory, and `DJANGO_SETTINGS_MODULE=enterprise_iam.settings_development` in its environment. Use the project's `.venv` interpreter. For local background jobs, run a separate terminal with `DJANGO_SETTINGS_MODULE=enterprise_iam.settings_development uv run --python 3.12 celery -A enterprise_iam worker --loglevel=INFO --hostname=celery-local@%h`; run Celery Beat only if needed with `DJANGO_SETTINGS_MODULE=enterprise_iam.settings_development uv run --python 3.12 celery -A enterprise_iam beat --loglevel=INFO`.

### Switch between the two modes safely

Stop local Django and any local Celery processes before starting the full Docker application. Stop Docker services with `docker compose down` before switching back to local mode, then use the local-mode Compose command above. These commands preserve database, Redis, Keycloak, static, and media volumes; do not use `docker compose down -v` unless you intentionally want to erase the development data. Avoid running local and Docker web/worker processes at the same time.

```bash
docker compose exec -T web env DJANGO_ENV=testing \
  DJANGO_SETTINGS_MODULE=enterprise_iam.settings_testing python -m pytest -q
docker compose down
```

The development web container applies migrations and collects static assets on startup. PostgreSQL databases, Redis and Keycloak state persist in Docker volumes; `docker compose down -v` deletes that state and should only be used when intentionally resetting the local environment.

## Architecture and documentation

Keycloak is the target central identity provider and protocol engine. Django owns tenant business data and application authorization; SCIM service-provider logic remains future work. Phase 2 uses local Django sessions for development, with local login disabled by default in production. SMTP must be configured using `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_USE_TLS`/`EMAIL_USE_SSL`, secret-injected `EMAIL_HOST_USER`/`EMAIL_HOST_PASSWORD`, and `DEFAULT_FROM_EMAIL`; tests use in-memory delivery, not a live mail provider. Do not implement custom token issuance, OIDC authorization-server behavior, SAML IdP signing or protocol cryptography in Django.

- [Architecture and tenant-isolation decision](ARCHITECTURE.md)
- [Security model and controls](SECURITY.md)
- [Database design and current schema](DATABASE_DESIGN.md)
- [API/OpenAPI contract](API_DOCUMENTATION.md)
- [Keycloak operations](KEYCLOAK_SETUP.md)
- [SAML integration design](SAML_INTEGRATION.md)
- [OIDC client design](OIDC_INTEGRATION.md)
- [SCIM service-provider design](SCIM_INTEGRATION.md)
- [Deployment and operations](DEPLOYMENT.md)
- [Test strategy and acceptance gates](TESTING.md)
- [Implementation evidence tracker](IMPLEMENTATION_STATUS.md)
- [Phase 1 completion report](PHASE_1_REPORT.md)
- [Phase 2 validation and remaining limitations](PHASE_2_REPORT.md)
- [Changelog](CHANGELOG.md)