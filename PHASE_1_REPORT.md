# Phase 1 — project foundation report

Validation date: 2026-12-03. Scope: Commands 1.1–1.5 only. **No Phase 2 work or production-readiness claim.**

## Initial repository assessment

The original repository was a Django project scaffold with `manage.py`, five project Python files, an empty templates directory, `pyproject.toml`/`uv.lock`, and the architecture-baseline documents. Python requirement was `>=3.12`; the project interpreter was Python 3.12.13 (system Python was 3.9.6). Django 6.1.4, DRF 3.18.3 and psycopg 3.3.9 were declared/resolved. No custom apps, IAM models, migrations, API endpoints, Docker/deployment scripts or tests existed. This directory was not a Git repository.

Reusable components: Django entry points, built-in admin/auth/session functionality, dependencies/lockfile and prior architectural decisions. The original SQLite runtime, committed insecure development key, unconditional debug setting and lack of tenant/API/deployment controls were not suitable for production. The assessment and implementation plan were presented before substantive implementation.

## Current repository reassessment

Reviewed the existing application modules, settings and entry points, migrations, tests, scripts, Compose/Docker/Nginx/realm configuration, dependency declarations/lock and project documentation, excluding generated environments, caches and collected assets. The Phase 1 implementation already exists and was reused; no replacement scaffold, IAM feature, migration, dependency or credential was added.

The host runs Python 3.12.13 with Django 6.1.4, DRF 3.18.3, psycopg 3.3.9, Celery 5.7.0, Redis Python client 8.2.0, django-cors-headers 4.9.0, drf-spectacular 0.30.0, Gunicorn 27.0.1 and python-dotenv 1.2.4. The lock resolves 82 packages. Existing authentication is Django's built-in local/session authentication only; Keycloak login and tenant business APIs remain later-phase work.

The pre-change assessment found 24 passing tests and healthy default services, but the report's final-validation status was stale. Required quality checks exposed a formatting issue and 33 type errors with the installed Django stubs. The closure plan was to retain the architecture and database, fix only those confirmed quality-gate failures, rebuild and validate the existing environment, and refresh evidence without starting Phase 2.

Reassessment changes: enabled the already-installed Django Mypy plugin in `pyproject.toml`; declared the middleware's correlated request type; made the existing nullable application validation explicit; removed one trailing blank line in `tests/test_dev_environment.py`; and updated `ARCHITECTURE.md`, `DATABASE_DESIGN.md`, `IMPLEMENTATION_STATUS.md`, `SECURITY.md` and this report. These changes do not add authentication or alter the database schema.

## Implemented features and decisions

- Modular Django apps for all requested boundaries; `iam_sessions` avoids colliding with Django's session app label. Protocol/business modules beyond the initial models are boundary packages, not implemented IAM features.
- Shared base configuration in `enterprise_iam/settings.py` and explicit development/testing/production settings modules. Production requires environment selection, a secret of at least 50 characters, no debug, explicit hosts and PostgreSQL. Local dotenv loading does not override injected environment values; secret-file injection is available for Django's key.
- DRF defaults to authenticated sessions, CSRF, global user/anonymous throttles and Redis cache. Authenticated OpenAPI/Swagger is configured; generated OpenAPI 3.0.3 currently has empty `paths` because tenant APIs are intentionally deferred.
- PostgreSQL persistence, Redis, Celery JSON serialization, worker, optional scheduler, request correlation, redacted JSON logging, dependency readiness, process liveness, safe unexpected-error responses, static collection and private media storage. There is no public media download route.
- UUID custom user and initial organization, membership, application and identity-provider records. Each membership has its own role, status and permission-code list. Email is not globally unique or an identity-linking key. Database checks/uniqueness/indexes enforce initial data integrity.
- PostgreSQL composite foreign key prevents an identity provider from referencing another tenant's application, including bulk writes and application reassignment. This does not implement query authorization or tenant API isolation.
- Keycloak remains the only future IdP/token issuer; no custom protocol cryptography. Shared realm/Organizations is the documented target, not enabled by this foundation. The imported `enterprise` development realm has no users or application clients.
- Non-root application image, frozen dependency installation, local Compose stack, generated ignored local secrets, persistent volumes, service-health startup dependencies, internal database networks and loopback-only local HTTP. Production overlay uses Keycloak `start`, HTTPS ingress configuration and excludes public admin paths; it is not a deployed production environment.

## Files created and modified

Modified: `pyproject.toml`, `uv.lock`, `enterprise_iam/settings.py`, `enterprise_iam/__init__.py`, `enterprise_iam/urls.py`, and existing entry-point formatting; `README.md`, `ARCHITECTURE.md`, `DATABASE_DESIGN.md`, `SECURITY.md`, `API_DOCUMENTATION.md`, `KEYCLOAK_SETUP.md`, `DEPLOYMENT.md`, `TESTING.md`, `IMPLEMENTATION_STATUS.md`, `CHANGELOG.md`.

Created:

- `apps/` packages and app configurations for `core`, `tenants`, `organizations`, `users`, `authentication`, `keycloak`, `saml`, `oidc`, `scim`, `authorization`, `mfa`, `sessions`, `audit`, `integrations`, `administration`.
- `apps/core/{models,context,middleware,logging,exceptions,health,urls}.py`; model files and migration packages in `users`, `organizations`, `integrations`.
- `enterprise_iam/settings_development.py`, `settings_testing.py`, `settings_production.py`, `celery.py`.
- `Dockerfile`, `docker-compose.yml`, `docker-compose.production.yml`, `docker/nginx/{default,production}.conf`, `keycloak/realm/enterprise-realm.json`, `.env.example`, `.gitignore`, `.dockerignore`.
- `scripts/init-dev-env.py`, `scripts/import-dev-realm.sh`, `tests/test_models.py`, `test_core.py`, `test_api.py`, `test_settings.py`, `test_errors.py`, this report.

Generated local-only artifacts include ignored `.env`, Python environments/caches, Docker images and persistent service volumes. No production credentials/private keys were added to source. Git-based diff reporting was unavailable because the directory has no Git metadata.

## Database tables and migrations

Observed in the Django database: `iam_user`, `iam_user_groups`, `iam_user_user_permissions`, `organizations_organization`, `organizations_organizationmembership`, `integrations_application`, `integrations_identityprovider`, plus Django `auth_group`, `auth_group_permissions`, `auth_permission`, `django_admin_log`, `django_content_type`, `django_migrations`, `django_session`.

Applied migrations: `users.0001_initial`; `organizations.0001_initial`, `0002_initial`; `integrations.0001_initial`, `0002_initial`, `0003_provider_application_same_tenant`, `0004_remove_application_app_org_slug_uniq_and_more`; standard Django migrations. Migration-drift check reports `No changes detected`. The test runner creates a separate test database. Keycloak schema creation is owned exclusively by Keycloak, with a separate database/user/service/volume; no Django code reads or modifies those internal tables.

## Docker services

| Service | Image / role | Evidence |
|---|---|---|
| `web` | Local non-root Python 3.12.13 image; Gunicorn/Django | Build/start and readiness passed. |
| `postgres` | `postgres:17.6-alpine`; Django database | Healthy, migrations applied, PostgreSQL tests passed. |
| `keycloak-postgres` | `postgres:17.6-alpine`; Keycloak-only database | Healthy; authenticated connection returned `keycloak:keycloak`. |
| `redis` | `redis:7.4.7-alpine`; cache/broker/results | Healthy and Django readiness ping passed. |
| `keycloak` | `26.8.2`, pinned digest in Compose/example | Healthy; realm discovery and management readiness HTTP 200. |
| `celery-worker` | Same local application image | Healthy worker control ping. No provisioning tasks implemented. |
| `celery-beat` | Optional `scheduler` profile | Started successfully and healthy in the final rebuilt stack. No schedules required yet. |
| `nginx` | `nginx:1.29.2-alpine` | Healthy; proxy health/discovery checks and `nginx -t` passed. |

The base Compose file publishes only Nginx (`127.0.0.1:8080`). The automatic development override also publishes Django PostgreSQL (`127.0.0.1:5432`) and Redis (`127.0.0.1:6379`) for host development; these bindings were observed in the final run. Web, Keycloak and its database have no host-published ports. Production uses explicitly selected base/production files without the development override. Django and Keycloak database services have separate private networks. The rebuilt application image runs as non-root user `iam` (UID/GID 999).

## Commands executed and actual results

Commands below identify the checks without exposing local secret values. Environment values for production validation were injected locally; placeholder TLS paths validate configuration only, not certificates or deployment.

| Command / check | Actual result |
|---|---|
| `uv sync --locked --python 3.12 --group dev`; `uv lock --check` | Passed; lock resolves 82 packages, locked installation checked 79 packages. |
| `python scripts/init-dev-env.py` (project interpreter) | Created ignored mode-0600 random local secrets without overwriting existing credentials. |
| `docker compose config --quiet` | Passed. |
| `docker compose -f docker-compose.yml -f docker-compose.production.yml config --quiet` with validation inputs | Passed; production runtime not launched. |
| `KEYCLOAK_IMAGE=<pinned-version-and-digest> docker compose --profile scheduler up --build --detach --wait --wait-timeout 180` | Fresh build succeeded; all eight services, including Celery Beat, became healthy. Used the Keycloak 26.8.2 digest recorded in Compose. |
| `sh scripts/import-dev-realm.sh` | Supported offline realm import/restart succeeded on the earlier local validation run. |
| `docker compose exec -T web python manage.py check` | No issues. |
| `docker compose exec -T web python manage.py makemigrations --check --dry-run` | No changes detected. |
| `docker compose exec -T web python manage.py migrate --check` | Passed; no unapplied migrations. |
| `docker compose exec -T web python manage.py showmigrations users organizations integrations` | All seven listed IAM migrations applied. |
| `docker compose exec -T web env DJANGO_ENV=testing DJANGO_SETTINGS_MODULE=enterprise_iam.settings_testing python -m pytest -q` | Final rebuilt application: **24 passed in 0.82s**, exit 0. Includes model/tenant-integrity, health, logging, errors, API schema, environment and credential-initializer coverage. |
| `DJANGO_ENV=testing uv run --locked python -m pytest -q` | Current host source: **24 passed in 0.69s**, exit 0 after the typing/formatting fixes. |
| `DJANGO_ENV=testing uv run --python 3.12 python -m pytest -q tests/test_errors.py tests/test_core.py tests/test_settings.py` | 11 passed after fixing real-view exception handling. |
| `uv run --locked ruff check apps enterprise_iam tests scripts` | Passed. |
| `uv run --locked ruff format --check apps enterprise_iam tests scripts` | Passed: 57 files already formatted after fixing one trailing blank line. |
| `DJANGO_ENV=testing uv run --locked mypy apps enterprise_iam` | Passed: no issues in 50 source files with the Django plugin enabled. Mypy is not strict and ignores missing third-party stubs. |
| `python manage.py check --deploy` under production environment/settings | No issues (0 silenced). Does not verify a real TLS deployment. |
| `uv run --python 3.12 pip-audit --local` | No known vulnerabilities found. Covers installed Python packages, not container OS/Java dependencies. |
| `docker compose exec -T web python manage.py spectacular --validate --fail-on-warn` | Passed; OpenAPI 3.0.3, empty resource inventory. |
| `docker compose exec -T nginx nginx -t` | Syntax test passed for local Nginx configuration. |
| `curl --fail` on `/health/live` and `/health/ready` | HTTP success; ready reports database/Redis `true`. |
| Realm discovery via `/auth/realms/enterprise/.well-known/openid-configuration` | Issuer and authorization endpoint match `http://localhost:8080/auth/realms/enterprise`. No login was attempted. |
| Keycloak management `/auth/health/ready` via internal socket | HTTP 200 OK. |
| `psql` authenticated connection/schema checks on each database service | Django tables observed; Keycloak database connection identity confirmed. |
| `docker compose ps --all` | All eight services healthy after the fresh build; development Nginx/PostgreSQL/Redis host bindings are loopback-only. |
| `git status --short` | Exit 128: not a Git repository. |

## Regression failures and fixes

- Nested choice references initially prevented model import; corrected check-constraint constants and reran Django checks.
- New constraints reject duplicates, invalid statuses and cross-tenant provider/application bulk writes. The original case-sensitive app key was strengthened to a database `Lower(slug)` tenant-unique constraint.
- Routed error reproduction initially failed (`text/html` instead of safe JSON): Django transforms view exceptions before the middleware's outer catch. Added its `process_exception` hook and reran the same regression successfully without weakening assertions.
- Corrected the pytest settings-module path, redaction ordering and new-file formatting. A smoke-command typo used unavailable host `python`; reran with `python3` successfully.
- An attempted test bind mount hid the container interpreter; used the project interpreter for the reproduction instead. An earlier latest-source rebuild hit its 300-second timeout during dependency downloads; the closing fresh build and 24-test container run subsequently completed successfully.
- Reassessment reproduced 33 Mypy errors with installed Django stubs but no Django plugin. Enabling the plugin resolved model-field/FK inference; explicit correlated-request typing and a nullable-relation guard resolved the remaining findings. No type-error suppression or weaker test assertions were added. The final lint, format, Mypy and full test runs pass.

## Security findings and limitations

| Severity / state | Finding and remaining action |
|---|---|
| High — production release blocker | No integrated Keycloak login, tenant API authorization, external identity mapping, full RBAC or immutable IAM audit store. These are future phases, not Phase 1 completion claims. Do not expose an IAM product as production-ready. |
| High — production release blocker | No production secret-manager deployment, actual TLS rollout, backup/restore test, monitoring, image scan/SBOM, network security review or least-privilege production database-role separation. |
| Medium — production hardening pending | The production template injects secrets through environment variables; Redis also receives its password in command/health-check arguments. Protected secret-file/manager injection and consistent container hardening need review before production deployment. Most infrastructure images are version-tagged rather than digest-pinned; image scanning remains pending. |
| Medium — development only | Local HTTP, Keycloak development mode, bootstrap admin and database owner credentials are suitable only for loopback development. Production overlay removes dev bootstrap/import and uses `start`; runtime deployment remains unvalidated. |
| Medium — pending broader validation | Regex log redaction is defense in depth, not permission to log payloads. Complete token/assertion/key redaction, request/access-log policy and protocol security tests must precede protocol enablement. |
| Informational | Deprecated Keycloak identity-brokering feature warning requires release-time review. Unused Twitter broker is disabled. Local readiness health returns no secrets or exception strings. |

No penetration test, ASVS certification, provider login, throughput/capacity benchmark or production assessment was performed. The current model validation rejects common secret-bearing configuration keys, but a production provider API must use schema allowlists/secret references; it must not accept arbitrary configuration JSON or permit bulk writes from untrusted callers. SQLite is not a supported migration/test target for the PostgreSQL composite foreign key.

## Completion status

Phase 1 foundation is implemented and its local validation is complete: fresh build, all eight services healthy, 24 tests passing on the host and rebuilt container, locked dependency installation, lint/format, Django-aware static analysis, migrations, schema, deployment checks and Python dependency audit passed. Production TLS/runtime, container scans and later-phase features are not claimed complete. No Phase 2 work was started.