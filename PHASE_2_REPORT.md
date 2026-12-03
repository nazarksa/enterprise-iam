# Phase 2 validation and remediation report

**Validation date:** 2026-12-04. **Scope:** repair the reported Phase 2 defects on the existing implementation; preserve Phase 1 and do not start Phase 3.

**Result:** the reported functional, migration, typing/formatting and integrity failures are resolved. Local-session Phase 2 functional/authorization gates pass: **88 tests and 50 subtests on both the host and rebuilt Docker application**. All eight local services are healthy. This is not a production-readiness declaration or evidence of Keycloak authentication/live email delivery.

## Reported defects and resolutions

| Defect | Resolution | Evidence |
|---|---|---|
| Role-assignment revocation returns 404 | Tenant and platform routes use integer assignment IDs, matching `RoleAssignment`'s existing primary key; view annotations agree. | Custom-role grant/revoke workflow, platform authorized/forbidden/repeated revocation and foreign-tenant revocation tests pass. |
| Email-verification requests return 500 | Add the missing challenge fields and nullable organization migration; retain the distinct email-only versus organization-registration purposes. | Verification returns 202, delivery callback runs, intended email is bound and a valid token succeeds without joining a tenant. Reissue/replay and changed-email tests pass. |
| Verification schema drift | Add `users.0004_emailverificationchallenge_email_and_more`. | No migration drift; applied locally; test upgrades a pre-migration challenge, preserves its row and requires email-bound reissue. |
| Lint, format and nine typing errors | Correct collection/field annotations and nullable relation narrowing, align ID types, format affected code, and give OpenAPI scope enums stable names. | Ruff lint/format and Django-aware Mypy pass; strict schema validation has no warnings. |
| Reference-side assignment bypass | Add reference-aware composite foreign keys, role shape/scope checks and compatible role-permission guards, including referenced-row changes. | Integrity suite reproduced 30 failures before hardening; final bulk/SQL and two-connection race tests pass. |
| Audit bulk/SQL mutation bypass | Add PostgreSQL guards rejecting UPDATE, DELETE and TRUNCATE, beyond model save/delete restrictions. | QuerySet/bulk/raw SQL mutation and truncation regressions pass; privileged-owner limits below apply. |
| Missing Phase 2 report | Add this report and update API, architecture, schema, security, testing and requirements documentation. | Actual commands/results below; full endpoint inventory in [API_DOCUMENTATION.md](API_DOCUMENTATION.md). |

## Existing Phase 2 features retained and validated

| Requirement area | Implementation / test evidence |
|---|---|
| Organization management | Registration/owner creation; profile, domains, lifecycle, settings and authentication-policy APIs; server-side tenant resolution and tenant-scoped nested lookups. |
| Memberships/invitations | Multiple organizations per user; independent membership status/role/permissions; last-owner protection; expiring hashed invitations, current-inviter authority, verified matching identity, revocation and replay denial. |
| User lifecycle | Policy-controlled registration, email verification, profile/directory/search/filter/pagination, platform-only global suspension/deactivation/reactivation, session invalidation and tenant-filtered lifecycle history. |
| Identity safety | Email is non-unique contact data, not an external identity key; duplicate/ambiguous invitations fail closed. No automatic external identity linking is implemented. |
| RBAC | Nine required built-in role templates plus an application operator; centralized permission/DRF checks, additive grants without implicit inheritance, tenant custom roles, application scope, and grant ceilings preventing escalation. |
| Administrative APIs | DRF serializers, transactional services, authorization, consistent safe errors, bounded pagination and OpenAPI. Provider APIs manage non-secret records only, not operational federation. |

`tests/test_phase2_api.py` covers these workflows and unauthorized/cross-tenant attempts. `tests/test_phase2_integrity.py` covers direct/bulk writes, reference changes, scope changes, corrupt-data migration refusal, backfill/reapply, audit immutability and 14 committed two-connection races. `tests/test_phase2_verification_migration.py` covers a legacy challenge upgrade. Existing foundation/security tests remain enabled.

## Architecture and database changes

- Reuse the modular monolith, custom global UUID user, PostgreSQL and Django session/CSRF stack. Tenant context is authorized, not trusted from a frontend ID/header. Mutations lock the organization and recheck permissions inside the transaction.
- Global account lifecycle and organization membership lifecycle are separate. A tenant administrator cannot disable an account shared with another tenant. Global lifecycle changes invalidate existing local sessions.
- Registration challenges and email-only challenges have different purposes; successful email-only verification never creates membership. Invitation/token secrets are delivered via email, never returned as API fields or stored in plaintext.
- No changes to Keycloak's internal database, no protocol cryptography, no new dependencies and no replacement of existing model IDs.

### Schema inventory

Phase 2 extends `iam_user` and organization/membership records, and adds domain, authentication policy, invitation, email-verification, permission, role, role-permission, role-assignment and audit-event persistence. The current schema is described in [DATABASE_DESIGN.md](DATABASE_DESIGN.md).

This remediation uses three **additive** migrations; previously applied migrations are unchanged:

1. `users.0004_emailverificationchallenge_email_and_more`: exact email, optional invitation and purpose, nullable organization; existing rows are retained. Empty legacy email bindings are not auto-trusted.
2. `authorization.0004_reference_integrity`: relationship/reference integrity, scope/shape constraints and grant compatibility, including reference-side and concurrent writes.
3. `audit.0002_append_only_storage`: database mutation/truncation guards for audit events.

The integrity migration refuses pre-existing invalid relationships rather than silently deleting or legitimizing them. It must be applied with migration-role privileges after an authorized backup/review. Applied migration state was confirmed in the local development database; no pending migrations remain there.

## Implemented API surface

All resource routes use `/api/v1/` and trailing slashes. Tenant resource IDs are UUIDs; assignment IDs are integers. See [API_DOCUMENTATION.md](API_DOCUMENTATION.md) for every path, method, permission and request examples, and authenticated `/api/schema/` for schemas.

| Route family | Operations |
|---|---|
| `auth/session/` | CSRF token, explicitly enabled local login, logout. |
| `organizations/`, `organizations/{org}/`, `.../lifecycle/` | List/register, read/update profile, deactivate. |
| `organizations/{org}/domains/`, `.../domains/{id}/` | List/create, update/delete domains. |
| `organizations/{org}/settings/`, `.../authentication-policy/` | Read/update settings and supported policy fields. |
| `organizations/{org}/members/`, `.../members/{id}/` | Search/filter/list, read/update membership. |
| `organizations/{org}/invitations/`, `.../invitations/{id}/`, `invitations/accept/` | List/invite, inspect/revoke, accept. |
| `users/register/`, `users/verify-email/`, `users/me/`, `users/me/request-email-verification/` | Register/verify, own profile, verification reissue. |
| `organizations/{org}/users/`, `.../users/{id}/`, `.../users/{id}/history/` | Directory/filter/search/pagination, details and tenant history. |
| `organizations/{org}/roles/`, `.../roles/{id}/`, `.../permissions/` | List/create/read/update/delete authorized roles; permission catalogue. |
| `organizations/{org}/role-assignments/`, `.../role-assignments/{integer}/` | List/grant/revoke scoped assignments. |
| `organizations/{org}/identity-providers/`, `.../identity-providers/{id}/` | List/create/read/update/soft-deactivate draft configuration records. |
| `organizations/{org}/audit-events/` | Read-only tenant audit history. |
| `platform/organizations/{org}/lifecycle/` | Authorized global organization recovery/lifecycle. |
| `platform/users/{id}/lifecycle/`, `.../history/`, `.../roles/`, `platform/role-assignments/{integer}/` | Authorized account lifecycle/history and restricted platform role grant/revoke. |

## Commands executed and actual results

Commands were run from the project root using the existing locked environment. Host tests use `DJANGO_ENV=testing`; container tests explicitly select `enterprise_iam.settings_testing`. Both use isolated PostgreSQL test databases, not live tenant data.

| Command | Actual result |
|---|---|
| `uv sync --locked --group dev` | Resolved 82 packages, checked 79; successful locked installation. |
| `uv run --locked python manage.py makemigrations users --noinput` with testing settings | Generated the missing users migration. |
| `uv run --locked ruff check apps enterprise_iam tests scripts` | Passed. |
| `uv run --locked ruff format --check apps enterprise_iam tests scripts` | 75 files already formatted; migration files retain the project's generated-format exclusion. |
| `DJANGO_ENV=testing uv run --locked mypy --cache-dir=/dev/null apps enterprise_iam` | No issues in 64 source files. |
| `DJANGO_ENV=testing uv run --locked python manage.py check` | No issues. |
| `DJANGO_ENV=testing uv run --locked python manage.py makemigrations --check --dry-run --noinput` | No changes detected. |
| `DJANGO_ENV=testing uv run --locked python manage.py spectacular --validate --fail-on-warn` | Passed with no errors/warnings; output discarded via `/dev/null`. |
| `DJANGO_ENV=testing uv run --locked pytest -q -p no:cacheprovider --tb=short` | **88 passed, 50 subtests passed**, 23.61 seconds. |
| `uv run --locked pip-audit --local` | No known Python dependency vulnerabilities found. Not a container or penetration-test claim. |
| `docker compose --profile scheduler config --quiet` | Passed. |
| `docker compose --profile scheduler up --build --detach --wait` | Build/start successful; all eight services healthy. |
| `docker compose exec -T web env DJANGO_ENV=testing DJANGO_SETTINGS_MODULE=enterprise_iam.settings_testing python -m pytest -q -p no:cacheprovider --tb=short` | **88 passed, 50 subtests passed**, 6.20 seconds. |
| `docker compose exec -T web python manage.py migrate --check` and `... showmigrations users authorization audit` | No pending migrations; users 0004, authorization 0004 and audit 0002 applied. |
| `curl --fail --silent --show-error http://localhost:8080/health/live` and `/health/ready` | HTTP success; liveness `ok`, readiness database/Redis both true. |
| `docker compose ps` | Web, worker, optional beat, Django PostgreSQL, Keycloak PostgreSQL, Redis, Keycloak and Nginx all healthy. |

Earlier failing gates were not skipped: verification/revocation reproductions, integrity regressions, remaining Mypy errors, formatting differences and the OpenAPI enum collision were corrected before final validation. No tests were removed, disabled or weakened.

## Key files created or updated

- New files: the three migrations above, `tests/test_phase2_integrity.py`, `tests/test_phase2_verification_migration.py`, and `PHASE_2_REPORT.md`.
- Functional/typing fixes: administration routes/views/serializers/services, authorization models/services, users services and `enterprise_iam/settings.py`; functional regressions in `tests/test_phase2_api.py`.
- Formatting-only cleanup: `apps/audit/services.py`, `tests/test_api_docs.py` and affected existing Phase 2 sources/tests.
- Documentation: `README.md`, `ARCHITECTURE.md`, `DATABASE_DESIGN.md`, `API_DOCUMENTATION.md`, `SECURITY.md`, `TESTING.md`, `IMPLEMENTATION_STATUS.md`, `CHANGELOG.md`.

## Security findings and operational limitations

- **Resolved:** reference-side tenant/scope bypasses and bulk/SQL audit mutation bypasses under ordinary DML. Models/services remain defense in depth; database guards enforce the invariants for bypass writes too.
- **Privileged database access:** table owners/superusers can disable/drop guards. The local development role owns its tables; it is not an immutable external audit trust boundary. Production must separate migration/runtime roles and use protected external audit export. No production role rollout or tamper-proof/compliance claim is made.
- **Retention/deletion:** audit guards intentionally block ordinary `flush`, UPDATE/DELETE/TRUNCATE, and ORM actor/organization hard-deletion rewrites. Use soft lifecycle operations. Retention/erasure requires a separately approved privileged maintenance/restore procedure; no application bypass switch or automated purge was added.
- **Legacy challenges:** old unbound tokens fail closed. Active users can request a new email verification; pending registrants can repeat the eligible registration flow. Migration never auto-verifies an email or links identities.
- **Email:** callback delivery is tested in memory only. SMTP credentials/provider acceptance, durable delivery/retry and interruption recovery are pending. A post-commit delivery failure cannot roll back committed registration; do not claim production delivery guarantees.
- **Authentication/policy:** local session login is development-oriented and disabled by default in production. Keycloak/OIDC/SAML login, external identity linking and trusted MFA assertions are not implemented. MFA enablement is rejected; domain configuration is not DNS verification or authorization by itself.
- **Production:** HTTPS deployment, secrets-manager/runtime-role rollout, external audit retention, container scans, load testing and disaster recovery acceptance remain pending. A healthy local Keycloak is not a tested authentication integration.

## Completion decision

The explicitly requested Phase 2 remediation is implemented and locally validated; critical tenant-authorization/integrity regression gates pass. Existing Phase 2 business workflows pass in the supported local-session test environment. Production/external-authentication and live-mail validation are not complete. **Phase 3 was not started.**