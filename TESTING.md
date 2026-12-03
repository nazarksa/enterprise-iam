# Testing and acceptance strategy

**Status:** `pytest-django` tests and migrations cover the Phase 1 foundation and Phase 2 administrative workflows/security. Tests use an isolated PostgreSQL test database; mail/cache are in-memory. No SAML/OIDC/SCIM protocol or browser/Keycloak end-to-end authentication test exists yet. Current commands/results are in [PHASE_2_REPORT.md](PHASE_2_REPORT.md).

## Test environments

- Unit tests use pinned pytest/pytest-django with deterministic fixtures; database-backed tests run in PostgreSQL.
- API integration tests use an isolated PostgreSQL database, not developer or production data. SQLite is not a substitute for PostgreSQL semantics, constraints or RLS tests.
- Keycloak protocol/integration tests use a dedicated pinned test Keycloak instance and its own isolated database. Do not share production realms, clients, users, signing keys or credentials.
- SAML tests use generated ephemeral test certificates and signed real protocol messages. Never use production private keys or real assertions as fixtures.
- External enterprise IdP tests use provider sandbox credentials when available. If unavailable, implement a protocol-faithful mock/test provider and mark live provider validation pending.

## Required layers and gates

| Layer | Minimum evidence before feature completion |
|---|---|
| Unit | Serializers, domain/service policies, tenant context, identity mapping, retry classifier, idempotency and audit redaction; include boundary and failure cases. |
| API integration | Authenticated DRF requests against PostgreSQL, schema/contract validation, validation errors, field permissions, transactions and rate limits. |
| Keycloak integration | Real OIDC login and Admin REST calls against test Keycloak, least-privilege service client, error/retry/idempotency, session/logout, MFA policy and key rotation. |
| SAML protocol | Valid and tampered signed messages, issuer/audience/recipient/destination/correlation/time/replay checks, metadata/certificate rollover and XML hardening. |
| OIDC authentication | Real code flow, state/nonce/PKCE, token claims/signature/JWKS rotation, wrong issuer/audience, expiry, logout and error cases. |
| SCIM compliance | Discovery, schema/resource types, user/group CRUD/PATCH/filter/pagination/error semantics, deprovisioning and a conformance/real-client run. |
| Tenant isolation | At least two organizations, users and roles; cross-tenant read/write/delete/list/filter/export/background-job attempts all denied. |
| Authorization | Positive and negative role/action/object matrix; deny-by-default and administrator boundaries. |
| Security regression | Secret-leak sentinels, auth/session/CSRF/rate-limit checks, malformed input, replay, metadata SSRF controls, dependency and image scans. |
| End-to-end | Browser redirects through Keycloak, user and membership mapping, tenant-scoped API access, logout/session termination and provisioning lifecycle. |

## Multi-tenant test matrix

Create tenant A and B with distinct admins/users, one explicitly shared identity where policy permits, and tenant-owned app/config/group/resource records. For each API, SCIM resource, Keycloak sync action and Celery task, attempt access with A identity/credential to B object and vice versa. Cover list, detail, update, delete, bulk operations, nested IDs, filters, duplicate IDs, changed organization parameter, missing tenant context, inactive membership, disabled account and stale task payload. Verify no data leakage through counts, error text, audit, logs or metrics. Add concurrency tests for duplicate provisioning and race-condition membership revocation.

## Phase 1 execution evidence

Run the local test suite using:

```bash
docker compose exec -T web env DJANGO_ENV=testing \
  DJANGO_SETTINGS_MODULE=enterprise_iam.settings_testing python -m pytest -q
```

Phase 1 results and exact commands are recorded in [PHASE_1_REPORT.md](PHASE_1_REPORT.md). Its foundation tests are retained. Phase 2 adds `tests/test_phase2_api.py` and `tests/test_phase2_integrity.py` for registration/verification, invitations, lifecycle/session revocation, roles/grant ceilings, administrative endpoints, two-tenant isolation, bulk/direct-SQL integrity and immutable audit history. SMTP delivery and external protocol authentication remain unvalidated.

## Execution and completion policy

For a bug, add a reproducer that fails before the fix and passes after it. For protocol features, assert protocol properties and resulting authorization/data state, not merely HTTP status. Keep test keys and secrets ephemeral, use fixed clock/controlled time where appropriate, and ensure tests cannot contact production endpoints. Run formatting/lint, type/static analysis, migrations check, Django deployment checks, targeted tests and the broader suite at relevant milestones. Record exact commands, tool versions, exit status, environment and artifacts in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md). Do not mark requirements complete on unexecuted tests or mocks alone.