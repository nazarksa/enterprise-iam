# Implementation status and evidence tracker

**Updated:** 2026-12-04. Phase 1 foundation is retained; Phase 2 organization/user/RBAC APIs and integrity fixes are implemented. Current validation, completion boundaries and remaining limitations are recorded in [PHASE_2_REPORT.md](PHASE_2_REPORT.md). Phase 3 and production readiness are not claimed. Historical Phase 1 evidence remains in [PHASE_1_REPORT.md](PHASE_1_REPORT.md).

## Repository evidence

- Initial inventory included all supplied root documents, project Python files, settings/routes/entry points, dependencies, lockfile and empty templates directory. It was an unmodified Django scaffold with SQLite, a hardcoded insecure development key and no IAM apps, models, migrations, tests or deployment artifacts.
- Runtime now requires Python 3.12+; the validated host runtime is Python 3.12.13. Django 6.1.4, DRF 3.18.3 and psycopg 3.3.9 are locked. Authlib and SAML libraries remain intentionally absent because those integrations are not Phase 1 scope.
- Initial migrations define custom UUID user, organizations/memberships, applications and identity providers. PostgreSQL enforces tenant-local uniqueness/status constraints and a composite same-tenant application/provider FK.
- Local Compose services were started and checked: Django/Gunicorn, Django PostgreSQL, separate Keycloak PostgreSQL, Redis, Keycloak 26.8.2, Celery worker and Nginx. Keycloak realm `enterprise` was imported/reimported; no Django protocol client or login flow exists.
- `pytest-django` suite, Ruff, Mypy, Django checks, migration drift and `pip-audit` were run; exact command/results and limitations are in [PHASE_1_REPORT.md](PHASE_1_REPORT.md). Production overlay was configuration-validated only.
- Historical Phase 1 reassessment passed 24 tests without adding IAM features or migrations. Current Phase 2 validation passes **88 tests and 50 subtests** on the host and rebuilt container; all eight local services are healthy. Ruff/Mypy, schema/drift checks, locked installation and Python dependency audit pass. Three additive remediation migrations are applied. See the Phase 2 report; production was not deployed or validated.
- This directory is not a Git repository; `git status` could not be used to inventory or report changes.

## Requirement tracker

| ID | Requirement | Status | Evidence / remaining work |
|---|---|---|---|
| P-01 | Central authentication through Keycloak | Not implemented | Local Keycloak is healthy with an empty development realm; no Django client, callback or login flow. |
| P-02 | SAML 2.0 federation / Keycloak IdP | Not implemented | Keycloak responsibilities documented in [KEYCLOAK_SETUP.md](KEYCLOAK_SETUP.md); test with isolated realm/provider. |
| P-03 | OIDC and OAuth 2.0 | Not implemented | Client design in [OIDC_INTEGRATION.md](OIDC_INTEGRATION.md); Keycloak owns provider and token issuance. |
| P-04 | SCIM 2.0 provisioning | Not implemented | SP design in [SCIM_INTEGRATION.md](SCIM_INTEGRATION.md); implement RFC behavior and test real protocol. |
| P-05 | Multi-tenant organizations | Implemented for Phase 2 | Organization/profile/domain/policy/membership/invitation APIs, server-side resolver and tenant isolation tests; see Phase 2 report. |
| P-06 | Users, groups, roles and permissions | Partial | User lifecycle and centralized organization/application-scoped RBAC implemented; groups and external identity linking remain deferred. |
| P-07 | Enterprise IdP integrations | Partial | Initial tenant-owned `IdentityProvider` configuration/status model exists; no Keycloak adapter, secret manager or provider integration. |
| P-08 | MFA and session management | Partial | Local session age/version/lifecycle checks implemented; MFA activation rejected until trusted Keycloak integration; global protocol logout pending. |
| P-09 | Enterprise administration | Partial | Phase 2 authorized administrative APIs and existing Django operator admin; portal and Keycloak management remain deferred. |
| P-10 | Security/audit logging | Partial | Structured redacted logs plus database-guarded audit history; protected external export, retention automation and protocol events remain deferred. |
| P-11 | Production deployment/monitoring | Partial | Local Compose health-tested and hardened production overlay parses; no production deployment, metrics, tracing or recovery evidence. |
| A-01 | Modular monolith and module separation | Partial | Core and Phase 2 business apps/services are implemented; protocol and provisioning packages remain boundaries only. |
| A-02 | Clear Django/Keycloak interfaces | Partial | Boundaries documented; no Admin REST adapter or protocol services implemented. |
| A-03 | Tenant owner, validation, status and audit for every external IdP | Partial | Tenant-scoped audited configuration-record APIs with nested secret rejection; no remote protocol validation, activation or synchronization. |
| A-04 | Shared realm vs dedicated realm evaluation | Documented | Decision and trade-offs in [ARCHITECTURE.md](ARCHITECTURE.md); verify on selected release; dedicated realm remains an isolation-tier option. |
| A-05 | Separate Django and Keycloak databases | Implemented and locally tested | Compose provisions separate PostgreSQL services, credentials, networks and volumes; live local services passed health checks. |
| E-01 | Type hints | Partial | Foundation methods are typed and Mypy passes on source files; later services/adapters remain open. |
| E-02 | Serializers and service layers | Implemented for Phase 2 | Administrative serializers and transactional organization/user/RBAC services with safe errors and OpenAPI. |
| E-03 | Transactional provisioning | Documented; not implemented | Outbox/transaction design documented; no models/workers. |
| E-04 | Idempotency | Documented; not implemented | Key and retry semantics specified; no executable behavior/tests. |
| E-05 | Bounded retry mechanisms | Partial | Celery is configured with JSON serialization and late acknowledgement; no retrying integration tasks exist. |
| E-06 | Structured logging | Implemented for foundation | JSON logs include request IDs and omit exception messages; no tenant audit stream or production log sink. |
| E-07 | Never log credentials, tokens, private keys or full assertions | Partial | Redaction filter and sentinel tests cover common message patterns; no complete protocol/audit/log-sink verification exists. |
| E-08 | Secrets manager | Partial | Environment and secret-file injection supported; local secrets are generated into ignored mode-0600 `.env`; no production manager integration. |
| E-09 | Production HTTPS | Partial | TLS-capable Nginx and secure production Django settings exist; no real certificate or live HTTPS validation. |
| E-10 | External input validation | Partial | Administrative serializers, scoped lookups, recursive configuration validation and database constraints; protocol input validation remains future work. |
| E-11 | Tenant authorization on relevant endpoints | Implemented for Phase 2 | Tenant resolver, centralized permissions, transactional mutation checks and cross-tenant API/service regressions; no claim for future protocol endpoints. |
| E-12 | Rate limiting | Partial | DRF anonymous/user throttles configured over Redis-backed shared cache; no tenant-specific limits or load test. |
| E-13 | Secure sessions | Partial | CSRF-protected local session flow, tenant session age and account session-version invalidation tested; no Keycloak/global logout integration. |
| E-14 | Certificate/key rotation | Not implemented | Procedures/test gates documented; no key inventory or rotation evidence. |
| E-15 | Database constraints and indexes | Implemented for current models | Additive PostgreSQL migrations, uniqueness/checks, reference-side assignment/grant integrity and audit mutation guards; see Phase 2 report. |
| E-16 | Pinned and vulnerability-scanned dependencies | Partial | `uv.lock` pins resolved packages and `pip-audit` reports no known Python dependency vulnerabilities; image scan/SBOM/support review remain open. |
| E-17 | OWASP ASVS/API guidance | Documented; not assessed | Security baseline in [SECURITY.md](SECURITY.md); select version, map controls and perform independent review. |
| T-01 | Unit tests | Implemented | Foundation and Phase 2 service/model tests; current command/results in [PHASE_2_REPORT.md](PHASE_2_REPORT.md). |
| T-02 | API integration tests | Implemented for Phase 2 | Local-session administrative workflows, schema, error and authorization tests; real SMTP/provider validation pending. |
| T-03 | Keycloak integration tests | Partial | Local version, realm import, startup/health and discovery checked; no Django Admin REST client or login integration test. |
| T-04 | SAML protocol tests | Not implemented | No SAML adapter/messages/test keys. |
| T-05 | OIDC authentication tests | Not implemented | No OIDC client or Keycloak test realm. |
| T-06 | SCIM compliance tests | Not implemented | No SCIM routes or conformance evidence. |
| T-07 | Multi-tenant isolation tests | Implemented for Phase 2 | Two-tenant administrative read/write denial, shared-user lifecycle and bulk/SQL reference integrity. |
| T-08 | Authorization tests | Implemented for Phase 2 | RBAC grant ceilings, tenant/application scope, last-owner safeguards and unauthorized API access. |
| T-09 | Security regression tests | Partial | Secret/error/log redaction, production fail-closed, invalid DB values and cross-tenant constraints are tested; no penetration/dynamic analysis. |
| T-10 | End-to-end authentication tests | Not implemented | No end-to-end harness or deployed flow. |
| D-01 | README | Implemented | Documents Phase 1 scope, local startup, tests and limitations. |
| D-02 | ARCHITECTURE | Implemented | Documents realm decision, boundaries and current versus future capabilities. |
| D-03 | SECURITY | Implemented | Records implemented foundation controls and unverified/protocol gaps; no compliance claim. |
| D-04 | DATABASE_DESIGN | Implemented | Documents current schema, constraints and deferred persistence. |
| D-05 | API_DOCUMENTATION | Implemented | Actual Phase 2 endpoint/method/authentication inventory, examples and integer assignment IDs; protocol routes deferred. |
| D-06 | KEYCLOAK_SETUP | Implemented | Pins local version/digest and records actual realm/import/deployment boundaries. |
| D-07 | SAML_INTEGRATION | Documented | Candidate evaluation and protocol security design; no SAML runtime code. |
| D-08 | OIDC_INTEGRATION | Documented | Client design; Authlib not installed and no OIDC login. |
| D-09 | SCIM_INTEGRATION | Documented | Service-provider design; no SCIM endpoint or provisioning implementation. |
| D-10 | DEPLOYMENT | Implemented | Describes validated development stack and unlaunched production overlay. |
| D-11 | TESTING | Implemented | Strategy and Phase 1 execution evidence documented; later protocol gates remain open. |
| D-12 | IMPLEMENTATION_STATUS | Implemented | This tracker records requirement-by-requirement evidence and blockers. |
| D-13 | CHANGELOG | Implemented | Records the architecture and Phase 1 foundation changes. |

## SAML library security evaluation status

`python3-saml` is the preferred initial SP candidate because its documented focus is SAML SP/browser SSO and its upstream explicitly requires strict mode in production. PySAML2 is a viable alternative but offers broader SP/IdP functionality and its security advisories provide historical examples of signature-validation failure modes. **Neither choice is approved for deployment:** exact version/release status, current advisories, support/compatibility, native XML dependencies, source configuration and test results must be reviewed before dependency addition. Details and sources: [SAML_INTEGRATION.md](SAML_INTEGRATION.md).

## Blockers and next gates

1. Stop after the authorized Phase 2 fixes and validation; do not begin SAML/OIDC/SCIM or enterprise integrations without corresponding phase authorization.
2. The unused Twitter broker is disabled. Review remaining deprecated-feature warnings and revalidate the pinned Keycloak release before deployment; the local realm intentionally has no Organizations, clients or users.
3. No real enterprise IdP credentials, production secret manager, production TLS certificates, image scan/SBOM, monitoring/backup platform or production deployment are available or verified.
4. The Python dependency scan reported no known vulnerabilities on the validation date; pin support policy and continuously scan Python/container dependencies.
5. Before external authentication, choose and review a SAML library release; run signed protocol tests and test the shared-realm/Organizations design against the pinned Keycloak release.

## Phase 1 completion evidence

- Required documentation files created and cross-linked.
- Realm isolation trade-offs and default documented.
- SAML SP candidates and conditional selection/security gates documented from upstream project documentation/advisory material.
- Existing Phase 1 application code, migrations, infrastructure and tests were retained. Final rebuild and full-suite validation are complete; the reassessment fixed typing configuration/annotations and one formatting issue only. Commands, results and production/later-phase limitations are recorded in [PHASE_1_REPORT.md](PHASE_1_REPORT.md); this is not a production-readiness claim.