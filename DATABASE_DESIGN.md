# Database design and current schema

**Status:** Phase 1 persistence is extended by Phase 2 organization policy/invitations, user verification/lifecycle, RBAC and audit tables. Migration/test evidence is in [PHASE_2_REPORT.md](PHASE_2_REPORT.md). External identities, groups, SCIM credentials and provisioning outbox remain future work. Keycloak uses its own PostgreSQL service and volume; Django never accesses Keycloak's internal tables.

## Current entities

| Model / table | Phase 1 fields and invariants |
|---|---|
| `users.User` / `iam_user` | Custom `AbstractUser` with UUID primary key; indexed but non-unique email. It retains Django's local password hash for the built-in admin scaffold; this is not a Keycloak identity or a provider password. No external identity link/login flow exists yet. |
| `organizations.Organization` | UUID, lowercase slug, name, status, timestamps; case-insensitive slug uniqueness and status check in PostgreSQL. |
| `organizations.OrganizationMembership` | UUID, organization/user FKs, independent status/role/permission-code JSON, joined/deactivated timestamps; unique `(organization, user)` and status/role checks. One user may have memberships in multiple organizations. |
| `integrations.Application` | UUID, organization FK, lowercase slug, name, protocol, status, external ID and timestamps; tenant-local case-insensitive slug uniqueness and status/protocol checks. |
| `integrations.IdentityProvider` | UUID, organization FK, optional application FK, type/status, non-secret JSON configuration, secret-manager reference, external ID, validation timestamp and timestamps. Name uniqueness is case-insensitive within the tenant. |

`Application` and `IdentityProvider` tenant ownership uses `PROTECT` for organization references. `IdentityProvider.clean()` validates same-tenant application links and rejects obvious secret-bearing configuration keys. A PostgreSQL composite foreign key on `(application_id, organization_id)` references `(id, organization_id)` in the application table, so `bulk_create` and direct SQL cannot link a provider to another tenant's application or move an already-linked application across tenants.

## Constraints, indexes and access patterns

- Organization slug and app/provider names use case-insensitive database uniqueness; membership uses unique `(organization_id, user_id)`. Status and protocol/role values have database checks.
- Tenant models use UUID primary keys and created/updated timestamps. Indexes cover organization/status and user/status membership access patterns.
- Email remains non-unique and is not an identity key or automatic linking signal. User identity linking by `(issuer, subject)` is not implemented.
- Tenant-owned organizations are protected from accidental cascading deletion. Phase 2 APIs enforce tenant-scoped querysets and centralized policy; database relationship checks remain defense in depth, not authorization.
- `IdentityProvider.configuration` is not a secret store; only non-secret settings belong there. `secret_reference` is an opaque reference field and no external secret manager is configured.

## Future data design

Before later migrations, define ExternalIdentity uniqueness for pairwise OIDC subjects, tenant groups, SCIM verifier storage, provisioning/idempotency outbox, privileged audit retention/export, and recovery. For external provisioning, write tenant changes and an outbox event in one Django transaction, then perform bounded idempotent Keycloak Admin REST calls after commit; a Django transaction cannot atomically commit to Keycloak.

## Phase 2 persistence

| Model / table | Fields and invariants |
|---|---|
| `users.User` / `iam_user` | Lifecycle status, verified-email flag/time, session version, created/updated timestamps; one global account with independent memberships. |
| `users.EmailVerificationChallenge` | UUID, user, optional organization/invitation, exact email, registration/email purpose, unique token digest, expiry/consumption timestamps; one unconsumed challenge per user. Legacy challenges without an email binding fail closed and must be reissued. |
| `organizations.Organization` | Description/contact email and non-secret organization settings extend the Phase 1 profile. |
| `organizations.OrganizationDomain` | Tenant-owned normalized IDNA domain and registration flag; case-insensitive tenant uniqueness; not proof of DNS ownership. |
| `organizations.AuthenticationPolicy` | One policy per organization; registration, verified-email, bounded session timeout and MFA flag (MFA enablement is rejected by API until integration). |
| `organizations.OrganizationInvitation` | UUID, tenant, intended email/role, hashed token, status/expiry, inviter/accepting identity and timestamps; token values are never returned by serializers. |
| `authorization.Permission`, `Role`, `RolePermission` | Permission catalogue, global system role templates or tenant-owned roles, explicit scope and additive grants; no tenant platform/wildcard grants. |
| `authorization.RoleAssignment` | Integer primary key; user, role, optional organization/membership/application, assigning actor/time; scope-specific uniqueness and tenant consistency. |
| `audit.AuditEvent` | UUID, actor/organization, event/resource IDs, timestamp, request correlation and non-secret metadata; read-only administrative history. |

Database integrity migrations enforce assignment and role-permission consistency on both relationship writes and referenced-row changes. See the security report for audit mutation protections, privileged-owner limitations and retention implications. New migrations are additive; previously applied migrations are retained unchanged.

## Tenant isolation and database roles

Current tests exercise both PostgreSQL integrity and tenant API/service authorization, including shared users, substituted resource IDs, grant escalation, suspension, invitation/token replay, and reference-side relationship changes. Consider PostgreSQL row-level security only after pooled-connection, worker-context, migration-role and bypass behavior are tested; the runtime role should not own tables or bypass RLS.

The historical Phase 1 reassessment applied seven IAM migrations and passed 24 tests without schema changes. Phase 2 uses additive migrations, including the three remediation migrations listed in its report; existing tables and development data are preserved.

## Separate Keycloak persistence

The local Compose environment runs a distinct PostgreSQL service/database, credential pair, network and persistent volume for Keycloak. Production should use independent credentials, backup/restore and preferably separate managed database instances. Use supported Keycloak Admin REST APIs/configuration import; never query or modify Keycloak tables directly. See [KEYCLOAK_SETUP.md](KEYCLOAK_SETUP.md).