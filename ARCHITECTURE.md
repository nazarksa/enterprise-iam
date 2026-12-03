# Architecture baseline

**Status:** Phase 1 foundation and Phase 2 local-session organization/user/RBAC APIs are implemented. Protocol authentication, provisioning and production capabilities remain pending. Current validation and limits are in [PHASE_2_REPORT.md](PHASE_2_REPORT.md); this is not a production-readiness assessment.

## System boundary

Use a modular monolith: one Django deployment, one Django-owned PostgreSQL database, and explicit modules with service interfaces. Keycloak owns IdP/auth-server protocol functions and token/assertion issuance and signing. Django may be an OIDC client (Authlib) and, when an application requires it, a SAML service provider (candidate library documented in [SAML_INTEGRATION.md](SAML_INTEGRATION.md)); protocol validation and any required SP request signing must be delegated to the vetted library, not custom cryptographic code. Django owns the SCIM 2.0 service provider and business lifecycle. It is not a SAML IdP, OIDC provider, token issuer, or custom cryptographic implementation.

Logical modules (initially Python packages/apps, not services):

| Module | Responsibility / boundary |
|---|---|
| `tenants`, `organizations` | Organization lifecycle, tenant context, membership and tenant-scoped administration. |
| `users` | Local application profile and immutable external identity link; no password mirror. |
| `authentication` | Login/callback orchestration and trusted identity-to-local-user mapping. |
| `keycloak` | Narrow Admin REST adapter, versioned DTO mapping, timeout and bounded retry policy. |
| `saml`, `oidc` | SP/client protocol adapters only; no custom signing, issuer, or token validation cryptography. |
| `scim` | SCIM schemas, authentication, validation, provisioning services and protocol responses. |
| `authorization` | Central tenant-scoped policy evaluation, roles and permission checks. |
| `mfa`, `sessions` | Keycloak MFA/session orchestration and application session lifecycle; Keycloak owns credentials and IdP sessions. |
| `audit`, `integrations` | Append-oriented audit records and tenant-owned external-provider/application configuration. |
| `administration` | DRF serializers/views that invoke authorized application services, never direct model/API shortcuts. |

The `apps/` packages for these boundaries are registered in Django. Phase 1 provides `core` infrastructure and initial persistence; Phase 2 implements business services in `organizations`, `users`, `authorization`, `audit` and `administration`, plus explicitly gated local session login in `authentication`. Protocol packages remain boundaries only. Do not infer a Keycloak/SAML/OIDC integration from an app package existing.

The runtime foundation has environment-specific settings, PostgreSQL, Redis-backed cache/Celery, structured redacted logs, request correlation, generic error responses, liveness/readiness checks, authenticated OpenAPI/Swagger, and a Docker Compose development environment. The local Keycloak 26.8.2 realm is an imported development realm with no Django client or login flow. See [PHASE_1_REPORT.md](PHASE_1_REPORT.md).

The Phase 1 reassessment retained these components and boundaries rather than replacing them; its historical result was 24 passing tests. Current Phase 2 evidence is recorded separately in the Phase 2 report. The automatic development Compose override publishes PostgreSQL and Redis on loopback for host development; the base and production configurations keep those ports internal. These checks do not validate production deployment or authentication protocols.

Phase 2 views/serializers translate validated requests to service operations. Mutations use transactions, organization-row locking, centralized permission/grant checks and audit events. Tenant views scope nested IDs and recheck policy after acquiring the tenant lock. Global account lifecycle is separate from membership lifecycle; disabling one membership does not disable a shared user. A user's session hash includes lifecycle/session version, so global suspension invalidates existing sessions across reactivation. Permission grants are additive with no implicit inheritance, and cannot exceed the actor's current scoped permissions. Persistence models do not call Keycloak; a future adapter must expose narrow operations rather than a generic privileged proxy. An outbox is not yet implemented.

Registration requires organization policy and an enabled domain, or a valid invitation. Email verification binds a hashed, expiring, single-use token to the exact email and purpose; accepting an invitation also checks the inviter's current authority. Matching email never automatically links an existing account or external identity. Domain management does not verify DNS ownership. MFA activation fails closed until a trusted protocol integration can attest it; no local substitute MFA implementation exists.

## Tenant and Keycloak realm decision

**Default recommendation: a shared Keycloak realm with Keycloak Organizations enabled, with Django as the authoritative enforcement point.** This fits a B2B service where users may explicitly hold memberships in multiple customer organizations and avoids copying clients, authentication flows, mappers, keys and federation configuration into every realm. Keycloak Organizations support organization membership and organization-scoped identity-provider association/claims; those features are useful identity context, not a substitute for application authorization. Django must bind each request to an authorized organization, resolve every object within that organization, and reject absent/ambiguous tenant context. Do not trust an organization claim alone to authorize a Django database object.

| Consideration | Shared realm + Organizations (chosen default) | Realm per tenant |
|---|---|---|
| Isolation | Logical membership/configuration separation; shared realm administrators, realm-level settings and failure domain. Django must enforce object and function isolation on every operation. | Stronger realm-level separation of users, clients, flows and realm configuration, but not physical isolation if realms share a Keycloak cluster/database. |
| Operations | One common client/flow baseline and fewer realm-level upgrades/configuration changes; organization-level inventory and policy still need careful automation. | More realms, configuration drift, migration, monitoring, provisioning, quotas and recovery runbooks; requires tested configuration-as-code. |
| User federation | A user can be explicitly associated with multiple organizations; organization-specific IdP associations can avoid duplicating some providers. Confirm exact IdP/user-link behavior for each chosen Keycloak release. | User stores and brokering are isolated by realm; shared users/federation usually require duplication or a separately designed identity-linking pattern. |
| Branding | Realm-wide login branding is straightforward; tenant-specific login branding/flow behavior must be validated and may require a separate realm or a carefully supported customization. | Per-realm themes and login policy provide clearer tenant-level customization at the cost of configuration duplication. |
| Scale | Lower configuration overhead, but more membership and authorization complexity and a larger shared blast radius. Load-test realm/user/organization volume and admin API usage. | More independently managed configuration boundaries; total realm count and shared cluster capacity remain operational constraints. |
| Recovery | A realm-wide incident or mistaken realm change can affect all tenants; recovery and tenant-specific restore procedures need explicit drills. | Per-realm configuration recovery may be more targeted, but data may still share the same database/cluster; restore isolation is not guaranteed by realm count alone. |

Provide a **dedicated-realm/cell option** only for tenants whose contractual, regulatory, branding, federation, or blast-radius requirements justify it. Treat it as a different deployment/isolation tier, not as the default or as physical isolation. Re-evaluate the decision if Keycloak Organizations maturity/feature support, cross-organization identity behavior, tenant-level login branding, or customer-specific administrator privileges fail acceptance testing for the pinned Keycloak release. Never expose Keycloak Admin REST credentials or direct console access to a tenant administrator.

## Identity and authorization flow

1. The browser is redirected to Keycloak for authentication. Use OIDC authorization code flow for the normal web login; use SAML SP only for a documented application/provider requirement.
2. The callback validates protocol state and token/assertion constraints, then identifies the subject by trusted issuer plus subject identifier (not email). A SAML identity key includes issuer and the configured NameID semantics.
3. Django resolves an existing identity link and an explicit active organization membership. Email, upstream group names, client-provided tenant IDs, or a token organization claim do not create membership or roles implicitly.
4. For each business operation Django checks the subject's active membership, function permission, and tenant ownership of the referenced object. Tenant context is selected from authorized memberships, not accepted as authorization from a request parameter.
5. Administrative provisioning crosses a service interface to Keycloak's supported Admin REST API. Never read or modify Keycloak internal database tables.

## External connections and source of truth

An external IdP/application connection is a Django-owned, tenant-owned record. Phase 2 exposes non-secret `IdentityProvider` record management with audit events: creation/edits remain draft, deletion deactivates, secret-like nested configuration is rejected and no remote metadata is fetched. These records are not operational SSO connections or evidence of protocol validation. A secrets manager, Keycloak adapter and synchronization remain pending. Keycloak will be the runtime authority for authentication/brokering configuration; no API may claim synchronization before Keycloak confirms it. Secrets/private keys belong in a secrets manager, not records or audit payloads.

## Persistence, transactions and delivery

Use the Django PostgreSQL database for application state and a **separate database** for Keycloak. Prefer separate production instances/credentials and network policies as well. A Django transaction cannot atomically commit to Keycloak: commit tenant state plus an outbox/idempotency record, then perform bounded asynchronous delivery and reconcile. Store provider-specific external IDs and status; make repeated requests safe. See [DATABASE_DESIGN.md](DATABASE_DESIGN.md) and [KEYCLOAK_SETUP.md](KEYCLOAK_SETUP.md).

## Public interfaces

Versioned DRF administration APIs and their OpenAPI serializers are implemented; the separately authenticated SCIM surface is deferred. A shared policy/service layer must be used by future provisioning. Do not make Keycloak Admin REST the application API. The actual endpoint inventory and remaining protocol boundaries are in [API_DOCUMENTATION.md](API_DOCUMENTATION.md).

## Decision references

- [Keycloak Server Administration Guide — Organizations](https://www.keycloak.org/docs/latest/server_admin/index.html)
- [Keycloak Admin REST API reference](https://www.keycloak.org/docs-api/latest/rest-api/index.html)
- [OAuth 2.0 Security Best Current Practice, RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)

The local stack uses Keycloak 26.8.2 pinned by version and image digest. The `latest` documentation URLs above are references, not deployment version pins. Verify Organizations behavior, release support, Admin REST compatibility and upgrade/security posture against the pinned release before enabling integrations or production.