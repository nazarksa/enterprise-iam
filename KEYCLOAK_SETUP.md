# Keycloak setup and operations baseline

**Status:** a local development Keycloak 26.8.2 instance is configured and was started with a separate PostgreSQL database. The image is pinned in the Compose default and `.env.example` to digest `sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3`; the running binary reported 26.8.2. Production deployment, Django login/client configuration, MFA, Organizations enablement and real IdP integration remain pending.

## Version and configuration admission

The local pinned release is Keycloak `26.8.2` with image digest `sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3`. Local Compose runs `start-dev`; this is explicitly development-only. The production overlay uses `start`, strict public hostname and the HTTPS reverse proxy. Before production, revalidate upstream support, release notes, advisories, image provenance/SBOM, Java/runtime requirements, Organizations behavior and Admin REST compatibility; pin/approve a currently supported image digest and define upgrade/rollback policy.

Use configuration-as-code or a reviewed, repeatable bootstrap process for realm, clients, scopes, mappers, authentication flows, brokering, roles, keys and required Organizations setting. Avoid manual-only configuration drift. Test exported/imported configuration with the pinned release; do not treat a realm export as a database backup.

## Topology and realm

- Keycloak is the central IdP and owns authentication, MFA, password policies, user sessions, OIDC/OAuth token issuance, SAML IdP behavior, identity brokering, signing keys and logout.
- Enable Organizations in the shared default realm if the pinned version passes acceptance checks. Django remains authoritative for tenant memberships, data access, roles and object authorization.
- Use a separate Keycloak database from Django. Use dedicated credentials, least-privilege network access, encrypted backups and tested restore procedures. Never edit Keycloak internal tables.
- Keep the Admin REST API reachable only from the backend/admin network. Do not expose administrator credentials or a general Admin REST proxy to tenant clients.
- The development realm artifact is `keycloak/realm/enterprise-realm.json`, realm ID `enterprise`. It intentionally contains no users or clients, and Organizations is not enabled. The local Keycloak bootstrap admin is passed only to the development service from ignored `.env` values.

## Local initialization and realm import

`docker compose up --build --detach` starts Keycloak with `start-dev --import-realm` and imports the checked-in realm when it is absent. To reapply the artifact to an existing local database, run `sh scripts/import-dev-realm.sh`; it stops Keycloak, runs the supported `kc.sh import --file ... --override=true` command, and restarts/waits for Keycloak even if import fails. This resets the development realm to the tracked artifact and is not a production configuration rollout mechanism.

The local reverse proxy publishes Keycloak under `http://localhost:8080/auth` (the host binding is loopback-only). The backend connects to the private service address. No OIDC/SAML Django client, identity-provider broker or authentication flow is configured yet; do not interpret a healthy discovery endpoint as an integrated login.

## Clients and Admin REST API

Create separate clients for browser login, backend confidential integration and any protocol-specific adapter. Prefer authorization code with PKCE and exact redirect/logout URIs; disable unused grants/flows. Use service accounts/client credentials for backend Admin REST operations, with only the minimum realm-management permissions required for the exact operations. Do not use the resource-owner-password/direct grant as an application login mechanism. Keep client secrets in a secrets manager, scope by environment, rotate and audit.

Build a narrow Django adapter against the official versioned Admin REST API. Set connect/read timeouts; map API representations to internal typed values; redact errors; respect rate limits; and use bounded exponential backoff with jitter only for transient/retry-safe calls. On ambiguous timeouts, reconcile before retrying. Handle 401/403/4xx as configuration/permission errors, not infinite retries. Use request idempotency or lookup-before-create for user/provider/client operations; audit actor, tenant, target reference and outcome without storing tokens or full payloads.

## Identity providers and lifecycle

An IdP connection is owned by a Django organization record; it has validated type-specific configuration, enabled/disabled/provisioning/error status, Keycloak provider reference, validation history, secret references and audit trail. Validate and authorize before calling Keycloak. An organization-level IdP association does not itself enforce Django tenant access. Do not accept arbitrary metadata/discovery URLs without URL/egress controls, certificate and issuer review. Require explicit mapping of issuer/subject and approved claims; do not auto-link accounts by email alone.

## Operations and acceptance

Require TLS at the public edge and for protected service hops; configure trusted proxy headers only for the known proxy. The production Nginx configuration denies `/auth/admin/`; Django uses the private Keycloak service URL. Restrict admin console access further at the ingress/network layer, use strong bootstrap-admin lifecycle controls, disable unused endpoints/features, and monitor failed logins, admin events, realm changes, key rotation and API health. Avoid logging tokens, credentials or identity assertions. Rotate realm/client keys and secrets with an overlap and rollback plan; test key rollover against OIDC and SAML consumers.

Before marking integration complete, run against a dedicated, isolated Keycloak instance and test login/MFA policy, issuer/audience/client settings, user lifecycle, identity broker flow, logout/session behavior, least-privilege Admin REST operations, retry/idempotency, key rotation, realm export/restore and upgrades. Real enterprise IdP validation remains pending until credentials and provider environments are available.

References: [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/index.html), [Keycloak Admin REST API](https://www.keycloak.org/docs-api/latest/rest-api/index.html), [Keycloak release information](https://www.keycloak.org/downloads).