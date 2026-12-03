# SCIM 2.0 service-provider integration baseline

**Status:** not implemented. Django is intended to expose the SCIM Service Provider; Keycloak and enterprise directories may be SCIM clients where supported. A dedicated client against an isolated test environment is required for compliance claims.

## Standards baseline and resource scope

Implement SCIM 2.0 per [RFC 7642](https://www.rfc-editor.org/rfc/rfc7642), [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643) and [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644). Decide which core resources/extensions are supported and advertise exactly that in service discovery. Initial scope should cover `ServiceProviderConfig`, `Schemas`, `ResourceTypes`, `Users` and `Groups`, with documented behavior for `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, filtering, sorting where supported, pagination and SCIM error responses. Return standards-compatible SCIM content types and stable resource IDs/locations. Do not claim general compliance until a protocol suite and real clients pass.

## Tenant-bound client authentication

Provision each SCIM connection for exactly one organization. Authenticate a high-entropy credential (or a separately reviewed client-auth scheme), bind it server-side to that connection/tenant and allowed operations, store only a verifier or secret-manager reference, and support expiry, revocation, rotation and audit. Do not select tenant from a caller-controlled header/body/path alone. Deny cross-tenant resource IDs even when syntactically valid. Use TLS, constant-time secret comparison and per-credential/per-tenant rate limits.

## Validation and provisioning semantics

- Validate SCIM schemas, required attributes, mutability, uniqueness and PATCH operation paths; reject unknown or unauthorized writable fields. Define case/normalization and email verification policies.
- Apply authorization and tenant scope before lookup or mutation. Return SCIM-consistent errors without leaking whether another tenant owns an identifier.
- Use database uniqueness, transactions and idempotent semantics. Map SCIM `externalId` and stable local `id` without confusing them with email. Preserve source/ownership metadata so IdP-controlled fields and app-controlled fields cannot overwrite each other silently.
- `DELETE` behavior must explicitly state deprovision/soft-delete vs permanent deletion, data-retention consequences and subsequent GET/PATCH behavior. Deactivation must revoke active application access promptly and enqueue Keycloak/session consequences with observable status.
- For Groups, define member-reference validation and whether group membership creates application roles. Default: it does not; explicit tenant-owned role mapping and authorization are required.
- Bound payload, filter depth/complexity, page size and response time; implement only filters with correct SCIM semantics. Use concurrency/ETag behavior if supported and documented. Core RFC index pagination must be interoperable; add extensions only when implemented and advertised.

## Operations, audit and tests

Record actor connection, tenant, resource type/opaque ID, operation, result, correlation ID and safe error category. Do not log authorization headers or full SCIM bodies containing PII. Write state, audit metadata and outbox event transactionally; asynchronously reconcile Keycloak with bounded retries and duplicate-safe operation IDs. Make partial failure visible to administrators.

Tests must exercise protocol behavior, not just status codes: discovery/schema/resource type accuracy; create/read/filter/update/PATCH/delete; groups and member semantics; pagination; duplicate requests/concurrency; invalid paths/schema; ETag/conditional behavior if advertised; tenant credential isolation; field-level authorization; revocation; rate limits; transient Keycloak failure/outbox replay; and redaction. Use a standard SCIM conformance suite where available plus at least one real IdP client in a dedicated environment.