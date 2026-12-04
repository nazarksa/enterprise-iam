# Security model and baseline controls

**Status:** Phase 1 foundation controls and Phase 2 administrative tenant authorization, lifecycle/RBAC and audit protections are implemented. Current validation is in [PHASE_2_REPORT.md](PHASE_2_REPORT.md). Protocol validation, secrets-manager integration, audit retention/export automation, container scanning and independent security review remain pending. This is not a compliance attestation.

## Security objectives and trust boundaries

- Keycloak is the only authentication authority and protocol issuer. Django consumes validated identity and owns authorization to application data.
- Tenant data, credentials, signing keys, Keycloak administrative APIs, SCIM clients, browser sessions and asynchronous work are separate trust boundaries.
- Authenticated identity is not authorization. Every operation must verify organization membership, role/permission, function access and object ownership.
- Treat browser fields, callback values, SCIM payloads, SAML/OIDC provider metadata, forwarded headers, webhook/job inputs and Keycloak responses as untrusted until validated.

## Tenant authorization

Resolve the authenticated subject using the validated `(issuer, subject)` pair (and exact client context where subjects are pairwise). Require an explicit, active membership in the selected organization. Never infer tenant membership or roles from email domain, a caller-supplied organization ID, an upstream group name, or an unverified token claim. Scope querysets and database writes by organization before accessing records; check object-level and function-level authorization in the service layer. Return non-enumerating not-found/denial responses as appropriate. Do not rely on UI filtering or UUID secrecy.

Every tenant-owned row has a non-null organization foreign key, appropriate unique constraints and indexes, and is reached through a tenant-scoped query. Consider PostgreSQL row-level security as defense in depth only after connection-pool, transaction-local tenant context, migration and superuser bypass behavior are tested. Application checks remain required.

The Django admin is a read-only inspection surface for active Django superusers only; Django staff status and organization-scoped application roles do not grant admin access. IAM changes must use the authorized service/API workflows so tenant checks, lifecycle effects and audit events are retained. The admin omits password hashes, invitation/verification token digests, provider configuration and secret references, organization settings, and audit metadata. Superuser access is global and must be tightly controlled and audited operationally.

## Authentication, protocols and sessions

- OIDC: authorization code flow; unique, unpredictable, one-use `state` and `nonce`; PKCE with S256 (required for public clients, recommended for confidential clients); exact redirect URI; verify issuer, signature against trusted issuer keys, audience, expiry/not-before, nonce and applicable `azp`; use discovery only from a configured issuer; rotate/refresh keys safely. Do not enable implicit or resource-owner-password flows.
- SAML SP: strict library mode; trusted configured IdP metadata/certificates; validate XML signature on the required signed assertion/response, issuer, audience, destination/recipient, ACS, `InResponseTo`, conditions/time bounds and replay; constrain algorithms and bindings; disable unsafe XML features; prevent unsolicited-response acceptance unless a reviewed profile explicitly allows it. Never trust an embedded certificate or dynamically fetched metadata without authenticated approval. Keep assertions out of logs.
- SCIM: use per-tenant, revocable high-entropy credentials or a reviewed stronger client-authentication mechanism; store only a verifier/hash or secret-manager reference as appropriate. Apply constant-time comparison, rotation and tenant binding. Enforce schema, field ownership, body/filter/page limits, rate limits and authorization for each resource/action.
- Session: secure, HttpOnly, SameSite cookies; HTTPS-only cookies; CSRF for browser state-changing routes; session rotation at authentication/privilege change; idle and absolute expiry; revoke/clear local state on logout and respond to Keycloak logout/session termination events without claiming global logout if it is not confirmed.

Phase 2 uses local Django sessions with CSRF-protected login/logout, not Keycloak authentication. Local credential login is disabled by default in production. Tenant APIs enforce verified-email/session-age policies and deny unverified MFA assertions; MFA enablement cannot be claimed before protocol integration. Global account suspension increments the session version, so reactivation does not revive old cookies. Organization administrators can suspend only the tenant membership, not another tenant's shared account. Invitations/verification store hashed high-entropy tokens with expiry, exact-email and one-use checks; duplicate email never links identities. SMTP delivery is not transactional with PostgreSQL and has only in-memory test coverage; durable delivery/retry and live SMTP validation remain operational work.

## Audit storage and privileged maintenance

PostgreSQL audit guards reject UPDATE, DELETE and TRUNCATE, including QuerySet/bulk/raw SQL operations. Ordinary actor/organization hard-deletion rewrites and database `flush` are therefore blocked; use soft deactivation for lifecycle workflows. Retention/erasure needs a separately approved privileged maintenance/restore procedure, not an application bypass flag. Table owners/superusers can disable/drop guards, so production runtime credentials must not own tables or hold those privileges. The local development role owns its tables; protected external audit export, production role separation and retention automation remain pending. These guards are not a tamper-proof storage or compliance claim.

Role assignments and role-permission grants are protected against relationship writes **and reference-side mutations**, including concurrent membership/user/tenant, application tenant, role scope/tenant and permission scope/code changes. The integrity migration refuses existing corruption rather than silently repairing or deleting it. Authorization remains necessary: integrity does not authorize an otherwise valid write.

## Secret, key and certificate handling

Use a secrets manager/KMS-backed mechanism for Django secret key, database and Redis credentials, Keycloak client credentials, SCIM credentials and SAML private keys. Persist secret references and non-secret metadata only. Separate keys by environment/purpose; grant least privilege; rotate with overlapping verification keys where protocol supports it; record rotation actor/time and expiry without recording key material. Do not place production secrets in source control, images, Docker Compose files, ordinary `.env` files, API responses, logs, traces or audit payloads. Encryption at rest and backup access must be independently controlled.

## Input, API and abuse controls

Use DRF serializers and explicit allowlists for writable fields; reject invalid tenant/status transitions and unsafe URLs. Protect against object- and function-level authorization failures, mass assignment, SSRF through metadata/discovery URLs, XML entity expansion, replay, injection and unrestricted resource consumption. Set request/body limits, bounded pagination/filter complexity, request timeouts, per-client/tenant rate limits, and bounded retry/backoff with jitter. Do not retry non-idempotent operations blindly. Configure proxy trust narrowly; validate host and forwarded-protocol headers.

## Logging and audit

Use structured, correlation-aware logs with actor, tenant identifier where safe, operation, outcome, protocol/provider reference and request ID. Never log passwords, access/refresh/ID tokens, session cookies, private keys, SCIM bearer credentials, complete SAML assertions, authorization headers or full secret-bearing provider configuration. Redact PII by default. Keep security audit events separate from operational logs, append-oriented, access-controlled, time-synchronized, retained per policy and tamper-evident/exported to protected storage. Record both successful and denied privileged/tenant-boundary changes, without sensitive payloads.

## Operational controls and secure development

Require HTTPS end to end in production, TLS between services where the trust boundary warrants it, secure proxy/HSTS configuration, hardened containers, least-privilege service identities, network isolation, backups with restore drills, vulnerability/dependency/container scanning and patch SLAs. Run Django's deployment checks (`check --deploy`) on production settings. Keep production `DEBUG=False`, explicit `ALLOWED_HOSTS`, externally provisioned strong keys, secure cookies and narrowly configured trusted proxies. Pin dependencies and container images, generate/retain an SBOM, and gate upgrades on security advisories and tests. Follow OWASP ASVS and OWASP API Security guidance at a chosen, recorded version; perform independent security review before production.

Phase 1 config sets `DEBUG=False`, requires a strong externally supplied Django secret and explicit allowed hosts in production, sets secure session/CSRF cookies and HSTS, disables credentialed CORS by default, and trusts forwarded HTTPS only in production. Base and production Compose keep database/Redis ports internal; the automatic development override publishes Django PostgreSQL and Redis on loopback for host development, not public interfaces. DRF defaults to authenticated access and global user/anonymous throttles backed by Redis. Development secrets are generated into ignored mode-`0600` `.env`; this is not a production secrets manager. Production Compose is a configuration baseline only; it has not been deployed with real certificates or reviewed infrastructure.

## Threats and verification

| Threat | Required control / evidence |
|---|---|
| Cross-tenant object or admin access | Two-tenant/two-role API and service tests, including ID substitution and background job tenant context. |
| Forged/replayed OIDC or SAML response | Real protocol tests for invalid signature/issuer/audience/destination/state/nonce/time/replay and key rollover. |
| SCIM credential misuse or tenant confusion | Credential-to-tenant binding, revocation/rotation, cross-tenant negative tests and rate-limit tests. |
| Compromised Keycloak Admin client | Narrow service-account privileges, secret manager, network allowlist, audit and credential rotation test. |
| Secret leakage | Test logs/errors/audit/API output for seeded sentinel secrets; production settings and image scan. |
| Provider metadata SSRF / XML parser abuse | URL allowlist/egress policy, metadata approval and XML parser hardening tests. |
| Provisioning retry/partial outage | Idempotency, bounded retry, outbox reconciliation and duplicate/timeout fault tests. |

References: [Django deployment checklist](https://docs.djangoproject.com/en/6.1/howto/deployment/checklist/), [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), [OWASP API Security Top 10](https://owasp.org/www-project-api-security/), [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), and [SAML 2.0 Security and Privacy Considerations](https://docs.oasis-open.org/security/saml/v2.0/saml-sec-consider-2.0-os.pdf).