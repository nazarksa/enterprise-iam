# API documentation baseline

**Status:** Phase 2 organization, user, RBAC and configuration-record APIs are implemented alongside authenticated `/api/schema/`, `/api/docs/`, `/health/live` and `/health/ready`. Validation evidence and remaining limitations are in [PHASE_2_REPORT.md](PHASE_2_REPORT.md). SAML, OIDC, SCIM and Keycloak administration APIs remain unimplemented.

## Interface families

1. **Administration API:** versioned DRF JSON API at `/api/v1/`, using Django session authentication and CSRF. Local credential login is development-only by default (`IAM_LOCAL_LOGIN_ENABLED`); Keycloak-backed sessions and bearer authentication are not implemented.
2. **SCIM service provider (planned):** separate standards-compatible surface at `/scim/v2/`; see [SCIM_INTEGRATION.md](SCIM_INTEGRATION.md). Future per-tenant credentials must select the connection; a path parameter must not grant tenant context.
3. **Protocol callbacks (planned):** exact registered OIDC redirect and SAML ACS routes, no wildcard redirects. Future callbacks must validate state/protocol messages and never act as general administration endpoints.
4. **Health/operations:** implemented `/health/live` (process liveness) and `/health/ready` (PostgreSQL/Redis dependency readiness) reveal no configuration, tenant data, dependency credentials or exception details.

## Implemented resource inventory

Paths below include a trailing slash. `{org}`, user, role, domain, membership, invitation and provider IDs are UUIDs; **assignment IDs are integers**. Every organization path first requires active authorized membership (or an explicit platform override), an active account/organization, and the organization's verified-email/session policy. Nested IDs never select another tenant.

| Path below `/api/v1/` | Methods / behavior | Authorization rule |
|---|---|---|
| `auth/session/` | GET CSRF token; POST local login; DELETE logout | Explicit CSRF protection; local login switch; identity-action throttle. |
| `organizations/` | GET own active organizations; POST create with owner/policy | Active authenticated user. |
| `organizations/{org}/` | GET profile; PATCH profile | `org.read` / `org.update`; settings writes additionally require `org.settings.manage`. |
| `organizations/{org}/lifecycle/` | PATCH active/deactivated | `org.deactivate`; use platform recovery for inactive tenants. |
| `organizations/{org}/domains/` | GET list; POST normalized domain | `org.read` / `org.domains.manage`; does not prove DNS/domain ownership. |
| `organizations/{org}/domains/{domain}/` | PATCH domain; DELETE | `org.domains.manage`. |
| `organizations/{org}/settings/` | GET; PATCH JSON settings | `org.read` / `org.settings.manage`; reject secret-bearing keys. |
| `organizations/{org}/authentication-policy/` | GET; PATCH | `org.read` / `org.authentication_policy.manage`; MFA activation rejected until integration exists. |
| `organizations/{org}/members/` | GET, `search` and `status` filters | `members.read`. |
| `organizations/{org}/members/{membership}/` | GET; PATCH status, role, permissions | `members.read` / centralized member and grant checks; protect last active owner. |
| `organizations/{org}/invitations/` | GET; POST email and role | `members.read` / `members.invite` plus grant checks; token delivered by email only. |
| `organizations/{org}/invitations/{invitation}/` | GET; DELETE revoke | `members.read` / `members.invite`. |
| `invitations/accept/` | POST token | Active verified matching identity; inviter still authorized; ambiguous email/replay denied. |
| `users/register/` | POST organization, username, email, password, optional invitation token; generic 202 | Public, throttled; policy plus enabled domain or valid invitation. No email-based account linking. |
| `users/verify-email/` | POST token | Public, throttled; hashed, expiring, email-bound, single-use challenge. |
| `users/me/` | GET; PATCH own first/last name | Active authenticated user; cannot change privilege or lifecycle fields. |
| `users/me/request-email-verification/` | POST; 202 | Active user with an unverified email; no implicit organization join. |
| `organizations/{org}/users/` | GET directory; `search`, `membership_status`, `user_status` | `users.read`; bounded tenant-scoped results. |
| `organizations/{org}/users/{user}/` | GET membership/user summary | `users.read`; user must belong to selected tenant. |
| `organizations/{org}/users/{user}/history/` | GET tenant-local lifecycle history | `audit.read`. |
| `organizations/{org}/roles/` | GET built-ins and own roles; POST custom role | `roles.read` / `roles.assign` plus grant ceiling. |
| `organizations/{org}/roles/{role}/` | GET; PATCH; DELETE unassigned custom role | `roles.read` / `roles.assign`; built-ins read-only. |
| `organizations/{org}/permissions/` | GET tenant/application permission catalogue | `permissions.read`; no platform/wildcard grants. |
| `organizations/{org}/role-assignments/` | GET; POST membership, role, optional application IDs | `roles.read` / `roles.assign` plus scope/grant checks. |
| `organizations/{org}/role-assignments/{assignment}/` | DELETE; 204 | `roles.assign` plus grant checks; built-in organization roles changed through membership workflow. |
| `organizations/{org}/identity-providers/` | GET; POST non-secret configuration record | `providers.read` / `providers.manage`; creation is draft, not a live SSO connection. |
| `organizations/{org}/identity-providers/{provider}/` | GET; PATCH; DELETE soft-deactivate | `providers.read` / `providers.manage`; no remote metadata fetch or credential responses. |
| `organizations/{org}/audit-events/` | GET, optional event type filter | `audit.read`; read-only. |
| `platform/organizations/{org}/lifecycle/` | PATCH, including recovery | `platform.organizations.manage`. |
| `platform/users/{user}/lifecycle/` | PATCH active/suspended/deactivated | `platform.users.manage`; tenant admins cannot disable a shared account globally. |
| `platform/users/{user}/history/` | GET user history | `platform.users.manage`. |
| `platform/users/{user}/roles/` | POST platform role assignment | Platform super administrator restriction. |
| `platform/role-assignments/{assignment}/` | DELETE; 204 | Django superuser restriction. |

Lists return `count`, `next`, `previous`, `results`; `limit` defaults to 25 and is capped at 100, with `offset` pagination. Unsupported status filters are rejected rather than ignored. Typical responses are GET/PATCH 200, create 201, registration/verification request 202, DELETE 204, invalid input 400, unauthenticated/unauthorized session access 403, hidden/missing resource or invalid token 404, and throttle 429. Errors use `{"error":{"code":"...","message":"...","request_id":"..."}}` without sensitive field values.

### Request examples

Use the same-origin authenticated session cookie and `X-CSRFToken` for mutations; replace IDs and tokens with values from the authorized workflow. These are request examples, not provider validation evidence.

```http
POST /api/v1/organizations/
Content-Type: application/json

{"slug":"northwind","name":"Northwind"}
```

```http
POST /api/v1/organizations/{org}/roles/
Content-Type: application/json

{"code":"reader","name":"Directory reader","scope":"organization","permissions":["users.read"]}
```

```http
POST /api/v1/users/me/request-email-verification/
```

```http
POST /api/v1/users/verify-email/
Content-Type: application/json

{"token":"<one-time token delivered by email>"}
```

```http
DELETE /api/v1/organizations/{org}/role-assignments/42/
```

## Contract requirements

- Define authentication scheme, scopes/permissions, tenant resolution, object ownership, writable fields, status transitions, error format, pagination limits, filtering/sorting allowlist, rate limits and audit behavior in OpenAPI. Document all sensitive operations.
- Use opaque references, but never treat UUIDs or integer IDs as authorization. Enforce field-level serializer allowlists and transactional service authorization.
- Validate all input. Cap body size, page size, filter complexity and execution time. Normalize errors without exposing credentials, stack traces or cross-tenant object existence.
- Use idempotency keys for provisioning/create operations where clients may retry; make uniqueness scope explicit. Document safe retry statuses. Emit correlation IDs.
- Tenant context is derived from validated membership or a tenant-bound service credential. If a request includes an organization ID, verify the caller is allowed to act in that organization and scope all data access by it.
- Admin API calls to Keycloak use the internal adapter, least-privilege service credentials and audit/outbox flow; never proxy arbitrary Keycloak Admin REST paths to clients.
- Enforce HTTPS, CORS allowlists where browser cross-origin access is actually required, CSRF for cookie-authenticated mutations, and per-tenant/client rate limits.

## OpenAPI / Swagger expectations

`drf-spectacular` generates OpenAPI 3.x at `/api/schema/`; both schema and Swagger UI require an authenticated Django session. The site root `/` redirects to Swagger UI at `/api/docs/`, and `/api/docs` redirects to the canonical trailing-slash path. An anonymous browser request to `/api/docs/` redirects to the Django admin login and returns to Swagger after successful login. Direct anonymous requests to `/api/schema/` remain forbidden (403). Use the same browser origin for login and Swagger so the session cookie is shared. The schema includes Phase 2 request/response serializers; validate generation with `python manage.py spectacular --validate --fail-on-warn`. Never publish secrets, real tokens or fictitious provider success evidence.

SCIM is governed by its own protocol/schema semantics; avoid forcing SCIM payloads into a non-compliant generic CRUD API. See [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644) and [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643).