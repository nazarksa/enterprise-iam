# Changelog

## Unreleased

- Redirected the site root to the existing authenticated Swagger UI and documented direct local access on port 8000.
- Registered Phase 2 IAM records in a read-only, active-superuser-only Django admin and excluded credential/configuration payloads from admin pages.
- Fixed integer role-assignment revocation routes, verification schema drift, and Phase 2 lint/type/format failures; added regression tests and the Phase 2 evidence report.
- Hardened role-assignment/reference and permission-scope integrity, and audit mutation protection at the PostgreSQL boundary using additive migrations.
- Documented existing Phase 2 organization/user/invitation/RBAC APIs, local-session boundaries and deferred provider/production validation.
- Added the initial IAM architecture baseline, including shared-realm/Organizations recommendation and dedicated-realm trade-offs.
- Added security, data, API, Keycloak, SAML, OIDC, SCIM, deployment and testing design documentation.
- Added a requirement/evidence tracker that distinguishes documented decisions from unimplemented runtime capabilities.
- Added environment-specific Django settings, registered modular app boundaries, Redis/Celery, structured redacted logging, health checks and authenticated OpenAPI/Swagger.
- Added custom UUID user, organization/membership, application and identity-provider models with PostgreSQL constraints and cross-tenant composite foreign-key protection.
- Added local Docker Compose services for Django, separate PostgreSQL databases, Redis, Keycloak 26.8.2, Celery and Nginx, plus a hardened unlaunched production overlay.
- Added Phase 1 pytest coverage and the actual validation report; later IAM protocols, APIs, RBAC and production readiness remain incomplete.