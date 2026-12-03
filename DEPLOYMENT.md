# Deployment and operations baseline

**Status:** development Dockerfile/Compose, Nginx and environment-specific Django settings are implemented and the local stack was started and checked. A separate hardened production Compose overlay parses successfully but has not been launched, supplied real TLS certificates, threat-modelled for a deployment environment or used for a production deployment.

## Reference topology

The local Compose stack includes Django/Gunicorn, PostgreSQL for Django, a separately networked Keycloak PostgreSQL service, Redis, Celery worker, optional Celery beat (`scheduler` profile), Keycloak, and Nginx. Databases and Redis have persistent volumes and health checks; databases are not host-published, Keycloak is routed through local Nginx, and only the loopback-bound HTTP port 8080 is published. Keycloak uses its pinned 26.8.2 image and development mode only. Production should use managed/HA database, cache, secrets, ingress and monitoring services where appropriate rather than assuming a single Compose host is highly available. Docker Compose may provide a reproducible local/test environment, not by itself a production HA strategy.

Python runtime is 3.12.13; Python dependencies are resolved in `uv.lock`. Keycloak is pinned to 26.8.2 and image digest; PostgreSQL, Redis and Nginx use explicit tags. The application container runs as non-root, production web uses a read-only root filesystem, Nginx terminates HTTPS and blocks public `/admin/` and `/auth/admin/`, and service networks separate databases. Image digest/provenance, SBOM, resource limits, high availability, container vulnerability scans and deployment provenance remain release gates.

## Secrets and settings

Production settings require `DJANGO_ENV=production`, `DEBUG=False`, a Django key of at least 50 characters, explicit `ALLOWED_HOSTS`, PostgreSQL and HTTPS/CSRF origins. Secret values must come from a secrets manager or protected runtime injection; the checked-in `.env.example` contains placeholders only, and the local generator creates ignored development secrets. Never bake production secrets into images, commit production `.env` files or pass credentials as command-line literals. Separate development, test and production credentials.

The production Nginx overlay redirects HTTP to HTTPS, configures TLS 1.2/1.3 and HSTS, requires externally provisioned certificate/key paths, and removes the public Django/Keycloak admin routes. It is a template and has not been tested with real certificates. Ensure proxy forwarding headers can only be set by trusted ingress and configure Django to trust only that proxy. Use TLS for service-to-service paths and database/cache connections according to deployment boundaries. Never expose Keycloak admin, database, Redis or Celery control ports publicly.

## Local commands and production configuration

```bash
uv sync --python 3.12 --group dev
uv run --python 3.12 python scripts/init-dev-env.py
docker compose up --build --detach --wait
docker compose ps
```

The development web entrypoint applies migrations and runs `collectstatic`; the realm artifact is imported on first Keycloak startup. For production, inject environment values from the deployment secret provider and validate the overlay before rollout:

```bash
docker compose --env-file .env.production \
  -f docker-compose.yml -f docker-compose.production.yml config --quiet
```

`.env.production` is an example of a deployment-supplied external input and must not be committed; prefer direct secret-manager/runtime injection. The production overlay uses `start` (not `start-dev`), strict hostname, external TLS files and a Redis password. It has only been configuration-validated, not started.

## Data, recovery and release operations

- Operate and back up the Django PostgreSQL database and Keycloak database separately; encrypt backups, restrict restore roles, define RPO/RTO, test restores and document coordinated recovery of Keycloak configuration versus persisted identities.
- Define schema migration rollout/rollback, backup-before-upgrade, application/keycloak compatibility matrix, dependency/container patch cadence and version pin updates. Never modify Keycloak internal tables.
- Monitor service health, request/error rates, queue age/retries/dead letters, DB pool saturation, Keycloak authentication/admin failures, certificate/key expiry, backup success and security events. Alert on tenant provisioning backlog and repeated failures.
- Use structured redacted logs, correlation IDs, metrics and distributed tracing with PII/token suppression. Define retention and access control. Health endpoints should expose only readiness/liveness.
- Test disaster recovery, key rotation, Keycloak upgrades, database migrations, Redis unavailability and external IdP outage before production.

## Deployment acceptance

Require reviewed infrastructure-as-code/Compose definitions, image/dependency scan output, Django deployment check output, TLS scan, least-privilege network/credentials review, migration and restore evidence, monitoring/alert verification, integration test report and security sign-off. Until those artifacts exist, this project is not ready for deployment.

Reference: [Django deployment checklist](https://docs.djangoproject.com/en/6.1/howto/deployment/checklist/) and [Keycloak documentation](https://www.keycloak.org/documentation).