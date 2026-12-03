#!/bin/sh
set -eu

restart_keycloak() {
    status=$?
    trap - EXIT
    docker compose up --detach --wait keycloak || status=$?
    exit "$status"
}

trap restart_keycloak EXIT
docker compose stop keycloak
docker compose run --rm --no-deps \
    --entrypoint /opt/keycloak/bin/kc.sh keycloak \
    import --file /opt/keycloak/data/import/enterprise-realm.json --override=true