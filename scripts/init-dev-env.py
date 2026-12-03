#!/usr/bin/env python3
"""Create a private development .env without overwriting existing credentials."""

import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / ".env.example"
TARGET = ROOT / ".env"


def main() -> None:
    if TARGET.exists():
        raise SystemExit(".env already exists; refusing to overwrite local credentials.")
    content = TEMPLATE.read_text(encoding="utf-8")
    for key in (
        "DJANGO_SECRET_KEY",
        "POSTGRES_PASSWORD",
        "KEYCLOAK_DB_PASSWORD",
        "KEYCLOAK_BOOTSTRAP_PASSWORD",
    ):
        content = content.replace(
            f"{key}=replace-with-random", f"{key}={secrets.token_urlsafe(48)}"
        )
    TARGET.write_text(content, encoding="utf-8")
    TARGET.chmod(0o600)
    print("Created .env with randomly generated local-only secrets (mode 0600).")


if __name__ == "__main__":
    main()
