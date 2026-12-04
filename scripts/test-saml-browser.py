#!/usr/bin/env python3
"""Real browser SAML roundtrip; emits boolean evidence only, never protocol payloads."""

from __future__ import annotations

import argparse
import importlib.util
import json
import logging
import os
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]


def field(document, dotted_path):
    for key in dotted_path.split("."):
        document = document[int(key)] if isinstance(document, list) else document[key]
    return document


def run(evidence: dict) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current-user-path", default="/api/v1/auth/me/")
    parser.add_argument("--user-id-field", default="id")
    parser.add_argument("--tenant-path", default="/api/v1/organizations/current/")
    parser.add_argument("--tenant-id-field", default="id")
    parser.add_argument("--csrf-path", default="/api/v1/auth/csrf/")
    parser.add_argument("--logout-path", default="/api/v1/saml/logout/")
    parser.add_argument("--headed", action="store_true")
    args = parser.parse_args()
    for value in (args.current_user_path, args.tenant_path, args.csrf_path, args.logout_path):
        if not value.startswith("/") or value.startswith("//") or urlsplit(value).query:
            raise ValueError("Invalid local API path")
    os.environ.pop("DEBUG", None)
    os.environ.pop("PWDEBUG", None)
    logging.disable(logging.CRITICAL)
    specification = importlib.util.spec_from_file_location("saml_fixture", ROOT / "scripts/setup-saml-keycloak.py")
    fixture = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(fixture)
    state = json.loads(fixture.read_private(fixture.STATE_PATH))
    fixture.require(state.get("owner") == fixture.OWNER and state.get("ready"), "Fixture not ready")
    app = fixture.local_url(state["app_base"], origin=True)
    keycloak = fixture.local_url(state["keycloak_base"])
    login_url = app + f"/saml/v1/{state['connection_id']}/login/"

    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=not args.headed)
        context = browser.new_context(base_url=app, service_workers="block", accept_downloads=False)
        context.set_default_timeout(30_000)
        context.set_default_navigation_timeout(45_000)
        page = context.new_page()
        try:
            response = context.request.get(args.current_user_path, max_redirects=0)
            evidence["anonymous_denied"] = response.status in {401, 403}
            if not evidence["anonymous_denied"]:
                raise ValueError("Current-user endpoint must be protected")
            page.goto(login_url)
            page.locator("#username").wait_for(state="visible")
            if not page.url.startswith(keycloak + "/realms/" + fixture.REALM + "/"):
                raise ValueError("Unexpected identity provider")
            page.locator("#username").fill(state["username"])
            page.locator("#password").fill(state["password"])
            page.locator("#kc-login").click()
            page.wait_for_url(lambda url: urlsplit(str(url)).netloc == urlsplit(app).netloc
                              and not urlsplit(str(url)).path.startswith("/auth/"))
            response = context.request.get(args.current_user_path, max_redirects=0)
            evidence["authenticated_user"] = (response.status == 200 and
                str(field(response.json(), args.user_id_field)) == state["user_id"])
            tenant = context.request.get(args.tenant_path, max_redirects=0)
            evidence["tenant_context"] = (tenant.status == 200 and
                str(field(tenant.json(), args.tenant_id_field)) == state["organization_id"])
            if not evidence["authenticated_user"] or not evidence["tenant_context"]:
                raise ValueError("Authenticated tenant mismatch")

            context.request.get(args.csrf_path, max_redirects=0)
            cookies = context.cookies(app)
            csrf_name = os.environ.get("SAML_TEST_CSRF_COOKIE_NAME", "csrftoken")
            csrf = next(cookie["value"] for cookie in cookies if cookie["name"] == csrf_name)
            session_name = os.environ.get("SAML_TEST_SESSION_COOKIE_NAME", "sessionid")
            old_session = next(cookie["value"] for cookie in cookies if cookie["name"] == session_name)
            rejected = context.request.post(args.logout_path, data={}, max_redirects=0,
                                            headers={"Origin": app, "Referer": app + "/"})
            evidence["logout_csrf_enforced"] = rejected.status == 403
            if not evidence["logout_csrf_enforced"]:
                raise ValueError("Logout must reject a missing CSRF token")

            page.goto(app + args.csrf_path)
            page.evaluate("""({path, token}) => {
                const form = document.createElement('form');
                form.method = 'POST'; form.action = path;
                for (const [name, value] of Object.entries({csrfmiddlewaretoken: token, next: '/'})) {
                    const input = document.createElement('input');
                    input.type = 'hidden'; input.name = name; input.value = value;
                    form.appendChild(input);
                }
                document.body.appendChild(form); form.submit();
            }""", {"path": args.logout_path, "token": csrf})
            page.wait_for_url(lambda url: urlsplit(str(url)).netloc == urlsplit(app).netloc
                              and urlsplit(str(url)).path == "/")
            response = context.request.get(args.current_user_path, max_redirects=0)
            evidence["django_session_cleared"] = (response.status in {401, 403} and not any(
                cookie["name"] == session_name and cookie["value"] == old_session
                for cookie in context.cookies(app)))
            if not evidence["django_session_cleared"]:
                raise ValueError("Django logout incomplete")
            page.goto(login_url)
            page.locator("#username").wait_for(state="visible")
            evidence["fresh_keycloak_prompt"] = (
                page.url.startswith(keycloak + "/realms/" + fixture.REALM + "/")
                and page.locator("#password").is_visible())
            if not evidence["fresh_keycloak_prompt"]:
                raise ValueError("Keycloak session remains active")
            evidence["passed"] = True
        finally:
            context.close()
            browser.close()


if __name__ == "__main__":
    evidence = dict.fromkeys(("anonymous_denied", "authenticated_user", "tenant_context",
                             "logout_csrf_enforced", "django_session_cleared",
                             "fresh_keycloak_prompt", "passed"), False)
    try:
        run(evidence)
    except Exception:
        pass
    print(json.dumps(evidence, sort_keys=True))
    raise SystemExit(0 if evidence["passed"] else 1)