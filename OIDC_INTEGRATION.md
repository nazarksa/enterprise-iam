# OIDC and OAuth client integration baseline

**Status:** planned only. Authlib is not currently a dependency and no client, callback or authentication test exists.

## Responsibility and flow

Keycloak is the OIDC Provider and OAuth authorization server. Django is an OIDC client for browser sign-in and may call protected APIs using appropriately scoped access tokens. Django must not issue OAuth access/refresh tokens or implement an authorization server. Authlib is the planned client library; its suitability/version must be confirmed against the pinned Django/Python environment before adoption.

For browser login use OpenID Connect authorization code flow with PKCE (`S256`) and a server-side confidential client where appropriate. Bind a random, single-use `state` to the browser session and a unique `nonce` to the authentication transaction. Use exact registered redirect URIs, validate callback origin/state, reject replay and avoid tokens in URLs/logs. Do not enable implicit or resource-owner-password grants. PKCE is required for public clients and recommended for confidential clients under [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700).

## Token and identity validation

Use a configured trusted issuer and its authenticated discovery/JWKS metadata; do not let an untrusted request select an issuer or discovery URL. Verify signature with allowed algorithms and issuer keys, `iss`, `aud`, `exp`, `iat`/not-before as applicable, `nonce`, and `azp` where required. Restrict algorithms and key sources; refresh keys safely and test rollover. Distinguish ID tokens from access tokens and do not accept an ID token as an API bearer token. For API access, validate the resource server's intended audience and required scopes/permissions. Map local identity from `(issuer, subject)` in the applicable client scope, not from email.

Treat tokens as secrets: minimize lifetime/storage, keep refresh tokens server-side encrypted if required, never put them in browser local storage unless a separately reviewed client architecture requires it, and never write them to logs, audit records, URLs, analytics or error reports. Revoke/clear local session and tokens on logout; coordinate Keycloak end-session and back-channel/front-channel behavior without claiming remote session termination unless confirmed.

## Client configuration and tests

Use a dedicated Keycloak client per application/environment with minimal scopes, exact redirect and post-logout URIs, PKCE, confidentiality settings appropriate to the client type, and only required grants. Put client credentials in a secrets manager. Test a real isolated Keycloak realm: successful login, consent/required actions as configured, state/nonce mismatch and replay, issuer/audience/signature/expiry failures, discovery/JWKS rollover, clock skew, logout, unavailable issuer, and tenant membership/role denial after authentication. See [Authlib documentation](https://docs.authlib.org/) and [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html).