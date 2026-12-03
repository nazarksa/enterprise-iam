# SAML service-provider integration baseline

**Status:** design and candidate assessment only. No SAML code, library, metadata, keys, ACS endpoint or real-provider test exists.

## Role and candidate evaluation

Keycloak is the SAML Identity Provider. Django is a SAML Service Provider only where a tenant/application requires SAML SP. Do not build an IdP, XML signature implementation, token issuer or assertion-signing service in Django.

| Candidate | Observed project characteristics | Security/operational evaluation |
|---|---|---|
| `python3-saml` (OneLogin) | Python toolkit focused on SAML SP/Web Browser SSO; provides a higher-level SP API and documents strict settings and `xmlsec`/`lxml` dependencies. | **Preferred initial candidate**, not security-approved: the repository explicitly says production strict mode must be enabled and documents historical signature-wrapping/XML parsing fixes. Pin a reviewed release, inspect all current advisories/changelog, verify maintained support for the chosen Python/Django stack, and scan native/transitive XML dependencies. Keep it behind an adapter and test its exact configuration. |
| `pysaml2` (IdentityPython) | Broader SAML implementation supporting SP and IdP use; relies on the `xmlsec1` executable for its documented XML-security backend. | Valid alternative if current maintenance, support, interoperability, security policy and operational packaging prove stronger for requirements. Historical advisories document XML signature-validation problems in old releases; this demonstrates why version/advisory review and signature-focused tests are mandatory. Do not enable its IdP functionality. |

The choice is based on reducing unused protocol surface by using an SP-focused library, not on a claim that one library is inherently safe or currently vulnerability-free. No advisory database, source audit, dependency scan or compatibility build was run here. Before adding either dependency, compare exact current releases, open advisories, supported Python and native-library versions, deployment provenance, license and support response. If the preferred candidate cannot pass those gates, reevaluate PySAML2 and document the decision before adoption.

Sources: [python3-saml repository and security/configuration notes](https://github.com/SAML-Toolkits/python3-saml), [PySAML2 repository](https://github.com/IdentityPython/pysaml2), [PySAML2 security advisories](https://github.com/IdentityPython/pysaml2/security/advisories), [SAML 2.0 Security and Privacy Considerations](https://docs.oasis-open.org/security/saml/v2.0/saml-sec-consider-2.0-os.pdf).

## SP request/response contract

- Register exact SP entity ID, HTTPS ACS/SLS endpoints, allowed bindings, approved NameID format, metadata and signing/encryption certificates per connection. Publish metadata only after review.
- Accept IdP metadata through an authenticated, controlled onboarding process; verify issuer/entity ID, endpoints and certificate fingerprints out of band. Do not automatically trust a certificate included in a response or unrestricted metadata URL.
- Use strict library mode; require the applicable signed assertion/response according to the agreed interoperability profile; pin acceptable signature/digest algorithms and reject SHA-1. Verify signature with configured trusted keys, issuer, audience, recipient, destination, ACS, `InResponseTo`, conditions, clock skew and replay. Enforce one-time request correlation and short validity window.
- Disable DTD/external entity/network XML parsing and impose compressed/decompressed size and parsing limits. Validate unsolicited IdP-initiated responses only if a documented use case and replay-safe profile require them; default to request correlation.
- Map identity from issuer plus stable NameID semantics, not email. Validate claim allowlists and tenant connection ownership. Do not grant roles or membership from arbitrary SAML attributes.
- Never log full assertions, attributes, session indexes or bearer material. Return generic failure externally and preserve only safe correlation/error categories internally.

## Key and certificate lifecycle

Store SP private keys in the approved secrets manager/KMS-backed store, limit access to the workload, and support overlap for certificate rollover. Track certificate purpose, thumbprint, activation/expiry, owner and rotation audit without recording private key data. Test new-key metadata exchange, dual-trust window, old-key removal, signature failures and rollback. Encryption is separate from signing and should be enabled only where the provider/profile supports it and keys are managed safely.

## Required protocol tests

Run real SAML messages in an isolated test environment (not HTTP-status-only tests): valid SP-initiated login; signed and unsigned variants per policy; wrong issuer/audience/recipient/destination/ACS; invalid signature and untrusted key; expired/not-yet-valid conditions; replay; unsolicited response; wrong `InResponseTo`; malformed/oversized XML; XXE/DTD rejection; algorithm downgrade; NameID mapping; certificate rollover; logout and safe failure/log redaction. Include test-only generated keys and avoid production metadata/secrets in fixtures.