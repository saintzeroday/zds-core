# External identity and issuer key lifecycle

The existing `auth.User`, `auth.Claims`, `auth.PrincipalKind` and
`auth.StagingIdentity` remain Core's identity boundary. `ExternalVerifier` adds a
resource-server JWT/JWKS adapter. It is not an authorization server, browser login
flow, account provisioning service, or new identity framework. Core's existing
RBAC and Authority checks still govern operations after authentication.

## Explicit trusted profile

Operators configure exactly one HTTPS issuer, audience and HTTPS JWKS endpoint,
trust roots, tenant/environment, and subject-to-existing-user mapping. The
adapter pins RS256 and RSA 2048–4096-bit public signing keys. Tokens must contain
`sub`, `iss`, `aud`, `jti`, `iat`, `nbf`, `exp`, `tenant_id`, `environment`,
`principal_kind` and `role`. An audience can be a string or bounded string array.
Optional `groups` must contain every group required by the trusted subject
mapping. JWT metadata cannot select endpoints, algorithms, identities, tenants,
roles or verification policy. Duplicate, case-variant, unknown and null top-level
claims/headers are rejected, including JOSE `jku`, `crit` and embedded keys.
This deliberately narrow profile requires a real IdP to configure these claims;
it does not claim compatibility with every enterprise issuer's default tokens.

Mappings have at most 1024 subjects, kinds remain human/service/agent/tool, and
non-human administrator mappings are rejected. Current user state must still be
active and match the mapped tenant/role. Mandatory assertion and key revocation
callbacks consult current state on every verification. Any callback or audit
failure denies access. Audit events contain bounded identifiers and decisions;
tokens, provider messages and user credentials are excluded. Subject IDs, groups,
key IDs and assertion IDs use Core's bounded safe-label character profile.

The verifier owns its HTTPS transport: TLS 1.2 minimum, normal certificate and
hostname validation, optional cloned custom CA roots, no environment proxy,
redirects, TLS bypass or token-selected endpoint. Requests have a five-second
timeout, 16 KiB response headers, 64 KiB bodies and at most 32 keys. Operators must
also apply deployment egress rules; the explicit endpoint is not an OS firewall.
All verification, signature and claim comparisons are fail closed. Tokens live
at most 15 minutes with no positive clock-skew allowance.

JWKS cache lifetime is operator-bounded to one minute, shortened by HTTP
`max-age` and `Age`. Refreshes are limited to once per second. Unknown rollover
keys may cause a refresh; expired cached keys cannot rescue a failed refresh.
Within a valid cache window a previously fetched key can still verify during an
IdP outage, subject to the mandatory current revocation checks. Emergency
revocation must therefore enter the durable key-revocation callback immediately;
removing a remote JWKS key alone takes up to the configured cache lifetime.
`no-cache`/`no-store` responses are usable for the current verification only.

## Local test signer and lifecycle

`SigningBackend` isolates signing/publication from verification. A production
issuer normally manages its own keys in its HSM/KMS; a future Core-hosted issuer
would require a reviewed adapter to that boundary. Existing vault adapters only
retrieve credentials and are not silently repurposed as signing services.

`OpenLocalKeyRing` is a Linux-only synthetic test backend. Its caller supplies a
private 0700 directory, key lifetime (at most 24 hours), rotation interval shorter
than lifetime and overlap grace (at most 15 minutes). RSA private keys remain in
0600 `issuer-state.json`, never in exported metadata, audit, Proof or normal
backups. **These local test private keys are not encrypted at rest.** This backend
is not an approved customer or production key store. Production HSM/KMS,
encryption, ownership and recovery qualification remain required.

A Linux advisory file lock allows one process to own the backend; the kernel
releases it on process exit. Other platforms fail closed. `RotateDue` is a
caller-driven scheduled rotation hook, not a hidden scheduler. Normal rotation
drops the old private key and publishes the old public key only through grace.
Emergency rotation revokes all older keys, including prior overlap keys.
Individual revocation immediately prevents signing and verification. Unknown,
revoked, expired and post-grace key IDs deny. Restart preserves active key,
revocation, public metadata and audit history. The bounded backend retains at most
64 historical keys and 256 lifecycle events, then refuses further mutation;
production history archival requires a separate reviewed backend.

State and lifecycle audit are written together to a private temporary file,
fsynced, atomically renamed, then the directory is fsynced. A leftover
`issuer-state.next`, malformed state, unsafe file permissions, symlink state,
or missing key material causes startup to fail closed. A failed directory sync
poisons that instance. Repair requires the key owner to inspect the interrupted
state, retain diagnostic custody, restore the last trusted issuer state in an
isolated test directory, and revoke/reissue uncertain tokens before resumption.
The key API does not silently discard partial files or reset lost state.

`Metadata()` returns a versioned public-only `KeySnapshot` with key IDs,
creation/expiry/grace/revocation, public JWKS and lifecycle events. It can be
backed up/restored as verification metadata, but cannot restore signing authority.
General Core backup must exclude the private issuer directory. Private-key
recovery requires the production IdP/HSM procedure and independent approval;
copying an old state file can roll back revocations and is not a supported
operational restore procedure.

## Validation and classification boundary

Focused tests exercise valid tokens, issuer/audience/signature/time/scope/kind/
role/group failures, missing and tampered claims, unknown keys, key rollover,
stale JWKS and issuer failure, TLS trust rejection, revoked users/assertions/keys,
audit failure and concurrent verification. Lifecycle tests exercise scheduled and
emergency rotation, overlap, expiry, revocation, restart, exclusive ownership,
public metadata backup without private material, unsafe/partial state rejection,
and immediate rejection of emergency-revoked keys despite a populated cache.
Tests use generated synthetic keys and disposable loopback TLS servers.

Passing these tests supports `PRODUCTION_IDENTITY_INTERFACE_VALIDATED` for this
explicit profile and local test path. It does not establish a live enterprise
IdP, OIDC login flow, HSM/KMS implementation, production enrollment/revocation
feed, production availability or deployment readiness. Exact command results and
counts belong to the current run evidence, not this design description.

Primary references checked for this adapter: [JWT, RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html),
[JWK, RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html),
[RS256/JWA, RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html), and
[JWT security practices, RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html).
