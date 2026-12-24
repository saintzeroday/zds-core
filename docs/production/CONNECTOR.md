# Authenticated local configuration connector

The existing `LoopbackHTTPBackend` and `connector/localconfig` collector support a
trusted HTTPS profile through `NewAuthenticatedLoopbackHTTPBackend`. This is the
same bounded config protocol and remediation/verification path used by staging.
The legacy constructors remain HTTP-only. HTTPS requires a CA pool, credential
reference resolver, tenant and environment binding, Authority callback, audit
recorder and privacy/egress guard. None may be omitted. There is no generic URL
fetcher, new connector registry, or discovery/scan capability.

The only endpoint shape is `https://127.0.0.1:PORT/config`, exactly configured by
the trusted host. DNS aliases, other addresses, userinfo, queries, alternate
paths, redirects and proxy configuration are rejected. The dedicated transport
verifies the certificate chain and numeric hostname, uses TLS 1.2 or later,
clones configured roots and bounds connection, handshake, response-header and
whole-request time to two seconds. Responses have an 8 KiB header limit and a
4097-byte read ceiling; config decoding rejects oversized or noncanonical input.
No HTTP retry or automatic rate-limit replay is performed. Each PUT execution
claim is consumed before network I/O; an uncertain outcome cannot repeat that
side effect through the same execution environment.

`AuthenticatedLoopbackConfig` contains only a credential reference. The trusted
resolver returns a scoped `ConnectorCredential` wrapping the existing
`vault.Credential`; the password is used transiently as an RFC 6750 bearer token.
Every GET and PUT performs a fresh resolution, checks reference, exact endpoint,
tenant, environment, revocation and mandatory expiry, then sends only after
Authority and privacy approval. Resolver implementations must honor cancellation
and consult current revocation state. Rotation takes effect on the next request;
revocation prevents future requests, but cannot retract an already sent request.
Exact copies of the resolved token are rejected in config bodies and readback,
including otherwise canonical service responses that reflect credentials.
No long-lived secret cache is provided. Host configuration must supply a secure
resolver, and production secret-manager qualification remains outstanding.

Authority binds caller identity/environment/task/method in a host-owned callback;
Guardian also pins remediation task and destination. Privacy inspects both
request and readback. Both fail closed before unauthorized network acquisition.
The collector checks tenant-owned assets, stores secret-screened canonical
observations and hashes, and adds authenticated HTTPS/environment/endpoint-hash
provenance while preserving established finding fingerprints. Collection does
not independently close findings.

Audit completion records contain method, trusted environment and a bounded
category: ok, policy_denied, credential_denied, authentication_rejected,
tls_verification, timeout, cancelled, rate_limited, partial_response,
malformed_response, response_status, or request_failed. Existing egress evidence
includes destination and payload digests. Credentials, raw errors and response
bodies are excluded from these records. Runtime health/disable/circuit-breaking
continues to belong to the existing host runtime, not a duplicate scheduler.

Qualification tests use disposable local TLS services and synthetic credentials.
Coverage includes auth success/failure, rotation, revocation, expiry, missing
expiry, wrong reference/tenant/environment/endpoint, header injection, unavailable
resolver, Authority/privacy denial before network, untrusted CA, hostname
failure, redirect exclusion, timeout, partial/malformed/oversized replies, status
and rate limits, single PUT claim, independent readback, audit secret exclusion,
credential reflection exclusion, and authenticated collector provenance. Exact command results belong in the
run-local validation evidence. The supported classification after those checks
pass is `QUALIFIED_TEST_CONNECTOR`, not a production connector qualification.
