# Malcolm in ZDS Core

The **Malcolm** navigation item opens `/malcolm`, beside CALDERA. It uses Core's
existing login and customer selection. Malcolm remains an optional local upstream
installation; Core retains its embedded SQLite database and normal findings/report
workflow. Neither REA nor a model provider participates in processing evidence.

## Why use upstream Malcolm

Use the maintained upstream suite with a ZDS adapter. Malcolm combines packet
processing, Zeek logs, Suricata detections, Arkime investigation and search. INL
describes it as a CISA collaboration for network analysis, including industrial
control systems: [INL Malcolm overview](https://inl.gov/national-security/ics-malcolm/).
Rebuilding that pipeline with Reverse Engineer Everything would create a large
maintenance and compatibility burden without a demonstrated benefit for ZDS.
REA can help inspect integration contracts or evaluate a future measured gap.

This integration pins the **CISA repository** release
[v26.10.0](https://github.com/cisagov/Malcolm/releases/tag/v26.10.0), commit
`c6160d8e3101c017a45df9d40504ece3da047f43`. The INL repository uses its own commit
identity for the same release name; do not substitute a tag from another remote.

## Import an existing analysis

1. Select the customer in ZDS and an existing asset belonging to that customer.
2. Export a complete `/mapi/document` response from Malcolm. On `/malcolm`, select
   the asset and upload that JSON using **Import into selected customer**.
3. The result shows the source engine, endpoints, observation time, transport,
   Suricata detection, Community ID and Zeek UID when present. **View customer findings** opens normal
   Findings; alert findings are included in Core's existing report queries.
4. Download the original export from the import detail. The stored SHA-256 is
   verified before download. Import history survives application restarts.

The import is atomic and restricted to the selected tenant and an existing asset.
Every source/destination pair must involve that asset's IP. The browser form also
binds the selected customer so a customer switch in another tab cannot silently
retarget the upload. Imported addresses do not create assets or establish asset
ownership. Core's existing global asset-IP uniqueness limitation is unchanged.

Network observations are stored as evidence. Only explicit `suricata.alert`
documents produce findings, using ECS `rule.name` and `rule.id` from Malcolm's
normalizer. Legacy EVE-shaped signature fields are also accepted; conflicting
identities are rejected. Severity maps 1/2/3/4 to high/medium/low/info. No CVSS
score, confirmed compromise or vulnerability finding is inferred from an alert.

## Local service connection

Configure these operator-owned environment variables when starting Core:

| Variable | Meaning |
|---|---|
| `ZDS_MALCOLM_URL` | HTTPS URL with a numeric loopback IP, e.g. `https://127.0.0.1:8444` |
| `ZDS_MALCOLM_USERNAME` | Dedicated Malcolm account for API reads |
| `ZDS_MALCOLM_PASSWORD` | That account's password, supplied through the local service's secret configuration |
| `ZDS_MALCOLM_CA_FILE` | Optional PEM CA certificate for an internally issued server certificate |

Do not put passwords in the URL or command arguments. Certificate chain and IP
identity verification remain enabled; the certificate must cover the selected
loopback IP. Core uses no environment HTTP proxy, follows no redirects, forwards
no browser cookies or Core API keys, and has no generic upstream proxy. The only
requests are `GET /mapi/version`, `/mapi/ready` and `/mapi/document`.

The page shows the upstream version and indexing-service readiness. This API
check does not establish that all capture workers have connected. For the managed
research runtime, wait for `manage.py start` to report all offline consumers
connected before uploading. `manage.py wait-ready` repeats that transport check
after a worker restart. Notifications are not replayed to late subscribers; this
startup check is not a durable queue or a guarantee against later worker failure.

**Open Malcolm** opens its
normal interface in a separate tab for PCAP upload, Arkime session investigation
and dashboards. This URL refers to the browser's machine, so use a browser on the
Core host. It is deliberately not an unauthenticated iframe or management proxy.

The prepared Mac workspace also supports **Start Malcolm**, **Check capture
workers** and **Stop Malcolm** directly on this page. Startup brings up the
dedicated VM if needed, uses already-cached images and waits for the three offline
workers. Stop preserves captures and leaves the VM available. These controls use
the same signed-in local-browser boundary as imports. Progress updates in place;
subprocess output and credentials are never rendered.

The host operator selects the prepared workspace with optional
`ZDS_MALCOLM_WORKSPACE` (default `~/projects/zds-malcolm`). Optional
`ZDS_MALCOLM_RUNTIME_HOME` selects the account home used for Colima/Docker when Core
uses an isolated home directory. The companion's `core-run` sets both automatically.
Controls require the prepared `https://127.0.0.1:8444` connection, the reviewed
manager script hash and its private Python environment. The helper verifies the
actual dedicated Unix socket, fixes the analysis profile, and serializes runtime
mutations across processes. It does not expose arbitrary commands, installation,
image downloads or live interface capture. The script pin does not attest its
interpreter or dependencies.

For a review app with saved synthetic evidence, run the companion's
`open_review.py` after installing its pinned `requirements-review.txt`. It creates
a new private Core database and fresh key, and opens a separate Chrome profile.
Core uses `http://localhost:8443`; Malcolm uses `https://127.0.0.1:8444`, keeping
Core's host-only session cookie on its own browser hostname. The review profile
uses the generated certificate's public-key pin and the fresh upstream account;
system certificate trust and the installed Core binary are preserved.

**Retrieve and import** queries an explicitly selected asset, source/destination
direction and fixed RFC3339 time range of up to 24 hours. Different Malcolm filter
fields are ANDed, so source and destination directions are separate searches.
Each lookup requests exact totals and at most 500 records. A search exceeding
the limit must be narrowed. There is no background polling or automatic traffic
capture. Upstream readiness checks can be degraded while historical searches work.
The results page retains the submitted asset, direction and time range; a failed
search also retains valid selections so they can be corrected and retried.

Browser imports require an authenticated session on the Core host, same origin,
CSRF token and direct loopback peer. API-key-only requests cannot import. Reads
and downloads use Core's existing dashboard authentication and tenant selection.
Local service health is shared host information; imported evidence is tenant
scoped. A shared Malcolm backend does not gain per-customer isolation from Core.

## CLI

```sh
zds-core malcolm status
zds-core --db /path/to/core.db malcolm import --tenant 1 --asset 7 --input export.json
zds-core --db /path/to/core.db malcolm sync --tenant 1 --asset 7 \
  --direction destination --from 2026-11-10T12:00:00Z --to 2026-11-10T13:00:00Z
```

Explicit tenant and asset IDs are required. Commands return JSON summaries,
never upstream credentials. CLI imports are local operator actions; they do not
require a browser session. An exported assertion is not an authenticated sensor
receipt merely because a local operator imports it.

## Limits and identity

Exports must be UTF-8 JSON, at most 8 MiB, 500 documents, 32 nesting levels and
256 KiB per source document. Duplicate JSON keys, duplicate document identities,
malformed network data, unknown counts, partial pages, shard failures and timed-out
responses are rejected. All matches must be in the export: `total.relation=eq`,
`total.value=len(results)`, known successful shard counts and `timed_out=false`.
This establishes completeness of that search response, not sensor coverage or a
point-in-time snapshot across multiple searches.

Observed time prefers native network/Arkime `firstPacket` epoch milliseconds;
Arkime's numeric `@timestamp` can be indexing time. When `firstPacket` is absent,
RFC3339 `@timestamp` or numeric epoch milliseconds are accepted. Fractional
milliseconds and out-of-range epochs are rejected rather than rounded.
Transport accepts scalar or unambiguous array-valued ECS fields. Native Arkime
IP protocol 6/17 supplies TCP/UDP when the transport field is absent. Conflicting
or malformed transport assertions are rejected; unknown protocols stay unknown.
Numeric timestamp tokens are bounded to 64 characters and decimal exponents
between -128 and 128 before exact conversion. Native integer, `.0` and scientific
epoch-millisecond forms remain accepted; pathological arithmetic is rejected.

The original response is stored with its byte hash. Source JSON is canonicalized
for each identity `(tenant, asset, _index, _id)`. Repeated documents reuse the
existing records/findings even if an export is reformatted. Changed source under
an existing identity rejects the entire import and preserves the original.
The sole exception is a valid `event.ingested` timestamp: Malcolm can replay that
processing metadata after restart. ZDS preserves the new complete export as a
separate hashed batch, keeps the first document and finding unchanged, and
reports `metadata_refreshes` in the CLI summary. Every other source field must
match. Captured packet/session facts, rule details and alert severity stay strict.
A valid empty search records zero observations; it does not certify security.

## Upstream preparation

```sh
python3 scripts/malcolm-upstream.py prepare
python3 scripts/malcolm-upstream.py verify
```

Default checkout: `projects/zds-malcolm/upstream`, alongside the existing
`projects/zds-caldera`. Existing checkouts are never replaced or reset. The
compatibility baseline is v26.10.0 at
`c6160d8e3101c017a45df9d40504ece3da047f43`; the preparation helper verifies the
revision and tracked tree. This is a source identity check, not a signed release
or container supply-chain attestation.

Use the pinned upstream's `docs/quickstart.md`, `docs/host-config-macos.md` and
`docs/system-requirements.md` for installation. Allocate at least 8 cores/24 GB RAM
to the container host. Use the native ARM64 images on this Mac. Keep the analyst
HTTPS listener bound to loopback, avoid exposing backend ports, and leave live
capture profiles disabled for offline analysis. Configure credentials and trusted
certificates through upstream's supported setup. Starting the prepared VM requires
the operator's explicit Start action. Interface monitoring and SPAN/TAP setup
remain separate deployment work.

Upstream and its containers are independently licensed. Malcolm's own Apache 2.0
license/NOTICE and third-party terms, including JA4+, must be considered before
redistribution. Core distributes this adapter and documentation, not upstream
images or source. The prepared checkout retains its upstream license files.

See [implementation plan](MALCOLM_PLAN.md) and
[validation evidence and limitations](MALCOLM_VALIDATION.md).
