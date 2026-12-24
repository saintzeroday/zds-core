# Saved EASM intelligence bridge — local Core candidate

September 23, 2026, TASK-0026 visible04. Selected source adaptation from
`3036067bcaf6517cc0cc3241a5842f3be55479eb` into the preserved Core candidate
`e2bb5eeda2d6bd9bdcba982d28930b853c615a0a` plus its complete dirty work and
accepted descendants. Local candidate only; parent independent acceptance pending.
The September 9 branch documents are historical implementation evidence, not
current test proof, runtime authority, or permission to activate providers.

## Result

Existing Core EASM asset → Investigate → Capture saved record → historical graph
→ selected entity → observations, provider times, import time and evidence hashes.
This is the existing Core login, tenant selection, embedded web server, SQLite
store and audit system. No additional product menu, provider client, background
collector or database was introduced.

A capture reads the selected EASM row and any Shodan response already saved in
its `shodan_data`. It makes zero external requests. It does not invoke discovery,
resolve DNS, perform a scan, read a credential, change an asset, or promote a CVE.
The row remains authoritative for inventory identity; `CoreAsset` nodes link to
its existing ID. Deleting the source row does not remove captured history.

## Reused and adapted code

- Core: `easm.ExternalAsset`, `store.DB`, auth/session/tenant/module controls,
  `audit_events`, embedded web templates/static assets, existing `/easm` page.
- Separate Graph app at `f04f57c`: original normalized models and pure Shodan JSON
  normalization, adapted under `intelligence/`. Its HTTP client, local login,
  provider broker, separate database and local policy were not imported.
- Cytoscape.js v3.34.3, pinned original asset from the separately validated app;
  MIT notice at `web/static/CYTOSCAPE-LICENSE`. Library SHA256:
  `5f3b5b529546d5af1fc5628590af033b74511a5b6f789f5f4682845863228b91`.
- No Go dependency or vendor changes. No proprietary implementation copied.

The existing Core online Shodan clients remain unchanged in this first bridge.
Their configuration overlap and planned reconciliation are documented in the
capability map. The new `intelligence/shodan.go` is a parser, not another client.

## Evidence semantics

Snapshots contain normalized graph JSON, not a second asset inventory. Fields
selected from a Core row have `IMPORTED_RECORD` confidence. Address and hostname
co-occurrence become RECORDS_ADDRESS/RECORDS_HOSTNAME claims, never fabricated
DNS RESOLVES_TO observations. No organization ownership is inferred.

Saved Shodan data preserves host and per-banner provider timestamps where present;
missing or malformed times remain unknown. Organization names remain candidates.
All CVE indications, including upstream verified flags, remain
`PROVIDER INDICATION — NOT VALIDATED`. The existing Core findings table is untouched.

Neither asset last_seen nor capture time establishes original retrieval time.
Imported evidence therefore has an unknown retrieval time (zero Go time on the
JSON contract, rendered Unknown) and a separate imported_at. Original last_seen
is an explicit Core-row attribute, not a provider observation time.

Evidence hashes describe the selected canonical Core record projection or the
original saved Shodan bytes. Raw Shodan bytes are not duplicated or exposed by
this graph API. Core projection bytes are also not retained: its hash describes
what was normalized, not a recoverable raw artifact. Existing source retention
and provider-rights constraints still apply. Graph data remains internal; no
export, external AI submission or redistribution is introduced.

Evidence/observation IDs are stable for equal source content. Importing unchanged
records adds no snapshot or observations. Changed data appends a new immutable
snapshot. Union views retain the first import time for identical evidence and
preserve disagreeing claims from changed evidence. The history selector can
show one snapshot. Independent provider corroboration and identity review remain
future capabilities; confidence is categorical, not an invented probability.

## Persistence, bounds and rollback

The already accepted embedded migration 37 adds only `intelligence_snapshots` and its UPDATE-prevention trigger
to the existing versioned Core store. This adoption adds no migration and leaves migrations 37–39 and their registration unchanged.
The composite tenant/asset/snapshot key
and unique source-version hash scope custody. No existing rows are rewritten.
The store normalizes trusted database reads, accepts no arbitrary graph payload
from HTTP, and atomically commits the snapshot with an existing Core audit row.
Audit insertion failure rolls back the capture. A reproduced COMMIT failure now returns created=false together with the error.
Independent DB-handle contention tests permit honest SQLITE_BUSY failures and
verify committed success, deduplication on retry, and one custody audit per snapshot.
Cross-process idempotency is not claimed. The generic request audit remains
an additional best-effort record; it is not the snapshot custody mechanism.

Limits: 2 MiB saved Shodan response, 128 banners, 300 entities/1500 observations
per capture, 2 MiB serialized snapshot, 16 versions per asset and 256 snapshots
per tenant. Duplicate captures do not consume capacity. At a limit the operation
fails explicitly; it never silently prunes evidence. Cross-investigation graph
indexes and large graph scale have not been implemented or benchmarked.

Current tests cover fresh/prior36/actual37/authority38 coexistence through version39,
including reopen. The original v36 preservation test remains, expecting version39.
Production rollback has not been exercised. For a future approved rollout,
preserve the pre-upgrade database and the post-upgrade evidence separately;
rollback uses the known prior executable/database pair. Do not drop the new table
or edit schema_migrations in place as a shortcut. Other branches and the original
separate app remain available; no branch was superseded or deleted here.

## Authorization

API authentication uses Core's existing middleware. Named users are pinned to
their stored tenant for access and request audit; an arbitrary X-Tenant-ID header
cannot reassign them. Current session and JWT tests also exercise existing EASM access and audit binding. Shared operator API-key/web sessions retain selected-customer behavior.
Core permissions permit EASM reads and restrict capture to roles with EASM create
permission. The EASM module must be enabled. Legacy no-auth mode cannot invoke
these endpoints.

Capture requires `X-ZDS-Intelligence: snapshot`. Browser web sessions additionally
require the existing session-bound X-CSRF-Token; foreign Origin/Fetch-Site is
rejected. No CORS exception is added. Tenant/actor never come from the JSON body.
This is tenant-shared asset evidence, not a private per-analyst investigation.

The online Guardian adapter is still absent. This bridge only transforms records
already held in Core; it does not add an online execution profile or expand scope.
Public free-assessment leads have no tenant ownership, so they were deliberately
excluded after inspection. A reviewed assignment/transfer boundary is needed
before assessment-to-investigation ingestion can be implemented safely.

## API and UI

- GET `/easm/graph/{id}`: Core page reached by Investigate on an existing EASM row.
- POST `/api/v1/easm/assets/{id}/intelligence`: no body; capture saved record.
  201 created, 200 identical record, 401 unauthenticated, 403 denied, 404 missing
  or another tenant, 409 capacity, 422 unsupported/invalid saved evidence.
- GET same API path: normalized union graph; optional `?snapshot={id}` selects
  one historical version. Reads are tenant-scoped and no-store.
- No enrichment/pivot endpoint or provider credential setting is added.

## Remaining work

Shared online Shodan configuration, durable provider budgets/cache custody,
online Guardian admission, actual provider verification, tenant-owned assessment
transfer, graph-to-report/AI consumption, general investigations/notes/permissions,
retention and review workflows, and canonical normalized graph tables remain
future work. The separate demo still has capabilities not yet brought into Core.
This is a locally tested consolidation bridge, not completion of the entire
Intelligence Plane or a claim that every catalogued ZDS module works live.

Validation evidence and current-session results are in
[VALIDATION.md](VALIDATION.md). Production data, credentials, live target/provider
activity, push, merge and deployment were not used for this work.
