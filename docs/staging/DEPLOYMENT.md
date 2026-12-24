# Controlled staging profile

This profile packages the existing foreground Core binary for an isolated,
disposable Linux staging decision. It uses existing SQLite, Authority, Proof,
Assessment, connector registry and authentication boundaries. It installs no
service and requires no cloud, paid provider, production IdP or customer data.
Packaging is not deployment or a production-readiness claim. Final validation
and the explicit readiness decision belong in this wave's completion report.

The current root Dockerfile uses Go 1.25, downloads modules and exposes the broad
legacy server. The existing standalone release mechanism fits this narrower
profile: a vendored, static Linux/amd64 binary plus declarative local config,
fixtures, Graph dependency and a network-isolation launcher. The legacy Docker,
Compose/service and general `serve` behavior are not activated by this package.

## Build and artifact contents

`scripts/package-staging.py` builds with CGO disabled, `-mod=vendor`, `-trimpath`,
`-buildvcs=false`, an empty build ID and a version derived from the exact source
inventory. Module download and automatic toolchain switching are disabled.
The initial builder pin is the installed `go1.26.8-X:nodwarf5`; another approved
Go 1.26 patch/toolchain requires an explicit `--go-version` pin and fresh
reproducibility validation. This is not an automatic floating-version build.

Example build, operated by Codex or the staging operator after source freeze:

```sh
python3 scripts/package-staging.py \
  --output /absolute/run/artifacts/zds-core-staging.tar.gz \
  --graph /absolute/run/orchestration/project-graph/project_graph.py \
  --catalog /absolute/run/orchestration/project-graph/capabilities.json \
  --cache /tmp/zds-staging-package-go-cache \
  --verify-reproducible
```

The output directory must already exist, must be outside the source checkout,
and the output archive must not exist. The optional reproducibility check builds
the binary in two distinct output directories and requires identical bytes.
Final wave validation also compares two independently emitted bundle archives.
The script rejects source changes observed during its build. A package manifest
records the source HEAD and dirty status honestly; work built before local
commits is identified by its source inventory and binary hash.

The deterministic `.tar.gz` has a `zds-core-staging/` prefix. Sorted entries use
fixed timestamps, owners and permissions; gzip omits filename/time metadata.
It contains:

- `bin/zds-core` and `bin/staging-isolated`.
- Existing `graph/project_graph.py` and a reference capability catalog.
- Deployment instructions, safe sample shell values and connector limitations.
- A deterministic TEST-NET Nmap service fixture derived from the existing
  synthetic fixture, plus the existing synthetic Network Assurance report.
- The staging scenario runner when present in the reviewed source.
- `MANIFEST.json`, `SOURCE_SHA256.json` and `SHA256SUMS`.

The source inventory records nonignored Git source bytes and modes, excluding
credential/datastore filename suffixes; it is not a backup of runtime state.
Bundle checksums identify bytes, not a remote publisher or trust anchor.
Compare the archive hash with the independently retained review record before
extraction, then run `sha256sum -c SHA256SUMS` from the extracted bundle directory.
No issuer key, token map, JWT, database, live lock/task state, previous run state
or production credential is included.

## Admission and initialization

The current parent must run the existing Graph admission and ownership checks
against the actual reviewed source mapping and fresh task/lock state. The
packaged catalog is a reference snapshot with source paths, not portable live
ownership or automatic permission to create a competing capability. Relocation
requires explicit mapping reconciliation and a fresh admission record. The
staging scenario invokes this existing Graph dependency; it does not implement
a second registry or scheduler.

Initialization consumes the actual `ALLOW` record and its separately trusted
SHA256. It requires an existing empty absolute directory with private permissions
and rejects unsafe configuration. For example:

```sh
umask 077
mkdir -m 700 /absolute/disposable-staging-data
bin/zds-core staging init \
  --dir /absolute/disposable-staging-data \
  --graph-admission /absolute/run/evidence/staging-admission.json \
  --graph-sha256 TRUSTED_ADMISSION_SHA256 \
  --listen 127.0.0.1:18443 --target 127.0.0.1:18444
bin/zds-core staging check \
  --config /absolute/disposable-staging-data/staging.json
```

The generated `staging.json` is the authoritative declarative configuration.
`staging.env.example` is only optional shell convenience; Core does not load it.
The profile fixes tenant 1 and environment `staging-local`, numeric loopback
listeners, two approved import names and synthetic TEST-NET addresses. Importing
a report is local parsing; these TEST-NET addresses are never scanned or dialed.
The default data budget is 256 MiB. Changing an address to a wildcard, a hostname,
an unapproved import destination or a production environment fails validation.

Initialization mints a random staging issuer key and short-lived assertions into
private local files. They are not package inputs or sample credentials. Existing
Users distinguish human (1), service (2), agent (3) and runtime tool (4); trusted
policy determines roles, tenant and environment. Assertions expire after at most
15 minutes. `staging issue --config ...` is a trusted local operation while the
server is stopped, not an unauthenticated remote issuer. Never print assertions
or copy them into logs, shell arguments, reports or package artifacts.

## Startup, operation and shutdown

Linux runtime requirements are user/network namespaces plus the existing
`unshare`, `ip` and `setpriv` utilities. The wrapper creates a new network
namespace, enables only loopback, then drops bounding, inheritable and ambient
capabilities and sets no-new-privileges before executing the requested command.
Failure to establish isolation stops execution. It does not silently fall back
to host networking. This wrapper provides network isolation, not a filesystem,
process or hostile-code sandbox; only disposable fixture state is authorized.

For a foreground server:

```sh
bin/staging-isolated bin/zds-core staging serve \
  --config /absolute/disposable-staging-data/staging.json
```

Clients must run in that same namespace. The staging scenario runs the compiled
server and its clients together inside the wrapper. A host browser or client
cannot reach its loopback listeners from outside the namespace. Do not add port
forwarding or public exposure to make this demonstration accessible remotely.

The synthetic target is a separate unauthenticated loopback fixture inside the
same isolated namespace. It is trusted test input, not an authenticated external
service. Its only write accepts the fixed secure configuration; the staged API
requires the distinct identities described below.

The single binary validates private configuration/admission, opens existing
SQLite migrations and Proof ledger, restores identity/control/evidence state,
then starts the API and disposable target. There is no external Graph daemon or
second database to order. A second process cannot own the same staging directory.

`GET /livez` reports liveness and uptime. `GET /readyz` reports readiness using
current state and disk-budget checks. Startup/shutdown produce structured JSON
events; bounded identity, privacy, control and observation events use the
existing audit store. Authenticated human status is available at
`GET /api/v1/staging/status`. These checks establish this profile's health only.

Service assertions authorize collection/import routes; agent assertions authorize
proposal creation; human assertions authorize approval, workflow execution and
controls; the backend verifies its runtime-tool identity. Existing role and
Authority checks still govern effects. Staged routes have no anonymous or legacy
credential fallback. Imported bytes and local effects pass through the shared
privacy gate before authorization/effect/evidence persistence. Unknown classes
and secrets fail closed; permitted redaction/tokenization preserves bounded audit
provenance. The optional bounded token map exists only in process memory;
restart loses token restoration. This staged profile uses redaction by default.

The human control endpoint accepts bounded actions to disable an environment,
principal or connector, revoke an assertion, and open/reset a connector's circuit
breaker. Failure counts are durable and the breaker opens after three failures.
Operational control is not broad autonomous Operator authority. The only HTTP
remediation is the approved fixed change to the disposable loopback configuration.

Send SIGTERM or Ctrl-C to the foreground process for graceful shutdown. Wait for
process exit before issuing new credentials, exporting, backing up, restoring or
starting another instance. No automatic restart, user service or system service
is installed. An occupied port, invalid config, inaccessible ledger or failed
identity/audit dependency must be investigated from the bounded error category;
do not bypass the control to get a green health check.

## Persistence, evidence and recovery

Keep the entire private data directory together: `staging.json`, admission pin,
issuer/assertion files, control state, SQLite database and any WAL/SHM companions,
Proof ledger, target configuration and `evidence/`. The memory-only token map is
not a persisted file and cannot be backed up or restored. Private keys and
tokens are local staging credentials even though all content is synthetic.
Preserve permissions; do not attach this directory to a public issue or release.

After a clean stop, `staging export --config ...` creates an evidence artifact and
separate trusted pins. Validate without the database, ledger or network:

```sh
bin/zds-core staging verify \
  --artifact /absolute/export/export.json \
  --pins /absolute/trusted/trusted-pins.json
```

The verifier trusts the separately retained pins, not keys supplied by an
untrusted artifact. Keep original artifacts and pins with the independent
review evidence. Retention is explicit local storage; there is no automatic
upload, archival service, rotation or deletion policy in this profile. Disk
awareness rejects further operations at the configured budget; it does not
silently delete custody records.

Restart uses the same private directory, current controls and retained evidence.
At startup and readiness, the runtime verifies retained artifact inventory,
creation-time pins, live ledger receipts and the exact latest observation for each
source. An incomplete multi-file custody commit fails closed for offline inspection.
Persistence failures poison the current runtime and deny further effects.
Expired identities require fresh local issuance while stopped. Existing approval
and one-shot execution rules still apply; restart never grants a fresh authority
claim to replay an already claimed effect. The scenario separately establishes
observed clean restart and an idle SIGKILL followed by restart of the disposable
environment. It does not inject process death at every write boundary. This
document alone does not claim power-loss durability, remote disaster recovery
or production availability.

Rollback is offline and whole-state: stop and wait, preserve an immutable copy
of the current private directory, then restore the prior compatible binary
**and its matching complete stopped-state directory** as one unit. Do not copy
only the SQLite file, omit the Proof ledger, transplant individual keys, overwrite
a running directory or run an older binary against newer schema state. There is
no automatic reverse migration. Verify the restored configuration and offline
receipts, start within the isolated namespace, and check readiness before further
controlled work. Keep both versions and evidence until review accepts recovery.

This bounded profile does not supply a production IdP, external connector
certification, customer-data governance, internet-facing TLS termination,
multi-host deployment, production identity-issuer key lifecycle or operational ownership. SaintChain
already rotates its signing key per block; the exporter retains each creation-time
key after checking its receipt against the live ledger.
Those gaps remain distinct from the staging readiness decision.
