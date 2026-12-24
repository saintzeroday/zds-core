# Staging validation — September 24, 2026

Fresh source starts at `d228e214515cb3ace46cd57751656154f12f12fa` in the isolated
`codex/staging-readiness-20260924` clone. The original owner checkout and prior
accepted runtime wave remain preserved. This wave uses a new run namespace,
Graph admissions, task/worker/lock state and disposable fixture data.

## Final Go checks

The frozen Go source passed the following fresh checks with vendored dependencies,
`GOMAXPROCS=2`, `GOFLAGS='-mod=vendor -p=1'`, `GOPROXY=off`, `GOSUMDB=off`, and
`-count=1 -timeout=300s` for tests. Linux user/network namespaces preserve the
current UID, expose only loopback, drop capabilities and set no-new-privileges.

| Check | Passed entries | Skipped entries | Failed entries |
|---|---:|---:|---:|
| `go build ./...` | passed | — | 0 |
| `go vet ./...` | passed | — | 0 |
| Ordinary `go test ./...` | 4,651 across 85 packages | 11 | 0 |
| Focused tagged evaluation harness/migration | 15 | 0 | 0 |
| Focused `-race` across seven affected packages | 1,074 | 4 | 0 |
| Graph/controller Python checks | 116 distinct, across reconciled attempts | 0 | 0 final |

Counts include named subtests; repeated preliminary runs are not added to these
final totals. Four ordinary packages contain no test entries. The race packages
are `auth`, `connector/staging`, `pkg/egress`, `pkg/execution`, `pkg/operator`,
`api` and `cmd`. The tagged selection is
`^(TestEvalHarness_|TestEval_DatabaseMigration$)`; the broad tagged harness was
not run. The fresh startup/configuration/proof/recovery/API focused selection
also passed 96 entries before the final suite; those entries overlap final totals.

Ordinary skips are `TestRemoteAgainstDaemon`; three opt-in historical compiled
CLI tests (`TestNetworkAssessmentCompiledCLI`, `TestNetworkDriftCompiledCLI`,
`TestOperatorCompiledDiagnostic`); three real-memory-image fixtures
(`TestRealImageEnumeration`, `TestRealImageModules`, `TestRealImageInjected`);
`TestPodmanLive`; two opt-in repair container pilots (`TestRepairPodmanPilot`,
`TestRepairPodmanCandidateCannotSeeHostOrOtherCases`); and the subprocess-only
`TestRepairCrashHelper`. Race skips are the same three compiled CLI tests and
`TestPodmanLive`. These skips do not count as demonstrated integrations. The new
staging binary scenario runs separately; the prior local-runtime wave is not rerun.

## Runtime and security evidence

Compiled staging scenario 07 passed 54 checks: identity denial/separation,
control persistence, the collector and both imports, stored Asset/Finding ID
stability, denied out-of-scope and sensitive input, breaker behavior, idle SIGKILL
recovery, clean restart, retained baseline and proposal, later drift, human
approval, real remediation, replay denial, final assessment, durable assertion
revocation, offline receipt verification, evidence tamper denial and a secret
canary scan. Later package acceptance additionally checks namespace/capability
state and generated credential leakage, and uses both packaged import fixtures.

Unit/race coverage also exercises denied HTTP destinations, stale approval and
one-shot Authority, invalid configuration, identity audit/revocation, encoded
privacy bypasses, altered receipts, foreign-ledger substitution, missing or
corrupt trust/evidence, incomplete predecessor chains, stale latest-state pointers,
startup/readiness failure, and actual trust/state persistence failures. Exact
named outcomes remain in the JSON logs; these tests do not prove vulnerability
absence or authenticate the physical source of an imported report.

The reproducible bundle, two archive comparisons, binary hash, source inventory,
packaged launcher/fixture results, actual conflicting-owner Graph denial,
independent acceptance and final readiness decision are recorded outside the
source checkout in the run's `evidence/`, `reviews/`, `artifacts/` and final
completion report. Packaging is local only and is not publication or deployment.

## Corrections and limits

All failed attempts remain in the run. Initial integration compilation errors
were corrected. Scenario 02 exposed SaintChain's per-block signer rotation;
creation-time per-artifact pins now match verified live-ledger receipts. Scenario
01 used a relative Graph path; scenarios 03/05/06 used incorrect existing API
JSON field names. Those incomplete attempts are not counted as completed journeys.
Independent review found and fixed arbitrary workflow-event persistence, missing
startup custody checks, persistence-error health handling and insufficient
idempotency assertions. Documentation now describes the optional token map as
process memory, with no restoration after restart.

A preliminary ordinary run passed 4,631 entries but failed three nested model
isolation entries under root UID mapping. The unchanged isolation tests passed
all seven targeted entries with current-user mapping; the final complete suite
then passed as recorded above. Initial catalog tests failed twice on an owner-only
historical EASM path absent from the accepted clone; explicit parent reconciliation
and two targeted reruns resolved the current mapping. Two malformed negative
Graph fixtures were corrected before the actual conflicting-owner denial passed.

Recovery demonstrated clean shutdown, proposal restoration, idle process death,
and fail-closed incomplete custody. It does not establish arbitrary midwrite crash
repair, power-loss durability, HA or remote disaster recovery. Production IdP/key
lifecycle, customer-data approval, externally authenticated connector deployments,
TLS/public ingress, multi-host operations, operational ownership and native Windows
validation remain separate work. No paid provider, customer data, production
credentials, remote push or production deployment was used by this wave.
