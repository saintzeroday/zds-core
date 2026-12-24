# Performance verification

The local portfolio standard is
`~/projects/ZDS-PERFORMANCE-LAB/section20/STANDARD.md`. Its inventory, metric
definitions, evidence and component budgets are in that directory. No timing gate
or production configuration is enabled by this change.

Run `scripts/performance-check.sh` for deterministic aggregate capacity,
cancellation/cleanup/policy tests and eight native benchmark repetitions. Ordinary
`go test ./...` also discovers these tests. Use `go test -race ./pkg/execution
./workflow -run '^TestResourcePool|^TestIsolated'` after concurrency changes.
Whole-repository build, vet and tests remain required; focused performance checks
do not replace them or establish live model/container functionality.

The Section 20 continuation qualified the complete Go suite (88 tested packages)
on native Linux with a private home and elevated privileges inside a disposable
VM. Existing isolation tests passed without changing their flags or production
stderr handling. The guest's unprivileged-userns policy and Docker's nested
mount/proc policy reject required operations in the other tested profiles. Those
failures remain evidence of unsupported environments, not permission for an
unsandboxed fallback. The fixture result is not rootless or production rollout
qualification. Details are in the portfolio `section20/continuation/REPORT.md`.

The continuation also passed the explicitly opted-in `TestPodmanLive` using the
real rootless backend, a preloaded immutable fixture image and a delegated user
scope. The plain SSH launch path lacked cgroup permissions and failed closed.
The delegated run verified configured CPU/memory/PID/swap/workspace ceilings,
network isolation, capabilities, credential exclusion, output limits, artifact
collection and cleanup. No runtime image pull, rootful fallback or disabled limit
was used. Resolve and pin the image ID from the execution runtime after preload;
an import may produce a different identity from the image-builder ID.

Use one trusted `execution.ResourcePool` across managers belonging to a host
service. `workflow.IsolatedExecutionAction.Resources` accepts that pool.
`Manager.RunWithResources` preserves existing Guardian/backend enforcement and
returns `ErrCapacity` without queueing when full. The CLI's optional
`--host-capacity FILE` checks a process-local ceiling. Independent processes do
not share reservations. Failed environment cleanup retains the reservation until
the trusted host is reconciled; do not blindly reset capacity after failures.

CPU/memory/workspace reservations are not measured CPU/RSS/disk I/O. Actual
container enforcement, durable scheduling and host-crash reconciliation remain
separate requirements. Benchmark before/after on equivalent fixtures, store raw
samples/source hashes, and do not compare unrelated memory metrics.
