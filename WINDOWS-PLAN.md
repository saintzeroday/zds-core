# Plan B — Running all of zds-core on Windows

Goal: ship `zds-core.exe` and `zds-agent.exe` that run natively on Windows
machines (the primary target), with no C toolchain required to build them.

## TL;DR
There is exactly **one** real blocker: the SQLite driver uses CGO. Swap it for
the pure-Go driver and the whole thing cross-compiles to a single static `.exe`.
Everything else is packaging and polish.

---

## STATUS — 2026-06-02 (all phases implemented)

| Phase | Status |
|-------|--------|
| 1 — Remove CGO blocker (pure-Go SQLite) | ✅ done — `store/`, `eventstore/` on modernc; CGO-off tests pass |
| 2 — Parity on Linux | ✅ done — full suite (68/68) + race-clean against modernc |
| 2 — Live Windows VM smoke test | ⏳ **only remaining manual step** — run the `.exe` on a lab VM |
| 3 — Server as Windows service | ✅ done — `serve --install/--uninstall`, SCM handler, event log |
| 4 — Windows runtime correctness | ✅ done — `%ProgramData%\zds-core` data dir, artifacts under data dir, nmap `LookPath` guard, OS-aware FIM policy |
| 5 — Packaging | ✅ done — `scripts/build.sh` (8 signed-ready binaries + checksums), WiX MSI for server + agent, `scripts/sign-windows.ps1` |
| 6 — CI gate | ✅ done — `.github/workflows/ci.yml`: vet + full tests + 4-platform CGO-off build matrix + govulncheck |

Also completed alongside the Windows work:
- **macOS agent now builds** — `cmd/zds-agent/collect_darwin.go` implements all five
  collectors (sw_vers/sysctl/system_profiler/lsof/launchctl); parsers unit-tested.
- **EDR host-isolation wired** — `edr.EndpointIsolator` capability interface with real
  implementations for Wazuh, CrowdStrike, SentinelOne, and Defender; the workflow
  `isolate_host` action resolves host→endpoint-ID and isolates.

**The build is verified:** `go build ./...`, `go vet ./...`, `go test ./...` (68/68),
`-race` on changed packages, `govulncheck` (0 reachable), and CGO-off cross-builds of
both binaries for windows/amd64, linux/amd64, darwin/amd64, darwin/arm64 all pass.

The single thing not verifiable from a Linux dev box is a live run of the `.exe` on
Windows (Phase 2 smoke test) and a real Authenticode signing cert (Phase 5 — the one
paid, identity-verified external step). Everything else is built and green.

---

## Current state (verified 2026-06-02)

| Component | Windows status |
|-----------|----------------|
| `zds-agent.exe` | **Builds today** (`CGO_ENABLED=0 GOOS=windows`). Native process + netconn collectors (with owning-PID attribution), screen/input/terminal, and full Windows **service** support (`x/sys/windows/svc`, `eventlog`, `mgr`) already present. |
| `zds-core.exe` (server/CLI) | **Blocked** by CGO SQLite only. With `CGO_ENABLED=0` it *compiles* but the SQLite driver is silently not registered — it crashes at first DB open. |
| Web dashboard | Templates embedded; no separate blocker. |

So the agent is already Windows-ready. The plan is about the main binary.

---

## Phase 1 — Remove the CGO blocker (the actual unlock)

Swap `github.com/mattn/go-sqlite3` (CGO) → `modernc.org/sqlite` (pure Go,
already in the local module cache). **Two files** touch the driver:
`store/sqlite.go` and `eventstore/store.go`.

1. `go get modernc.org/sqlite@latest`
2. In both files:
   - blank import `_ "github.com/mattn/go-sqlite3"` → `_ "modernc.org/sqlite"`
   - `sql.Open("sqlite3", …)` → `sql.Open("sqlite", …)`
   - Translate the DSN — modernc uses `_pragma=` function syntax:
     - from: `?_journal_mode=WAL&_foreign_keys=on&_busy_timeout=5000`
     - to:   `?_pragma=journal_mode(WAL)&_pragma=foreign_keys(on)&_pragma=busy_timeout(5000)`
3. `go mod tidy && go mod vendor`
4. Build proof: `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o zds-core.exe .`
   — produces a **real working** static binary, no mingw, no gcc.

**Risk:** modernc is a faithful SQLite reimplementation; the inline migrations
(V1–V33) are standard SQL it supports identically. The dual-dialect layer in
`store/driver.go` already separates SQLite/Postgres syntax, so the surface is
contained. Main thing to watch: a few PRAGMAs and `busy_timeout` semantics.

## Phase 2 — Prove parity (do not skip)

- Run the **full suite on Linux** against modernc first: `go test ./... -count=1`.
  This is where any dialect drift surfaces — fix before touching Windows.
- Add a Windows smoke test: open a temp DB, run all migrations, insert + read on
  each core table, assert WAL + FK enforcement actually took effect.
- Run the suite under `-race` once more (the driver swap changes the SQL layer).

## Phase 3 — Windows packaging

- Build both: `…go build -o zds-core.exe .` and `…-o zds-agent.exe ./cmd/zds-agent`.
- Run the **server** as a Windows service: lift the agent's proven `svc.Run`
  pattern into a new `cmd/zds-core/service_windows.go` (install/start/stop via
  `mgr`), or ship with NSSM as an interim.
- Confirm `web/` assets are `//go:embed`-ed so it stays a single-file deploy.

## Phase 4 — Windows runtime correctness

- **Paths:** audit for hardcoded `/` separators; everything that builds a DB
  path or `runs/` artifact path must use `filepath.Join`. (Grep: `"runs/"`,
  string-concatenated paths.)
- **External tools:** the scanner shells out to `nmap`. On Windows it needs
  `nmap.exe` on PATH or bundled in the installer — document the dependency, or
  gate scan features that require it.
- **Privileges:** raw process-token reads and the agent service need Administrator;
  document and set the service to run as LocalSystem.

## Phase 5 — Distribution

- **Authenticode code-sign** both `.exe`s — unsigned binaries get blocked by
  SmartScreen and flagged by AV (especially an EDR agent).
- **Installer:** WiX/MSI (or a signed PowerShell installer) that drops the binary,
  registers the service, opens required firewall rules, and sets the data dir
  under `%ProgramData%\zds-core`.
- **Auto-update:** verify `update/update.go` resolves the Windows asset + replaces
  a running `.exe` correctly (Windows locks running executables — needs the
  rename-then-replace dance).

## Phase 6 — CI

- Add a `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` build gate so Windows never
  regresses.
- Add a Windows test job (GitHub Actions `windows-latest`) once Phase 1 lands.

---

## Sequencing

Phase 1 → 2 are the whole ballgame and are doable now; everything after is
packaging that can follow once the binary runs. Recommend executing Phase 1
immediately (contained: 2 files + dep swap), proving Phase 2 on Linux, then a
real run on a Windows VM from the lab.

## Out of scope here (tracked separately)

- **macOS agent binary**: `cmd/zds-agent` has no `collect_darwin.go`
  (systeminfo/software/ports/services/patches undefined on darwin). The
  process/netconn collectors are done; the rest of the mac agent is a separate effort.
- **EDR host-isolation action**: needs `IsolateEndpoint` across 4 vendor APIs
  (Defender/CrowdStrike/Wazuh/SentinelOne) — real integration work, needs creds.
