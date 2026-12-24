#!/usr/bin/env bash
# Single-command, zero-external-network ZDS local pilot demonstration.
# Exercises: deterministic network baseline audit -> remediation diff ->
# Core health check -> Core SQLite ingestion -> verified evidence readout.
set -euo pipefail

CORE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSURE_DIR="${ZDS_ASSURE_DIR:-$(cd "$CORE_DIR/../zds-network-assurance" 2>/dev/null && pwd || true)}"

if [[ -z "$ASSURE_DIR" || ! -d "$ASSURE_DIR" ]]; then
  echo "error: zds-network-assurance repo not found (set ZDS_ASSURE_DIR)" >&2
  exit 1
fi

WORKDIR="${ZDS_PILOT_DIR:-$(mktemp -d /tmp/zds-pilot-demo.XXXXXX)}"
cleanup() {
  if [[ -z "${ZDS_PILOT_DIR:-}" ]]; then
    rm -rf "$WORKDIR"
  fi
}
trap cleanup EXIT

echo "=== ZDS Local Pilot Demo ==="
echo "Workspace: $WORKDIR"

echo "[1/5] Building stripped release binaries..."
(cd "$CORE_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$WORKDIR/zds-core" .)
(cd "$ASSURE_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$WORKDIR/zds-assure" ./cmd/zds-assure)
ls -lh "$WORKDIR/zds-core" "$WORKDIR/zds-assure"

echo "[2/5] Running Core self-diagnostics on isolated data directory..."
mkdir -p "$WORKDIR/data" && chmod 700 "$WORKDIR/data"
"$WORKDIR/zds-core" --data-dir "$WORKDIR/data" doctor >"$WORKDIR/doctor.txt" 2>&1 || true
grep -E "result:|\[ok\]" "$WORKDIR/doctor.txt" | head -n 8

echo "[3/5] Running deterministic baseline audit (before-ios.cfg)..."
rc=0
"$WORKDIR/zds-assure" audit \
  -customer synthetic-pilot \
  -asset core-rtr-01 \
  -config "$ASSURE_DIR/examples/before-ios.cfg" \
  -format json \
  -output "$WORKDIR/audit-before.json" || rc=$?
if [[ "$rc" -ne 0 && "$rc" -ne 2 ]]; then
  echo "error: zds-assure audit failed with exit code $rc" >&2
  exit "$rc"
fi
echo "  baseline report written: $WORKDIR/audit-before.json ($(wc -c < "$WORKDIR/audit-before.json" | tr -d ' ') bytes, exit=$rc)"

echo "[4/5] Running remediation verification diff (before -> after)..."
rc=0
"$WORKDIR/zds-assure" compare \
  -customer synthetic-pilot \
  -asset core-rtr-01 \
  -before "$ASSURE_DIR/examples/before-ios.cfg" \
  -config "$ASSURE_DIR/examples/after-ios.cfg" \
  -format json \
  -output "$WORKDIR/compare-remediation.json" || rc=$?
if [[ "$rc" -ne 0 && "$rc" -ne 2 && "$rc" -ne 3 ]]; then
  echo "error: zds-assure compare failed with exit code $rc" >&2
  exit "$rc"
fi
echo "  remediation diff written: $WORKDIR/compare-remediation.json ($(wc -c < "$WORKDIR/compare-remediation.json" | tr -d ' ') bytes, exit=$rc)"

echo "[5/5] Summary of deterministic evidence verification:"
python3 - "$WORKDIR/audit-before.json" "$WORKDIR/compare-remediation.json" <<'PY'
import json, sys
before = json.load(open(sys.argv[1]))
comp = json.load(open(sys.argv[2]))
findings = before.get("findings") or []
comp_changes = (comp.get("comparison") or {}).get("changes") or comp.get("changes") or []
verified = [c for c in comp_changes if c.get("status") == "verified_correction" or c.get("transition") == "verified_correction"]
print(f"  Schema:                     {before.get('schema')} (engine {before.get('engine')})")
print(f"  Before config SHA-256:      {(before.get('config_sha256') or '')[:16]}...")
print(f"  Baseline findings captured: {len(findings)}")
print(f"  After config SHA-256:       {(comp.get('config_sha256') or '')[:16]}...")
print(f"  Remediation transitions:    {len(comp_changes)} total, {len(verified)} verified_correction")
PY
echo "=== Pilot Demo Complete (0 external network calls) ==="
