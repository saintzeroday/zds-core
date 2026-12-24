#!/usr/bin/env bash
#
# run-edrhook.sh - clean vs dirty EDR-hook baseline diff over two memory images.
#
# Usage:
#   run-edrhook.sh <clean.raw> <dirty.raw> [edr_process_name]
#
# For each image it runs windows.pslist, windows.malfind, windows.handles, and
# windows.edrhook, writes outputs under runs/, then diffs the two edrhook
# verdicts and prints which image is INFECTED plus the offending process.
#
# Defensive DFIR only. Fails loudly if vol3 or an image is missing.
# Does not hardcode sample paths.

set -euo pipefail

# ---- locate paths ---------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="$SCRIPT_DIR"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
RUNS_DIR="${OUT_DIR:-$REPO_ROOT/runs}"

# ---- args -----------------------------------------------------------------
if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "usage: $(basename "$0") <clean.raw> <dirty.raw> [edr_process_name]" >&2
    exit 2
fi
CLEAN_IMG="$1"
DIRTY_IMG="$2"
EDR_PROC="${3:-}"

EDR_ARG=()
[[ -n "$EDR_PROC" ]] && EDR_ARG=(--edr-process "$EDR_PROC")

# ---- preflight: vol3 binary ----------------------------------------------
if command -v vol >/dev/null 2>&1; then
    VOL="vol"
elif command -v vol3 >/dev/null 2>&1; then
    VOL="vol3"
elif python3 -c "import volatility3" >/dev/null 2>&1; then
    VOL="python3 -m volatility3.cli"
else
    echo "ERROR: Volatility 3 not found. Install with: python3 -m pip install volatility3" >&2
    exit 1
fi

# ---- preflight: images exist and are readable -----------------------------
for img in "$CLEAN_IMG" "$DIRTY_IMG"; do
    [[ -f "$img" ]] || { echo "ERROR: image not found: $img" >&2; exit 1; }
    [[ -r "$img" ]] || { echo "ERROR: image not readable: $img" >&2; exit 1; }
done

mkdir -p "$RUNS_DIR"

# ---- run one image through all passes ------------------------------------
# args: <label> <image>; echoes the edrhook full-report path.
run_image() {
    local label="$1" img="$2"
    local base; base="$(basename "$img")"
    local prefix="$RUNS_DIR/edrhook_${label}_${base}"

    echo ">> [$label] $img" >&2

    echo "   .. windows.pslist" >&2
    $VOL -f "$img" windows.pslist  > "${prefix}.pslist.txt"  2>&1 \
        || echo "   !! pslist non-zero (see ${prefix}.pslist.txt)" >&2
    echo "   .. windows.malfind" >&2
    $VOL -f "$img" windows.malfind > "${prefix}.malfind.txt" 2>&1 \
        || echo "   !! malfind non-zero (see ${prefix}.malfind.txt)" >&2
    echo "   .. windows.unhooked_system_calls (EDR ntdll unhooking)" >&2
    $VOL -f "$img" windows.unhooked_system_calls > "${prefix}.unhooked.txt" 2>&1 \
        || echo "   !! unhooked_system_calls non-zero (see ${prefix}.unhooked.txt)" >&2
    echo "   .. windows.etwpatch (ETW tamper)" >&2
    $VOL -f "$img" windows.etwpatch > "${prefix}.etwpatch.txt" 2>&1 \
        || echo "   !! etwpatch non-zero (see ${prefix}.etwpatch.txt)" >&2
    echo "   .. windows.handles" >&2
    $VOL -f "$img" windows.handles > "${prefix}.handles.txt" 2>&1 \
        || echo "   !! handles non-zero (see ${prefix}.handles.txt)" >&2
    echo "   .. windows.edrhook (full)" >&2
    $VOL -p "$PLUGIN_DIR" -f "$img" windows.edrhook "${EDR_ARG[@]}" > "${prefix}.txt" 2>&1 \
        || echo "   !! edrhook non-zero (see ${prefix}.txt)" >&2
    echo "   .. windows.edrhook (verdict-only)" >&2
    # -r none so stdout is exactly one line: INFECTED or CLEAN.
    $VOL -r none -p "$PLUGIN_DIR" -f "$img" windows.edrhook --verdict-only "${EDR_ARG[@]}" \
        > "${prefix}.verdict.txt" 2>/dev/null || true

    echo "$prefix"
}

echo "== CLEAN baseline: $CLEAN_IMG =="
CLEAN_PREFIX="$(run_image clean "$CLEAN_IMG")"
echo "== DIRTY suspect:  $DIRTY_IMG =="
DIRTY_PREFIX="$(run_image dirty "$DIRTY_IMG")"

# ---- extract verdicts -----------------------------------------------------
extract_verdict() {
    local prefix="$1" v=""
    if [[ -s "${prefix}.verdict.txt" ]]; then
        v="$(grep -Eo 'INFECTED|CLEAN' "${prefix}.verdict.txt" | tail -n1 || true)"
    fi
    if [[ -z "$v" && -s "${prefix}.txt" ]]; then
        if grep -qw INFECTED "${prefix}.txt"; then v="INFECTED"
        elif grep -qw CLEAN "${prefix}.txt"; then v="CLEAN"; fi
    fi
    [[ -z "$v" ]] && v="UNKNOWN"
    echo "$v"
}

offenders() {
    grep -E 'injected_vad|inline_hook|handle_inject|remote_thread' "${1}.txt" 2>/dev/null || true
}

CLEAN_VERDICT="$(extract_verdict "$CLEAN_PREFIX")"
DIRTY_VERDICT="$(extract_verdict "$DIRTY_PREFIX")"

echo
echo "==================== EDR HOOK BASELINE DIFF ===================="
printf '  %-6s  %-10s  %s\n' "CLEAN" "$CLEAN_VERDICT" "$(basename "$CLEAN_IMG")"
printf '  %-6s  %-10s  %s\n' "DIRTY" "$DIRTY_VERDICT" "$(basename "$DIRTY_IMG")"
echo "---------------------------------------------------------------"

for pair in "clean|$CLEAN_PREFIX|$CLEAN_VERDICT" "dirty|$DIRTY_PREFIX|$DIRTY_VERDICT"; do
    IFS='|' read -r label prefix verdict <<<"$pair"
    if [[ "$verdict" == "INFECTED" ]]; then
        echo "  [$label] INFECTED - offending evidence:"
        off="$(offenders "$prefix")"
        if [[ -n "$off" ]]; then
            echo "$off" | sed 's/^/      /'
        else
            echo "      (verdict INFECTED but no evidence rows parsed; see ${prefix}.txt)"
        fi
    fi
done

echo "---------------------------------------------------------------"
if [[ "$CLEAN_VERDICT" == "$DIRTY_VERDICT" ]]; then
    echo "  NOTE: both images returned '$CLEAN_VERDICT' - no verdict delta."
else
    echo "  DELTA: clean='$CLEAN_VERDICT'  dirty='$DIRTY_VERDICT'"
    echo "  Rows present only in the dirty report are attributable to the intrusion:"
    diff <(sort "${CLEAN_PREFIX}.txt" 2>/dev/null) <(sort "${DIRTY_PREFIX}.txt" 2>/dev/null) \
        | grep '^>' | sed 's/^> /    /' || true
fi
echo "  Full outputs in: $RUNS_DIR"
echo "==============================================================="

if [[ "$CLEAN_VERDICT" == "UNKNOWN" || "$DIRTY_VERDICT" == "UNKNOWN" ]]; then
    echo "WARNING: at least one verdict was UNKNOWN (analysis may have failed)." >&2
    exit 3
fi
exit 0
