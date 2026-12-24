#!/usr/bin/env bash
set -euo pipefail

# ZDS Core — Local VM Lab Validation Script
# Runs discovery, scanning, optional enrichment, and reports/exports.
# AD assessment and target-side state still require separate acceptance checks.
#
# Usage:
#   ./scripts/run-local-vm-validation.sh --binary /reviewed/zds-core --target 10.10.10.20
#   ZDS_BINARY=/reviewed/zds-core ZDS_TARGET=10.10.10.20 ./scripts/run-local-vm-validation.sh
#
# Configuration (env vars or flags):
#   ZDS_BINARY       - explicit reviewed executable path (required; never built here)
#   ZDS_OUTPUT_DIR   - new output directory (optional)
#   ZDS_TARGET       - CIDR range or host to scan (required)
#   ZDS_CONTEXT      - internal or external (default: internal)
#   ZDS_PORTS        - port list (default: nmap top 1000)
#   ZDS_WINRM_USER   - WinRM user for enrichment (optional)
#   ZDS_WINRM_PASS   - WinRM password for enrichment (optional)
#   ZDS_WINRM_INSECURE - use HTTP/5985 (default: true)
#   ZDS_NO_PING      - skip ICMP for hosts that block ping (default: false)
#   ZDS_DB           - database path (default: timestamped under output dir)

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BINARY="${ZDS_BINARY:-}"
TIMESTAMP="$(date +%Y%m%d_%H%M%S_%N)"
OUTPUT_DIR="${ZDS_OUTPUT_DIR:-$PROJECT_DIR/runs/local-vm-lab/$TIMESTAMP}"

# Parse flags (override env vars)
while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)   BINARY="${2:?--binary requires a path}"; shift 2 ;;
        --output-dir) OUTPUT_DIR="${2:?--output-dir requires a path}"; shift 2 ;;
        --target)   ZDS_TARGET="${2:?--target requires a target}"; shift 2 ;;
        --context)  ZDS_CONTEXT="${2:-}"; shift 2 ;;
        --ports)    ZDS_PORTS="${2:-}"; shift 2 ;;
        --user)     ZDS_WINRM_USER="${2:-}"; shift 2 ;;
        --password) echo "error: use ZDS_WINRM_PASS in the environment, not a password argument" >&2; exit 1 ;;
        --insecure) ZDS_WINRM_INSECURE="true"; shift ;;
        --no-ping)  ZDS_NO_PING="true"; shift ;;
        --help)
            echo "Usage: $0 --binary PATH [--output-dir NEW_DIR] --target HOST_OR_CIDR [--context internal|external] [--ports LIST]"
            echo "       [--user WINRM_USER] [--insecure] (password via ZDS_WINRM_PASS environment)"
            echo ""
            echo "Environment variables: ZDS_TARGET, ZDS_CONTEXT, ZDS_PORTS,"
            echo "  ZDS_WINRM_USER, ZDS_WINRM_PASS, ZDS_WINRM_INSECURE, ZDS_DB"
            exit 0
            ;;
        *) echo "Unknown flag" >&2; exit 1 ;;
    esac
done

# Defaults
ZDS_TARGET="${ZDS_TARGET:-}"
ZDS_CONTEXT="${ZDS_CONTEXT:-internal}"
ZDS_PORTS="${ZDS_PORTS:-}"
ZDS_WINRM_USER="${ZDS_WINRM_USER:-}"
ZDS_WINRM_PASS="${ZDS_WINRM_PASS:-}"
ZDS_WINRM_INSECURE="${ZDS_WINRM_INSECURE:-true}"
ZDS_NO_PING="${ZDS_NO_PING:-false}"
ZDS_DB="${ZDS_DB:-$OUTPUT_DIR/zds-lab.db}"

# --- Prerequisite checks ---

PASS=0
FAIL=0
WARN=0

log_pass() { echo "[PASS] $1"; ((++PASS)); }
log_fail() { echo "[FAIL] $1"; ((++FAIL)); }
log_warn() { echo "[WARN] $1"; ((++WARN)); }
log_info() { echo "[INFO] $1"; }
log_step() { echo ""; echo "===== $1 ====="; }

log_step "PREREQUISITE CHECKS"

if [[ -z "$ZDS_TARGET" ]]; then
    echo "error: --target or ZDS_TARGET is required"
    echo "Example: ZDS_TARGET=10.10.10.0/24 $0"
    exit 1
fi

if [[ -z "$BINARY" || ! -f "$BINARY" || ! -x "$BINARY" ]]; then
    log_fail "select an existing reviewed binary with --binary or ZDS_BINARY; this script never builds"
    exit 1
fi
BINARY="$(cd -- "$(dirname -- "$BINARY")" && pwd)/$(basename -- "$BINARY")"
if [[ "$ZDS_CONTEXT" != "internal" && "$ZDS_CONTEXT" != "external" ]]; then
    log_fail "context must be internal or external"
    exit 1
fi
if [[ "$ZDS_WINRM_INSECURE" != "true" && "$ZDS_WINRM_INSECURE" != "false" ]] || [[ "$ZDS_NO_PING" != "true" && "$ZDS_NO_PING" != "false" ]]; then
    log_fail "boolean environment options must be true or false"
    exit 1
fi
if [[ -e "$OUTPUT_DIR" || -L "$OUTPUT_DIR" || -e "$ZDS_DB" || -L "$ZDS_DB" ]]; then
    log_fail "output directory and database must be new; preserve prior validation evidence"
    exit 1
fi
for tool in sqlite3 python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        log_fail "$tool is required for result validation"
        exit 1
    fi
done

if ! command -v nmap &>/dev/null; then
    log_fail "nmap is not installed (required for discovery and scanning)"
    echo "Install: sudo dnf install nmap   OR   sudo apt install nmap"
    exit 1
fi
log_pass "nmap installed: $(nmap --version 2>&1 | head -1)"

log_pass "Binary: $BINARY"
log_pass "Target: $ZDS_TARGET"
log_pass "Context: $ZDS_CONTEXT"

if [[ -n "$ZDS_WINRM_USER" && -z "$ZDS_WINRM_PASS" ]] || [[ -z "$ZDS_WINRM_USER" && -n "$ZDS_WINRM_PASS" ]]; then
    log_fail "enrichment requires both user and password environment"
    exit 1
fi
if [[ -n "$ZDS_WINRM_USER" && -n "$ZDS_WINRM_PASS" ]]; then
    export ZDS_WINRM_PASS
    log_pass "WinRM enrichment: enabled"
else
    log_warn "WinRM enrichment: disabled (no user and password environment)"
fi

umask 077
mkdir -p "$(dirname "$OUTPUT_DIR")"
mkdir "$OUTPUT_DIR"
log_pass "Output directory: $OUTPUT_DIR"

# --- Step 1: Host Discovery ---
log_step "STEP 1: HOST DISCOVERY"

DISCOVER_ARGS=(--db "$ZDS_DB" "$ZDS_CONTEXT" discover --target "$ZDS_TARGET")
if [[ "$ZDS_NO_PING" == "true" ]]; then
    DISCOVER_ARGS+=(--no-ping)
fi
log_info "Running: zds-core ${DISCOVER_ARGS[*]}"

if "$BINARY" "${DISCOVER_ARGS[@]}" 2>&1 | tee "$OUTPUT_DIR/01_discovery.log"; then
    log_pass "Host discovery completed"
else
    log_fail "Host discovery failed"
fi

# Check that assets were stored
ASSET_COUNT=0
if ! ASSET_COUNT=$(sqlite3 "$ZDS_DB" "SELECT COUNT(*) FROM assets;" 2>"$OUTPUT_DIR/db_errors.log") || [[ ! "$ASSET_COUNT" =~ ^[0-9]+$ ]]; then
    log_fail "failed to read asset count"
    ASSET_COUNT=0
fi
if [[ "$ASSET_COUNT" -gt 0 ]]; then
    log_pass "Assets in database: $ASSET_COUNT"
else
    log_fail "No assets in database after discovery"
fi

# --- Step 2: Port/Service Scanning ---
log_step "STEP 2: PORT/SERVICE SCANNING"

SCAN_ARGS=(--db "$ZDS_DB" "$ZDS_CONTEXT" scan --target "$ZDS_TARGET")
if [[ -n "$ZDS_PORTS" ]]; then
    SCAN_ARGS+=(--ports "$ZDS_PORTS")
fi
if [[ "$ZDS_NO_PING" == "true" ]]; then
    SCAN_ARGS+=(--no-ping)
fi
log_info "Running: zds-core ${SCAN_ARGS[*]}"

if "$BINARY" "${SCAN_ARGS[@]}" 2>&1 | tee "$OUTPUT_DIR/02_portscan.log"; then
    log_pass "Port scan completed"
else
    log_fail "Port scan failed"
fi

FINDING_COUNT=0
if ! FINDING_COUNT=$(sqlite3 "$ZDS_DB" "SELECT COUNT(*) FROM findings;" 2>>"$OUTPUT_DIR/db_errors.log") || [[ ! "$FINDING_COUNT" =~ ^[0-9]+$ ]]; then
    log_fail "failed to read finding count"
    FINDING_COUNT=0
fi
if [[ "$FINDING_COUNT" -gt 0 ]]; then
    log_pass "Findings in database: $FINDING_COUNT"
else
    log_warn "No findings in database after port scan (may be expected if no ports open)"
fi

# --- Step 3: Windows Enrichment (optional) ---
if [[ -n "$ZDS_WINRM_USER" && -n "$ZDS_WINRM_PASS" ]]; then
    log_step "STEP 3: WINDOWS ENRICHMENT"

    # Enrich each discovered asset
    ENRICHED=0
    ENRICH_FAILED=0
    if ! sqlite3 "$ZDS_DB" "SELECT ip_address, hostname FROM assets WHERE context='$ZDS_CONTEXT';" >"$OUTPUT_DIR/enrichment_targets.txt" 2>>"$OUTPUT_DIR/db_errors.log"; then
        log_fail "failed to enumerate enrichment targets"
        : >"$OUTPUT_DIR/enrichment_targets.txt"
    fi
    while IFS='|' read -r ip hostname; do
        [[ -n "$ip" ]] || continue
        ENRICH_ARGS=(--db "$ZDS_DB" "$ZDS_CONTEXT" enrich --target "$ip" --user "$ZDS_WINRM_USER" --password-env ZDS_WINRM_PASS)
        if [[ "$ZDS_WINRM_INSECURE" == "true" ]]; then
            ENRICH_ARGS+=(--insecure)
        fi
        log_info "Enriching $ip ($hostname)..."
        if "$BINARY" "${ENRICH_ARGS[@]}" 2>&1 | tee -a "$OUTPUT_DIR/03_enrichment.log"; then
            ((++ENRICHED))
        else
            log_fail "Requested enrichment failed for $ip"
            ((++ENRICH_FAILED))
        fi
    done < "$OUTPUT_DIR/enrichment_targets.txt"

    if [[ "$ENRICHED" -gt 0 ]]; then
        log_pass "Enrichment completed: $ENRICHED hosts enriched, $ENRICH_FAILED failed"
    else
        log_fail "Requested enrichment completed without an enriched host"
    fi
else
    log_step "STEP 3: WINDOWS ENRICHMENT (SKIPPED)"
    log_info "Provide --user and ZDS_WINRM_PASS in the environment to enable enrichment"
fi

# --- Step 4: Reports ---
log_step "STEP 4: REPORT GENERATION"

# Summary report
if "$BINARY" --db "$ZDS_DB" report summary --json > "$OUTPUT_DIR/report_summary.json" 2>>"$OUTPUT_DIR/04_reports.log" && python3 -m json.tool "$OUTPUT_DIR/report_summary.json" >/dev/null 2>>"$OUTPUT_DIR/04_reports.log"; then
    log_pass "Summary report generated: report_summary.json"
else
    log_fail "Summary report failed"
fi

# Asset report
if "$BINARY" --db "$ZDS_DB" report assets --json > "$OUTPUT_DIR/report_assets.json" 2>>"$OUTPUT_DIR/04_reports.log" && python3 -m json.tool "$OUTPUT_DIR/report_assets.json" >/dev/null 2>>"$OUTPUT_DIR/04_reports.log"; then
    log_pass "Asset report generated: report_assets.json"
else
    log_fail "Asset report failed"
fi

# Findings report
if "$BINARY" --db "$ZDS_DB" report findings --json > "$OUTPUT_DIR/report_findings.json" 2>>"$OUTPUT_DIR/04_reports.log" && python3 -m json.tool "$OUTPUT_DIR/report_findings.json" >/dev/null 2>>"$OUTPUT_DIR/04_reports.log"; then
    log_pass "Findings report generated: report_findings.json"
else
    log_fail "Findings report failed"
fi

# Compliance report
if "$BINARY" --db "$ZDS_DB" report compliance --json > "$OUTPUT_DIR/report_compliance.json" 2>>"$OUTPUT_DIR/04_reports.log" && python3 -m json.tool "$OUTPUT_DIR/report_compliance.json" >/dev/null 2>>"$OUTPUT_DIR/04_reports.log"; then
    log_pass "Compliance report generated: report_compliance.json"
else
    log_fail "Compliance report failed"
fi

# PDF report
if "$BINARY" --db "$ZDS_DB" report pdf --output "$OUTPUT_DIR/report.pdf" 2>&1 | tee -a "$OUTPUT_DIR/04_reports.log"; then
    if [[ -s "$OUTPUT_DIR/report.pdf" ]] && [[ "$(head -c 5 "$OUTPUT_DIR/report.pdf")" == "%PDF-" ]]; then
        log_pass "PDF report generated: report.pdf ($(du -h "$OUTPUT_DIR/report.pdf" | cut -f1))"
    else
        log_fail "PDF report command succeeded but file not created"
    fi
else
    log_fail "PDF report generation failed"
fi

# --- Step 5: Exports ---
log_step "STEP 5: EXPORTS"

# OSCAL
if "$BINARY" --db "$ZDS_DB" export oscal --output "$OUTPUT_DIR/export_oscal.json" --framework nist-171 --type all 2>&1 | tee -a "$OUTPUT_DIR/05_exports.log"; then
    if [[ -s "$OUTPUT_DIR/export_oscal.json" ]] && python3 -m json.tool "$OUTPUT_DIR/export_oscal.json" >/dev/null 2>>"$OUTPUT_DIR/05_exports.log"; then
        log_pass "OSCAL export generated: export_oscal.json"
    else
        log_fail "OSCAL export did not produce valid JSON"
    fi
else
    log_fail "OSCAL export failed"
fi

# SBOM (may fail if no software inventory — that's expected without enrichment)
if "$BINARY" --db "$ZDS_DB" export sbom --output "$OUTPUT_DIR/export_sbom.json" 2>&1 | tee -a "$OUTPUT_DIR/05_exports.log"; then
    if [[ -s "$OUTPUT_DIR/export_sbom.json" ]] && python3 -m json.tool "$OUTPUT_DIR/export_sbom.json" >/dev/null 2>>"$OUTPUT_DIR/05_exports.log"; then
        log_pass "SBOM export generated: export_sbom.json"
    else
        log_fail "SBOM export did not produce valid JSON"
    fi
else
    if count=$(sqlite3 "$ZDS_DB" "SELECT COUNT(*) FROM software;") && [[ "$count" == "0" ]]; then
        log_warn "SBOM export unavailable: no software inventory"
    else
        log_fail "SBOM export failed with inventory present or unavailable"
    fi
fi

# CSAF (may fail if no CVE findings — that's expected without vuln sync)
if "$BINARY" --db "$ZDS_DB" export csaf --output "$OUTPUT_DIR/export_csaf.json" 2>&1 | tee -a "$OUTPUT_DIR/05_exports.log"; then
    if [[ -s "$OUTPUT_DIR/export_csaf.json" ]] && python3 -m json.tool "$OUTPUT_DIR/export_csaf.json" >/dev/null 2>>"$OUTPUT_DIR/05_exports.log"; then
        log_pass "CSAF export generated: export_csaf.json"
    else
        log_fail "CSAF export did not produce valid JSON"
    fi
else
    if count=$(sqlite3 "$ZDS_DB" "SELECT COUNT(*) FROM findings WHERE cve_id IS NOT NULL AND cve_id != ''; ") && [[ "$count" == "0" ]]; then
        log_warn "CSAF export unavailable: no CVE findings"
    else
        log_fail "CSAF export failed with CVE evidence present or unavailable"
    fi
fi

# --- Step 6: Database Verification ---
log_step "STEP 6: DATABASE VERIFICATION"

echo "--- Asset Summary ---"
if sqlite3 -header -column "$ZDS_DB" \
    "SELECT ip_address, hostname, context, os_family, environment FROM assets ORDER BY ip_address;" \
    2>>"$OUTPUT_DIR/db_errors.log" | tee "$OUTPUT_DIR/db_assets.txt"; then :; else log_fail "asset verification query failed"; fi

echo ""
echo "--- Finding Summary ---"
if sqlite3 "$ZDS_DB" \
    "SELECT severity, COUNT(*) as count FROM findings GROUP BY severity ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 WHEN 'info' THEN 5 END;" \
    2>>"$OUTPUT_DIR/db_errors.log" | tee "$OUTPUT_DIR/db_findings_by_severity.txt"; then :; else log_fail "finding verification query failed"; fi

echo ""
echo "--- Scan Runs ---"
if sqlite3 -header -column "$ZDS_DB" \
    "SELECT id, tool, target, status, start_time FROM scan_runs ORDER BY id;" \
    2>>"$OUTPUT_DIR/db_errors.log" | tee "$OUTPUT_DIR/db_scan_runs.txt"; then :; else log_fail "scan-run verification query failed"; fi

# --- Final Summary ---
log_step "VALIDATION SUMMARY"

TOTAL=$((PASS + FAIL + WARN))
echo ""
echo "Results: $PASS passed, $FAIL failed, $WARN warnings (of $TOTAL checks)"
echo "Output:  $OUTPUT_DIR"
echo "DB:      $ZDS_DB"
echo ""

echo "Files generated:"
ls -lh "$OUTPUT_DIR/" | tail -n +2

if [[ "$FAIL" -gt 0 ]]; then
    echo ""
    echo "VALIDATION FAILED — $FAIL checks failed. Review logs in $OUTPUT_DIR/"
    exit 1
else
    echo ""
    echo "VALIDATION PASSED — requested checks passed ($WARN optional checks skipped or warned); live evidence still requires review"
    exit 0
fi
