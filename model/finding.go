// Package model holds the plain shared data structs that flow through the ZDS
// Core pipeline (discover → scan → enrich → normalize → store) and across the
// store, scanner, web, and export packages. These are pure data definitions with
// JSON tags for API/agent transport and SQLite persistence — no business logic
// beyond a few self-contained helpers (e.g. Fingerprint, Software.IsEOL).
//
// Central relationships: a Vulnerability is a global CVE record (one row per CVE,
// shared across tenants); a Finding is a per-asset observation that may reference
// a Vulnerability; Assets, Software, and Agents are per-tenant. Nearly every
// struct carries TenantID for multi-tenant isolation (default tenant ID 1 in
// single-instance mode); Vulnerability is the deliberate exception.
//
// Where to look if it breaks: this package has no I/O, so failures here are
// almost always a struct/tag mismatch with the store schema (migrations) or the
// scanner that populates it, not the structs themselves.
package model

import (
	"crypto/sha256"
	"fmt"
	"time"
)

// Finding states — expanded lifecycle.
const (
	StateOpen          = "open"
	StateInRemediation = "in_remediation"
	StateRemediated    = "remediated"
	StateRiskAccepted  = "risk_accepted"
	StateFalsePositive = "false_positive"
)

// Finding represents a single security observation on an asset.
type Finding struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id"`
	AssetID  int64 `json:"asset_id"`

	// Scanner metadata
	Scanner          string `json:"scanner"`
	ScannerFindingID string `json:"scanner_finding_id"` // original ID from scanner
	Category         string `json:"category"`
	Title            string `json:"title"`
	Severity         string `json:"severity"`
	Evidence         string `json:"evidence"`
	RawOutput        string `json:"raw_output"` // original scanner output (JSON)

	// Vulnerability reference
	VulnerabilityID int64  `json:"vulnerability_id"` // FK → vulnerabilities
	CVEID           string `json:"cve_id"`
	CWEID           string `json:"cwe_id"`

	// Scoring
	CVSSBaseScore   float64 `json:"cvss_base_score"`
	CVSSBaseVector  string  `json:"cvss_base_vector"`
	CVSSv4Score     float64 `json:"cvss_v4_score"`
	CVSSv4Vector    string  `json:"cvss_v4_vector"`
	EPSSScore       float64 `json:"epss_score"`
	EPSSPercentile  float64 `json:"epss_percentile"`
	InKEV           bool    `json:"in_kev"`
	KEVDueDate      string  `json:"kev_due_date"`
	ExploitAvail    bool    `json:"exploit_available"`
	ExploitMaturity string  `json:"exploit_maturity"`

	// Network context
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Service  string `json:"service"`

	// Deduplication
	FingerprintHash string `json:"fingerprint_hash"`
	IsDuplicate     bool   `json:"is_duplicate"`
	DuplicateOfID   int64  `json:"duplicate_of_id"`

	// State machine
	State              string    `json:"state"`                // open, in_remediation, remediated, risk_accepted, false_positive
	RemediationDueDate string    `json:"remediation_due_date"` // YYYY-MM-DD
	RemediatedAt       time.Time `json:"remediated_at"`
	AssignedTo         string    `json:"assigned_to"`

	// Risk acceptance
	RiskAcceptedBy     string    `json:"risk_accepted_by"`
	RiskAcceptedAt     time.Time `json:"risk_accepted_at"`
	RiskAcceptedExpiry string    `json:"risk_accepted_expiry"` // YYYY-MM-DD

	DiscoveredAt time.Time `json:"discovered_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Fingerprint computes a SHA-256 dedup hash from scanner, asset, and location.
// Format: SHA256("scanner|asset_id|location|primary_id")
//   - Network finding location: "ip:port/protocol"
//   - Software finding location: cpe23 or purl
//   - Fallback location: title
func Fingerprint(scanner string, assetID int64, location, primaryID string) string {
	input := fmt.Sprintf("%s|%d|%s|%s", scanner, assetID, location, primaryID)
	sum := sha256.Sum256([]byte(input))
	return fmt.Sprintf("%x", sum)
}
