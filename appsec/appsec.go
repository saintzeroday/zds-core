// Package appsec ingests application-security tool output into a single Finding
// model. It parses three artifact families, each in its own file:
//   - sarif.go: SAST results in SARIF 2.1.0 (ParseSARIF) -> Findings.
//   - sbom.go: software bills of materials in CycloneDX or SPDX
//     (ParseCycloneDXSBOM / ParseSPDXSBOM) -> SBOMComponents, plus LicenseRisk.
//   - secrets.go: in-code secret/credential detection (DefaultSecretRules +
//     ScanContent) -> SecretFindings, with entropy scoring and redaction.
//
// These are pure parse functions (bytes in, structs out) — no I/O, tool
// execution, or persistence — matching the repo's parser/runner split, so the
// caller owns running the scanners and storing results.
//
// Core types (Project, Finding, SBOMComponent, SecretFinding) live here in
// appsec.go.
//
// Gotchas worth knowing: SARIF findings dedup on a SHA-256 fingerprint of
// tool|rule|file|line (generateFingerprint) — moving a finding's line breaks the
// match; LicenseRisk fails closed, treating empty or unrecognized licenses as
// "critical"; ScanContent stores only the redacted match (RedactSecret), never
// the raw secret.
package appsec

import "time"

// Project represents an application being scanned.
type Project struct {
	ID        int64     `json:"id"`
	TenantID  int64     `json:"tenant_id"`
	Name      string    `json:"name"`
	RepoURL   string    `json:"repo_url"`
	Language  string    `json:"language"`
	Branch    string    `json:"branch"`
	LastScan  time.Time `json:"last_scan"`
	CreatedAt time.Time `json:"created_at"`
}

// Finding represents a security finding from any AppSec tool.
type Finding struct {
	ID             int64      `json:"id"`
	TenantID       int64      `json:"tenant_id"`
	ProjectName    string     `json:"project_name"`
	Tool           string     `json:"tool"`
	FindingType    string     `json:"finding_type"`
	Severity       string     `json:"severity"`
	Title          string     `json:"title"`
	Description    string     `json:"description"`
	FilePath       string     `json:"file_path"`
	LineNumber     int        `json:"line_number"`
	EndLine        int        `json:"end_line"`
	Snippet        string     `json:"snippet"`
	CWEID          string     `json:"cwe_id"`
	CVEID          string     `json:"cve_id"`
	PackageName    string     `json:"package_name"`
	PackageVersion string     `json:"package_version"`
	FixVersion     string     `json:"fix_version"`
	RuleID         string     `json:"rule_id"`
	State          string     `json:"state"`
	Fingerprint    string     `json:"fingerprint"`
	DiscoveredAt   time.Time  `json:"discovered_at"`
	FixedAt        *time.Time `json:"fixed_at"`
}

// SBOMComponent represents a software component from an SBOM.
type SBOMComponent struct {
	ID             int64  `json:"id"`
	TenantID       int64  `json:"tenant_id"`
	ProjectName    string `json:"project_name"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	Type           string `json:"type"`
	PackageManager string `json:"package_manager"`
	License        string `json:"license"`
	PURL           string `json:"purl"`
	CPE            string `json:"cpe"`
	Direct         bool   `json:"direct"`
	VulnCount      int    `json:"vuln_count"`
}

// SecretFinding is a detected secret/credential in code.
type SecretFinding struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenant_id"`
	ProjectName string    `json:"project_name"`
	RuleID      string    `json:"rule_id"`
	Category    string    `json:"category"`
	FilePath    string    `json:"file_path"`
	LineNumber  int       `json:"line_number"`
	Match       string    `json:"match"`
	Entropy     float64   `json:"entropy"`
	Severity    string    `json:"severity"`
	State       string    `json:"state"`
	DetectedAt  time.Time `json:"detected_at"`
}
