package model

import "time"

// ADScanResult holds the complete output of an AD security scan.
type ADScanResult struct {
	NotAssessedChecks int                `json:"not_assessed_checks"` // derived from stored totals
	ID                int64              `json:"id"`
	TenantID          int64              `json:"tenant_id"`
	ServerAddress     string             `json:"server_address"`
	BaseDN            string             `json:"base_dn"`
	OverallScore      int                `json:"overall_score"`
	CategoryScores    map[string]int     `json:"category_scores"`
	TotalChecks       int                `json:"total_checks"`
	PassedChecks      int                `json:"passed_checks"`
	FailedChecks      int                `json:"failed_checks"`
	Results           []ADCheckResultRow `json:"results"`
	ScannedAt         time.Time          `json:"scanned_at"`
}

// ADCheckResultRow holds the output of a single AD security check.
type ADCheckResultRow struct {
	CheckID     string   `json:"check_id"`
	Category    string   `json:"category"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation"`
	MITREIDs    []string `json:"mitre_ids,omitempty"`
	Details     []string `json:"details,omitempty"`
}
