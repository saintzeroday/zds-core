package model

import "time"

// M365ScanResult holds the complete output of an M365 security scan.
type M365ScanResult struct {
	EvidenceSource      string         `json:"evidence_source,omitempty"`
	EvidenceCollectedAt string         `json:"evidence_collected_at,omitempty"`
	ID                  int64          `json:"id"`
	TenantID            int64          `json:"tenant_id"`
	AzureTenantID       string         `json:"azure_tenant_id"`
	OverallScore        int            `json:"overall_score"` // -1 means incomplete evidence
	CategoryScores      map[string]int `json:"category_scores"`
	TotalChecks         int            `json:"total_checks"`
	PassedChecks        int            `json:"passed_checks"`
	FailedChecks        int            `json:"failed_checks"`
	NotAssessedChecks   int            `json:"not_assessed_checks"` // derived from stored totals
	ResultsJSON         string         `json:"results_json"`
	ScannedAt           time.Time      `json:"scanned_at"`
}
