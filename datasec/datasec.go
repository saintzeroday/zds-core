// Package datasec covers two data-security capabilities: file integrity
// monitoring (FIM) and content data classification.
//
// FIM (fim.go): HashFile produces SHA-256 baselines; a change against the
// baseline becomes a FIMEvent whose severity is derived from FIMPolicy path
// criticality (DefaultFIMPolicy ships sensible OS defaults). Deletions of
// high-criticality paths escalate to critical.
//
// Classification (classification.go): ClassifyContent scans bytes against
// ClassificationRules (regex) to find PII/PHI/PCI/CUI/credentials; DefaultRules
// ships the built-in set. Card matches should be confirmed with LuhnCheck to
// cut false positives, and samples are masked via RedactMatch before storage —
// raw sensitive matches are never persisted.
//
// Where to look if it breaks: a bad rule pattern makes ClassifyContent return a
// compile error naming the offending rule ID; FIM severity surprises trace back
// to which FIMPolicy path the file matched (matchesPolicy handles recursive vs.
// direct-child semantics).
package datasec

import "time"

// FIMEvent records a file system change detected by monitoring.
type FIMEvent struct {
	ID         int64     `json:"id"`
	TenantID   int64     `json:"tenant_id"`
	Hostname   string    `json:"hostname"`
	FilePath   string    `json:"file_path"`
	Action     string    `json:"action"` // "created", "modified", "deleted", "renamed", "permissions_changed"
	OldHash    string    `json:"old_hash"`
	NewHash    string    `json:"new_hash"`
	FileSize   int64     `json:"file_size"`
	FilePerms  string    `json:"file_perms"` // e.g., "0644"
	Owner      string    `json:"owner"`
	Severity   string    `json:"severity"` // based on path criticality
	DetectedAt time.Time `json:"detected_at"`
}

// ClassificationRule defines a pattern for identifying sensitive data.
type ClassificationRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"` // "pii", "phi", "pci", "cui", "credentials"
	Pattern     string `json:"pattern"`  // regex pattern
	Description string `json:"description"`
	Severity    string `json:"severity"` // severity when data is found exposed
}

// ClassificationResult is a finding from scanning content for sensitive data.
type ClassificationResult struct {
	RuleID      string `json:"rule_id"`
	RuleName    string `json:"rule_name"`
	Category    string `json:"category"`
	MatchCount  int    `json:"match_count"`
	SampleMatch string `json:"sample_match"` // redacted sample
	FilePath    string `json:"file_path"`
	Severity    string `json:"severity"`
}

// FIMPolicy defines which paths to monitor and their criticality.
type FIMPolicy struct {
	Paths []FIMPath `json:"paths"`
}

// FIMPath is a monitored path with its criticality level.
type FIMPath struct {
	Path        string   `json:"path"`
	Recursive   bool     `json:"recursive"`
	Criticality string   `json:"criticality"` // "critical", "high", "medium", "low"
	Excludes    []string `json:"excludes"`    // glob patterns to exclude
}
