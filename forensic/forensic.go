// Package forensic provides digital-forensics primitives for incident response:
// SHA-256 evidence hashing with a tamper-evident chain of custody, YARA rule
// parsing/validation, and timeline reconstruction across event sources.
//
// Three independent capabilities, each in its own file:
//   - evidence.go: HashFile, VerifyEvidence, and the hash-linked custody chain
//     (NewCustodyEntry / ValidateCustodyChain) — the legal integrity backbone.
//   - yara.go: ParseYARARule / ValidateYARARule — metadata extraction and
//     structural checks only; this does NOT run YARA against files.
//   - timeline.go: Timeline aggregates TimelineEvents from many sources for
//     reconstruction, filtering, and summary stats.
//
// Core types (EvidenceItem, CustodyEntry, YARARule/Match, TimelineEvent,
// TriageRequest) are defined here in forensic.go.
//
// Where to look if it breaks: custody validation failures trace to
// computeEntryHash in evidence.go (the hash input format is load-bearing and
// must stay stable, or every stored chain fails to re-validate); YARA parse
// gaps trace to the section regexes in yara.go.
package forensic

import "time"

// EvidenceItem represents a piece of digital evidence.
type EvidenceItem struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenant_id"`
	IncidentID  int64     `json:"incident_id"`
	CaseID      int64     `json:"case_id"`
	Type        string    `json:"type"` // "log_bundle", "memory_dump", "disk_image", "screenshot", "document", "pcap", "artifact"
	Filename    string    `json:"filename"`
	FileHash    string    `json:"file_hash"` // SHA-256
	FileSize    int64     `json:"file_size"`
	StoragePath string    `json:"storage_path"`
	CollectedBy string    `json:"collected_by"`
	CollectedAt time.Time `json:"collected_at"`
	Description string    `json:"description"`
	Tags        string    `json:"tags"`
	CreatedAt   time.Time `json:"created_at"`
}

// CustodyEntry is an immutable chain of custody record.
type CustodyEntry struct {
	ID           int64     `json:"id"`
	EvidenceID   int64     `json:"evidence_id"`
	Action       string    `json:"action"` // "collected", "transferred", "analyzed", "stored", "exported", "verified"
	Actor        string    `json:"actor"`
	Timestamp    time.Time `json:"timestamp"`
	Notes        string    `json:"notes"`
	HashVerified bool      `json:"hash_verified"`
	PreviousHash string    `json:"previous_hash"` // chain link
	EntryHash    string    `json:"entry_hash"`    // hash of this entry
}

// YARARule represents a YARA detection rule.
type YARARule struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Category    string    `json:"category"` // "malware", "exploit", "packer", "webshell", "credential", "ransomware"
	Content     string    `json:"content"`  // YARA rule text
	Severity    string    `json:"severity"`
	Author      string    `json:"author"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// YARAMatch records when a YARA rule matches a file.
type YARAMatch struct {
	ID        int64     `json:"id"`
	TenantID  int64     `json:"tenant_id"`
	RuleID    int64     `json:"rule_id"`
	RuleName  string    `json:"rule_name"`
	FilePath  string    `json:"file_path"`
	FileHash  string    `json:"file_hash"`
	Hostname  string    `json:"hostname"`
	MatchedAt time.Time `json:"matched_at"`
	Strings   []string  `json:"strings"` // matched string identifiers
}

// TimelineEvent is a unified event for forensic timeline reconstruction.
type TimelineEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	Source      string    `json:"source"`    // "incident", "audit", "edr", "syslog", "agent", "manual"
	SourceID    string    `json:"source_id"` // ID in source system
	EventType   string    `json:"event_type"`
	Severity    string    `json:"severity"`
	Actor       string    `json:"actor"`  // user/process responsible
	Target      string    `json:"target"` // affected resource
	Description string    `json:"description"`
	Hostname    string    `json:"hostname"`
	IPAddress   string    `json:"ip_address"`
	Details     string    `json:"details"` // JSON metadata
}

// TriageRequest defines what to collect from an endpoint.
type TriageRequest struct {
	ID          int64      `json:"id"`
	TenantID    int64      `json:"tenant_id"`
	Hostname    string     `json:"hostname"`
	AgentID     string     `json:"agent_id"`
	Collectors  []string   `json:"collectors"` // "event_logs", "processes", "connections", "autoruns", "browser_history", "prefetch"
	RequestedBy string     `json:"requested_by"`
	RequestedAt time.Time  `json:"requested_at"`
	Status      string     `json:"status"` // "pending", "in_progress", "completed", "failed"
	CompletedAt *time.Time `json:"completed_at"`
}
