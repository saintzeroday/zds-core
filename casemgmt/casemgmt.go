// Package casemgmt models the investigative case lifecycle: a Case aggregates
// incidents, findings, and evidence, moves through a status state machine, tracks
// SLA, and is worked using built-in response playbooks.
//
// State machine (status.go): valid transitions live in validTransitions and are
// gated by ValidTransition — callers must check it before mutating Case.Status.
// Note closed is not terminal (a case can reopen to investigating), and resolved
// can also reopen, so "resolved"/"closed" are reversible dispositions, not dead
// ends. IsSLABreached treats resolved/closed as never-breached regardless of due
// date — keep that consistent with metrics.
//
// Other entry points: CalculateMetrics (metrics.go) rolls cases up into
// CaseMetrics; DefaultPlaybooks (playbooks.go) supplies the five built-in
// response procedures.
//
// Where to look if it breaks: illegal status changes → status.go; wrong
// counts/averages → metrics.go (only resolved cases feed resolution time).
package casemgmt

import "time"

// Case groups related incidents, findings, and evidence.
type Case struct {
	ID          int64      `json:"id"`
	TenantID    int64      `json:"tenant_id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Severity    string     `json:"severity"`
	Status      string     `json:"status"`
	Priority    int        `json:"priority"`
	AssignedTo  string     `json:"assigned_to"`
	LeadAnalyst string     `json:"lead_analyst"`
	Category    string     `json:"category"`
	IncidentIDs []int64    `json:"incident_ids"`
	FindingIDs  []int64    `json:"finding_ids"`
	EvidenceIDs []int64    `json:"evidence_ids"`
	Tags        []string   `json:"tags"`
	SLADueDate  *time.Time `json:"sla_due_date"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	ResolvedAt  *time.Time `json:"resolved_at"`
	ClosedAt    *time.Time `json:"closed_at"`
}

// CaseNote is a comment or note on a case.
type CaseNote struct {
	ID        int64     `json:"id"`
	CaseID    int64     `json:"case_id"`
	Author    string    `json:"author"`
	Content   string    `json:"content"`
	NoteType  string    `json:"note_type"`
	CreatedAt time.Time `json:"created_at"`
}

// CaseTimeline is an auto-generated event from linked items.
type CaseTimeline struct {
	Timestamp   time.Time `json:"timestamp"`
	Source      string    `json:"source"`
	SourceID    int64     `json:"source_id"`
	EventType   string    `json:"event_type"`
	Actor       string    `json:"actor"`
	Description string    `json:"description"`
}

// CaseMetrics contains case performance metrics.
type CaseMetrics struct {
	TotalCases        int            `json:"total_cases"`
	OpenCases         int            `json:"open_cases"`
	AvgResolutionDays float64        `json:"avg_resolution_days"`
	SLABreaches       int            `json:"sla_breaches"`
	ByStatus          map[string]int `json:"by_status"`
	BySeverity        map[string]int `json:"by_severity"`
	ByCategory        map[string]int `json:"by_category"`
}

// Playbook is a pre-defined response playbook.
type Playbook struct {
	ID          int64          `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Category    string         `json:"category"`
	Steps       []PlaybookStep `json:"steps"`
	Author      string         `json:"author"`
	Version     string         `json:"version"`
}

// PlaybookStep is a single step in a playbook.
type PlaybookStep struct {
	Order       int    `json:"order"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Action      string `json:"action"`
	AssignTo    string `json:"assign_to"`
	SLAMinutes  int    `json:"sla_minutes"`
}
