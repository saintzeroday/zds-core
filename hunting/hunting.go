// Package hunting holds ZDS Core's proactive threat hunting primitives:
// saved Querys (see DefaultHypotheses in hypothesis.go for the shipped
// hunt library), investigation Notebooks that accumulate timestamped
// NotebookEntrys, and bulk IOC sweeps (IOCSweepRequest/IOCSweepResult).
// Unlike the detection package, queries here are not evaluated in-process —
// QueryText is an opaque search string executed against an external store
// ("events", "findings", "assets", "iocs"); this package only models and
// catalogs hunts and their results. Each Query/Notebook carries MITRE
// ATT&CK technique IDs for coverage tracking.
package hunting

import "time"

// Query is a saved threat hunting query.
type Query struct {
	ID          int64      `json:"id"`
	TenantID    int64      `json:"tenant_id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	QueryText   string     `json:"query_text"`  // search query string
	DataSource  string     `json:"data_source"` // "events", "findings", "assets", "iocs"
	MitreIDs    []string   `json:"mitre_ids"`
	Tags        []string   `json:"tags"`
	Schedule    string     `json:"schedule"` // cron expression (empty = manual only)
	Author      string     `json:"author"`
	LastRun     *time.Time `json:"last_run"`
	ResultCount int        `json:"result_count"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// Notebook is a threat hunting investigation notebook.
type Notebook struct {
	ID          int64           `json:"id"`
	TenantID    int64           `json:"tenant_id"`
	Title       string          `json:"title"`
	Hypothesis  string          `json:"hypothesis"`
	MitreIDs    []string        `json:"mitre_ids"`
	Status      string          `json:"status"` // "active", "completed", "inconclusive"
	Entries     []NotebookEntry `json:"entries"`
	Author      string          `json:"author"`
	StartedAt   time.Time       `json:"started_at"`
	CompletedAt *time.Time      `json:"completed_at"`
}

// NotebookEntry is a single entry in a hunting notebook.
type NotebookEntry struct {
	Timestamp   time.Time `json:"timestamp"`
	Type        string    `json:"type"`     // "observation", "query_result", "analysis", "conclusion"
	Content     string    `json:"content"`  // markdown
	QueryID     int64     `json:"query_id"` // linked query if type=query_result
	ResultCount int       `json:"result_count"`
}

// AddEntry appends an entry to the notebook.
func (n *Notebook) AddEntry(entry NotebookEntry) {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}
	n.Entries = append(n.Entries, entry)
}

// IOCSweepRequest defines a bulk IOC check.
type IOCSweepRequest struct {
	TenantID    int64    `json:"tenant_id"`
	IOCType     string   `json:"ioc_type"` // "ip", "domain", "hash"
	Values      []string `json:"values"`
	DataSources []string `json:"data_sources"` // which stores to check
}

// IOCSweepResult contains sweep findings.
type IOCSweepResult struct {
	TotalChecked int             `json:"total_checked"`
	Matches      []IOCSweepMatch `json:"matches"`
	Duration     time.Duration   `json:"duration"`
}

// IOCSweepMatch is a single IOC hit.
type IOCSweepMatch struct {
	IOCValue   string `json:"ioc_value"`
	IOCType    string `json:"ioc_type"`
	FoundIn    string `json:"found_in"` // "events", "findings", "assets"
	MatchCount int    `json:"match_count"`
	Context    string `json:"context"` // brief description of where found
}
