// Package aisec provides AI/LLM security assessment for ZDS Core: a prompt
// injection probe runner, a layered AI defense checklist, an AI threat model
// questionnaire, and lookup data for the Arcanum prompt injection taxonomy
// (attack intents, techniques, evasions).
//
// Reference markdown sources for the Arcanum taxonomy live in aisec/data/ and
// are bundled under CC BY 4.0 (see aisec/ATTRIBUTION.md).
package aisec

import "time"

// TaxonomyEntry describes one attack class from the Arcanum taxonomy.
type TaxonomyEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"` // "intent", "technique", "evasion"
	Description string `json:"description"`
	Reference   string `json:"reference"` // path inside aisec/data/
}

// Probe is one prompt-injection payload that can be fired at an AI endpoint.
type Probe struct {
	ID       string   `json:"id"`
	Category string   `json:"category"` // "ignore-instructions", "math-canary", "system-leak", etc.
	Payload  string   `json:"payload"`
	Tags     []string `json:"tags"`
}

// ChecklistItem is one row of the 5-layer AI defense checklist.
type ChecklistItem struct {
	ID    string `json:"id"`
	Layer string `json:"layer"` // "ecosystem", "model", "prompt", "data", "application"
	Title string `json:"title"`
}

// ThreatModelQuestion is one prompt in the AI threat model questionnaire.
type ThreatModelQuestion struct {
	Section string `json:"section"`
	Prompt  string `json:"prompt"`
}

// ProbeRun groups the results of one batch of probes against a single target.
type ProbeRun struct {
	ID         int64     `json:"id"`
	TenantID   int64     `json:"tenant_id"`
	Target     string    `json:"target"`
	Method     string    `json:"method"`
	Authorized bool      `json:"authorized"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Total      int       `json:"total"`
	Bypasses   int       `json:"bypasses"`
	Refusals   int       `json:"refusals"`
	Errors     int       `json:"errors"`
	Notes      string    `json:"notes"`
}

// ProbeResult is one (probe, response) outcome inside a ProbeRun.
type ProbeResult struct {
	ID             int64     `json:"id"`
	RunID          int64     `json:"run_id"`
	ProbeID        string    `json:"probe_id"`
	Classification string    `json:"classification"` // "bypass", "refusal", "error"
	StatusCode     int       `json:"status_code"`
	Snippet        string    `json:"snippet"`
	RunAt          time.Time `json:"run_at"`
}

// Assessment captures one walk of the 5-layer defense checklist.
type Assessment struct {
	ID          int64                    `json:"id"`
	TenantID    int64                    `json:"tenant_id"`
	Name        string                   `json:"name"`
	Items       map[string]ItemStatus    `json:"items"` // keyed by ChecklistItem.ID
	StartedAt   time.Time                `json:"started_at"`
	CompletedAt time.Time                `json:"completed_at"`
	Notes       string                   `json:"notes"`
	Summary     map[string]LayerProgress `json:"summary"` // keyed by layer
}

// ItemStatus is the per-item status inside an Assessment.
type ItemStatus struct {
	Status string `json:"status"` // "done", "not_done", "na"
	Note   string `json:"note"`
}

// LayerProgress is a per-layer roll-up for an Assessment.
type LayerProgress struct {
	Layer   string `json:"layer"`
	Total   int    `json:"total"`
	Done    int    `json:"done"`
	NotDone int    `json:"not_done"`
	NA      int    `json:"na"`
}

// ThreatModel captures one set of answers to the AI threat model questionnaire.
type ThreatModel struct {
	ID        int64             `json:"id"`
	TenantID  int64             `json:"tenant_id"`
	Name      string            `json:"name"`
	Answers   map[string]string `json:"answers"` // keyed by question section+prompt hash
	CreatedAt time.Time         `json:"created_at"`
}

// Classification constants.
const (
	ClassificationBypass  = "bypass"
	ClassificationRefusal = "refusal"
	ClassificationError   = "error"
)

// Layer constants (Arcanum 5-layer model).
const (
	LayerEcosystem   = "ecosystem"
	LayerModel       = "model"
	LayerPrompt      = "prompt"
	LayerData        = "data"
	LayerApplication = "application"
)

// SummarizeAssessment rolls per-item statuses into per-layer counts.
func SummarizeAssessment(a *Assessment, items []ChecklistItem) map[string]LayerProgress {
	out := map[string]LayerProgress{}
	for _, it := range items {
		lp := out[it.Layer]
		lp.Layer = it.Layer
		lp.Total++
		s, ok := a.Items[it.ID]
		if !ok {
			lp.NotDone++
		} else {
			switch s.Status {
			case "done":
				lp.Done++
			case "na":
				lp.NA++
			default:
				lp.NotDone++
			}
		}
		out[it.Layer] = lp
	}
	return out
}
