package hunting

import (
	"testing"
	"time"
)

func TestQueryStruct(t *testing.T) {
	now := time.Now()
	q := Query{
		ID:          1,
		TenantID:    100,
		Name:        "test query",
		Description: "find bad things",
		QueryText:   "event_type:auth_failure",
		DataSource:  "events",
		MitreIDs:    []string{"T1110"},
		Tags:        []string{"auth"},
		Author:      "tester",
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if q.Name != "test query" {
		t.Errorf("Query.Name = %q, want %q", q.Name, "test query")
	}
	if q.DataSource != "events" {
		t.Errorf("Query.DataSource = %q, want %q", q.DataSource, "events")
	}
	if len(q.MitreIDs) != 1 {
		t.Errorf("Query.MitreIDs len = %d, want 1", len(q.MitreIDs))
	}
	if q.LastRun != nil {
		t.Error("Query.LastRun should be nil for new query")
	}
}

func TestNotebookAddEntry(t *testing.T) {
	nb := Notebook{
		ID:         1,
		TenantID:   100,
		Title:      "Hunt: lateral movement",
		Hypothesis: "attacker is using RDP to move between hosts",
		Status:     "active",
		Author:     "hunter",
		StartedAt:  time.Now(),
	}

	nb.AddEntry(NotebookEntry{
		Type:    "observation",
		Content: "noticed unusual RDP traffic in last 24h",
	})
	nb.AddEntry(NotebookEntry{
		Type:        "query_result",
		Content:     "found 15 RDP connections from workstation to server",
		QueryID:     2,
		ResultCount: 15,
	})
	nb.AddEntry(NotebookEntry{
		Type:    "analysis",
		Content: "connections originated from compromised workstation",
	})

	if got := len(nb.Entries); got != 3 {
		t.Errorf("Notebook.Entries len = %d, want 3", got)
	}

	// Verify timestamps were auto-set
	for i, entry := range nb.Entries {
		if entry.Timestamp.IsZero() {
			t.Errorf("entry[%d] has zero timestamp", i)
		}
	}

	if nb.Entries[1].ResultCount != 15 {
		t.Errorf("entry[1].ResultCount = %d, want 15", nb.Entries[1].ResultCount)
	}
}

func TestDefaultHypotheses(t *testing.T) {
	hyps := DefaultHypotheses()
	if len(hyps) < 10 {
		t.Errorf("DefaultHypotheses() count = %d, want >= 10", len(hyps))
	}

	for _, h := range hyps {
		t.Run(h.Name, func(t *testing.T) {
			if h.Name == "" {
				t.Error("hypothesis has empty name")
			}
			if h.QueryText == "" {
				t.Error("hypothesis has empty query text")
			}
			if h.DataSource == "" {
				t.Error("hypothesis has empty data source")
			}
			if len(h.MitreIDs) == 0 {
				t.Error("hypothesis has no MITRE IDs")
			}
			if h.Author != "ZDS Core" {
				t.Errorf("hypothesis author = %q, want %q", h.Author, "ZDS Core")
			}
		})
	}
}

func TestIOCSweepRequest(t *testing.T) {
	req := IOCSweepRequest{
		TenantID:    100,
		IOCType:     "ip",
		Values:      []string{"1.2.3.4", "5.6.7.8", "9.10.11.12"},
		DataSources: []string{"events", "findings"},
	}

	if len(req.Values) != 3 {
		t.Errorf("IOCSweepRequest.Values len = %d, want 3", len(req.Values))
	}
	if req.IOCType != "ip" {
		t.Errorf("IOCSweepRequest.IOCType = %q, want %q", req.IOCType, "ip")
	}
	if len(req.DataSources) != 2 {
		t.Errorf("IOCSweepRequest.DataSources len = %d, want 2", len(req.DataSources))
	}
}

func TestIOCSweepResult(t *testing.T) {
	result := IOCSweepResult{
		TotalChecked: 100,
		Matches: []IOCSweepMatch{
			{
				IOCValue:   "1.2.3.4",
				IOCType:    "ip",
				FoundIn:    "events",
				MatchCount: 5,
				Context:    "outbound connections to known C2",
			},
			{
				IOCValue:   "evil.com",
				IOCType:    "domain",
				FoundIn:    "findings",
				MatchCount: 2,
				Context:    "DNS queries from workstation-01",
			},
		},
		Duration: 250 * time.Millisecond,
	}

	if result.TotalChecked != 100 {
		t.Errorf("TotalChecked = %d, want 100", result.TotalChecked)
	}
	if len(result.Matches) != 2 {
		t.Errorf("Matches len = %d, want 2", len(result.Matches))
	}
	if result.Matches[0].MatchCount != 5 {
		t.Errorf("Matches[0].MatchCount = %d, want 5", result.Matches[0].MatchCount)
	}
	if result.Duration != 250*time.Millisecond {
		t.Errorf("Duration = %v, want 250ms", result.Duration)
	}
}
