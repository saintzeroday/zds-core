package casemgmt

import (
	"testing"
	"time"
)

func TestValidTransition(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
		want bool
	}{
		{"open to investigating", "open", "investigating", true},
		{"open to pending_action", "open", "pending_action", true},
		{"open to resolved", "open", "resolved", true},
		{"open to closed", "open", "closed", true},
		{"investigating to pending_action", "investigating", "pending_action", true},
		{"investigating to resolved", "investigating", "resolved", true},
		{"investigating to closed", "investigating", "closed", true},
		{"pending_action to investigating", "pending_action", "investigating", true},
		{"pending_action to resolved", "pending_action", "resolved", true},
		{"pending_action to closed", "pending_action", "closed", true},
		{"resolved to closed", "resolved", "closed", true},
		{"resolved to investigating (reopen)", "resolved", "investigating", true},
		{"closed to investigating (reopen)", "closed", "investigating", true},
		{"closed to open", "closed", "open", false},
		{"closed to resolved", "closed", "resolved", false},
		{"closed to pending_action", "closed", "pending_action", false},
		{"investigating to open", "investigating", "open", false},
		{"resolved to open", "resolved", "open", false},
		{"invalid from", "nonexistent", "open", false},
		{"open to open", "open", "open", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ValidTransition(tt.from, tt.to)
			if got != tt.want {
				t.Errorf("ValidTransition(%q, %q) = %v, want %v", tt.from, tt.to, got, tt.want)
			}
		})
	}
}

func TestIsSLABreached(t *testing.T) {
	pastDue := time.Now().Add(-1 * time.Hour)
	future := time.Now().Add(24 * time.Hour)

	tests := []struct {
		name string
		c    Case
		want bool
	}{
		{
			name: "past due and open",
			c:    Case{Status: "open", SLADueDate: &pastDue},
			want: true,
		},
		{
			name: "past due and investigating",
			c:    Case{Status: "investigating", SLADueDate: &pastDue},
			want: true,
		},
		{
			name: "past due but resolved",
			c:    Case{Status: "resolved", SLADueDate: &pastDue},
			want: false,
		},
		{
			name: "past due but closed",
			c:    Case{Status: "closed", SLADueDate: &pastDue},
			want: false,
		},
		{
			name: "not past due",
			c:    Case{Status: "open", SLADueDate: &future},
			want: false,
		},
		{
			name: "no SLA set",
			c:    Case{Status: "open", SLADueDate: nil},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsSLABreached(tt.c)
			if got != tt.want {
				t.Errorf("IsSLABreached() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCalculateMetrics(t *testing.T) {
	now := time.Now()
	resolved := now.Add(-24 * time.Hour)
	pastDue := now.Add(-2 * time.Hour)

	cases := []Case{
		{Status: "open", Severity: "high", Category: "security_incident", CreatedAt: now.Add(-48 * time.Hour)},
		{Status: "resolved", Severity: "medium", Category: "vulnerability", CreatedAt: now.Add(-72 * time.Hour), ResolvedAt: &resolved},
		{Status: "investigating", Severity: "critical", Category: "security_incident", CreatedAt: now.Add(-24 * time.Hour), SLADueDate: &pastDue},
	}

	m := CalculateMetrics(cases)

	if m.TotalCases != 3 {
		t.Errorf("CalculateMetrics().TotalCases = %d, want 3", m.TotalCases)
	}
	if m.OpenCases != 2 {
		t.Errorf("CalculateMetrics().OpenCases = %d, want 2", m.OpenCases)
	}
	if m.SLABreaches != 1 {
		t.Errorf("CalculateMetrics().SLABreaches = %d, want 1", m.SLABreaches)
	}
	if m.ByStatus["open"] != 1 {
		t.Errorf("CalculateMetrics().ByStatus[open] = %d, want 1", m.ByStatus["open"])
	}
	if m.ByStatus["resolved"] != 1 {
		t.Errorf("CalculateMetrics().ByStatus[resolved] = %d, want 1", m.ByStatus["resolved"])
	}
	if m.BySeverity["high"] != 1 {
		t.Errorf("CalculateMetrics().BySeverity[high] = %d, want 1", m.BySeverity["high"])
	}
	if m.ByCategory["security_incident"] != 2 {
		t.Errorf("CalculateMetrics().ByCategory[security_incident] = %d, want 2", m.ByCategory["security_incident"])
	}
	if m.AvgResolutionDays <= 0 {
		t.Errorf("CalculateMetrics().AvgResolutionDays = %f, want > 0", m.AvgResolutionDays)
	}
}

func TestResolutionTime(t *testing.T) {
	now := time.Now()
	resolved := now.Add(48 * time.Hour)

	t.Run("resolved case", func(t *testing.T) {
		c := Case{CreatedAt: now, ResolvedAt: &resolved}
		d := ResolutionTime(c)
		if d == nil {
			t.Fatal("ResolutionTime() returned nil for resolved case")
		}
		if *d != 48*time.Hour {
			t.Errorf("ResolutionTime() = %v, want %v", *d, 48*time.Hour)
		}
	})

	t.Run("open case", func(t *testing.T) {
		c := Case{CreatedAt: now}
		d := ResolutionTime(c)
		if d != nil {
			t.Errorf("ResolutionTime() = %v, want nil for open case", *d)
		}
	})
}

func TestAverageResolutionTime(t *testing.T) {
	now := time.Now()
	r1 := now.Add(24 * time.Hour)
	r2 := now.Add(72 * time.Hour)

	cases := []Case{
		{CreatedAt: now, ResolvedAt: &r1},
		{CreatedAt: now, ResolvedAt: &r2},
		{CreatedAt: now}, // unresolved, should be ignored
	}

	avg := AverageResolutionTime(cases)
	expected := 48 * time.Hour
	if avg != expected {
		t.Errorf("AverageResolutionTime() = %v, want %v", avg, expected)
	}
}

func TestDefaultPlaybooks(t *testing.T) {
	playbooks := DefaultPlaybooks()
	if len(playbooks) != 5 {
		t.Fatalf("DefaultPlaybooks() length = %d, want 5", len(playbooks))
	}

	for _, pb := range playbooks {
		t.Run(pb.Name, func(t *testing.T) {
			if pb.Name == "" {
				t.Error("playbook has empty name")
			}
			if pb.Description == "" {
				t.Error("playbook has empty description")
			}
			if pb.Category == "" {
				t.Error("playbook has empty category")
			}
			if len(pb.Steps) == 0 {
				t.Error("playbook has no steps")
			}
			for i, step := range pb.Steps {
				if step.Order != i+1 {
					t.Errorf("step %d has Order = %d, want %d", i, step.Order, i+1)
				}
				if step.Title == "" {
					t.Errorf("step %d has empty title", i)
				}
			}
		})
	}
}

func TestValidCategories(t *testing.T) {
	categories := ValidCategories()
	expected := map[string]bool{
		"security_incident": true,
		"vulnerability":     true,
		"compliance":        true,
		"investigation":     true,
		"threat_hunt":       true,
	}
	if len(categories) != len(expected) {
		t.Errorf("ValidCategories() length = %d, want %d", len(categories), len(expected))
	}
	for _, cat := range categories {
		if !expected[cat] {
			t.Errorf("ValidCategories() unexpected category %q", cat)
		}
	}
}
