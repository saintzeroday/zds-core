package incident

import "testing"

func TestValidStatus(t *testing.T) {
	t.Helper()
	tests := []struct {
		status string
		want   bool
	}{
		{"open", true},
		{"investigating", true},
		{"containing", true},
		{"eradicating", true},
		{"recovering", true},
		{"resolved", true},
		{"closed", true},
		{"", false},
		{"invalid", false},
		{"OPEN", false},
	}
	for _, tt := range tests {
		t.Run(tt.status, func(t *testing.T) {
			if got := ValidStatus(tt.status); got != tt.want {
				t.Errorf("ValidStatus(%q) = %v, want %v", tt.status, got, tt.want)
			}
		})
	}
}

func TestValidCategory(t *testing.T) {
	t.Helper()
	tests := []struct {
		category string
		want     bool
	}{
		{"malware", true},
		{"ransomware", true},
		{"data_breach", true},
		{"insider_threat", true},
		{"ddos", true},
		{"unauthorized_access", true},
		{"phishing", true},
		{"other", true},
		{"", false},
		{"unknown", false},
	}
	for _, tt := range tests {
		t.Run(tt.category, func(t *testing.T) {
			if got := ValidCategory(tt.category); got != tt.want {
				t.Errorf("ValidCategory(%q) = %v, want %v", tt.category, got, tt.want)
			}
		})
	}
}

func TestValidTransition(t *testing.T) {
	tests := []struct {
		name    string
		current string
		next    string
		want    bool
	}{
		{"open to investigating", "open", "investigating", true},
		{"open to containing", "open", "containing", true},
		{"open to closed", "open", "closed", true},
		{"investigating to containing", "investigating", "containing", true},
		{"containing to eradicating", "containing", "eradicating", true},
		{"eradicating to recovering", "eradicating", "recovering", true},
		{"recovering to resolved", "recovering", "resolved", true},
		{"resolved to closed", "resolved", "closed", true},
		{"investigating to closed", "investigating", "closed", true},
		{"backward not allowed", "containing", "investigating", false},
		{"same status not allowed", "open", "open", false},
		{"closed to open not allowed", "closed", "open", false},
		{"invalid current", "bogus", "open", false},
		{"invalid next", "open", "bogus", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ValidTransition(tt.current, tt.next); got != tt.want {
				t.Errorf("ValidTransition(%q, %q) = %v, want %v", tt.current, tt.next, got, tt.want)
			}
		})
	}
}

func TestDefaultPlaybooks(t *testing.T) {
	playbooks := DefaultPlaybooks()
	if len(playbooks) != 4 {
		t.Fatalf("DefaultPlaybooks() returned %d playbooks, want 4", len(playbooks))
	}

	// Verify each playbook has steps and a valid category.
	for _, pb := range playbooks {
		t.Run(pb.Name, func(t *testing.T) {
			if pb.Name == "" {
				t.Error("playbook Name is empty")
			}
			if !ValidCategory(pb.Category) {
				t.Errorf("playbook Category = %q, not a valid category", pb.Category)
			}
			if len(pb.Steps) == 0 {
				t.Error("playbook has no steps")
			}
			for i, s := range pb.Steps {
				if s.StepNumber != i+1 {
					t.Errorf("step %d StepNumber = %d, want %d", i, s.StepNumber, i+1)
				}
				if s.Title == "" {
					t.Errorf("step %d Title is empty", s.StepNumber)
				}
				if s.Phase == "" {
					t.Errorf("step %d Phase is empty", s.StepNumber)
				}
			}
		})
	}

	// Check specific playbook categories.
	wantCategories := map[string]bool{
		"ransomware":          false,
		"data_breach":         false,
		"malware":             false,
		"unauthorized_access": false,
	}
	for _, pb := range playbooks {
		wantCategories[pb.Category] = true
	}
	for cat, found := range wantCategories {
		if !found {
			t.Errorf("no playbook found for category %q", cat)
		}
	}
}
