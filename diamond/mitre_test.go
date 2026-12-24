package diamond

import "testing"

func TestLookupTechniqueKnown(t *testing.T) {
	tests := []struct {
		id       string
		wantName string
	}{
		{"T1558.003", "Kerberoasting"},
		{"T1190", "Exploit Public-Facing Application"},
		{"T1078", "Valid Accounts"},
		{"T1566.001", "Spearphishing Attachment"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			name, tactic, ok := LookupTechnique(tt.id)
			if !ok {
				t.Fatalf("LookupTechnique(%q) not found", tt.id)
			}
			if name != tt.wantName {
				t.Errorf("LookupTechnique(%q) name = %q, want %q", tt.id, name, tt.wantName)
			}
			if tactic == "" {
				t.Errorf("LookupTechnique(%q) tactic is empty", tt.id)
			}
		})
	}
}

func TestLookupTechniqueUnknown(t *testing.T) {
	_, _, ok := LookupTechnique("T9999")
	if ok {
		t.Error("LookupTechnique(T9999) should return false")
	}
}

func TestPhaseForTechniqueKnown(t *testing.T) {
	tests := []struct {
		id   string
		want string
	}{
		{"T1190", PhaseDeliver},
		{"T1021", PhaseLateralMovement},
		{"T1558.003", PhaseLateralMovement},
		{"T1567", PhaseExfiltration},
		{"T1547", PhasePersistence},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := PhaseForTechnique(tt.id)
			if got != tt.want {
				t.Errorf("PhaseForTechnique(%q) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

func TestPhaseForTechniqueUnknown(t *testing.T) {
	got := PhaseForTechnique("T9999")
	if got != "" {
		t.Errorf("PhaseForTechnique(T9999) = %q, want empty", got)
	}
}

func TestAllDetectableTechniquesNotEmpty(t *testing.T) {
	entries := AllDetectableTechniques()
	if len(entries) == 0 {
		t.Fatal("AllDetectableTechniques() returned empty")
	}
	if len(entries) < 30 {
		t.Errorf("AllDetectableTechniques() = %d entries, want at least 30", len(entries))
	}
}

func TestAllDetectableTechniquesHavePhase(t *testing.T) {
	for _, entry := range AllDetectableTechniques() {
		if entry.Phase == "" {
			t.Errorf("technique %s (%s) has no phase", entry.TechniqueID, entry.Name)
		}
	}
}

func TestAllDetectableTechniquesHaveSource(t *testing.T) {
	for _, entry := range AllDetectableTechniques() {
		if entry.Source == "" {
			t.Errorf("technique %s (%s) has no source", entry.TechniqueID, entry.Name)
		}
	}
}

func TestCatalogConsistency(t *testing.T) {
	// Every technique in the catalog should have a non-empty name and tactic.
	for id, tech := range techniqueCatalog {
		if tech.Name == "" {
			t.Errorf("technique %s has empty name", id)
		}
		if tech.Tactic == "" {
			t.Errorf("technique %s has empty tactic", id)
		}
		if tech.ID != id {
			t.Errorf("technique key %s has ID %s", id, tech.ID)
		}
	}
}
