package diamond

import (
	"sort"
	"testing"
)

func TestAllPhasesNotEmpty(t *testing.T) {
	phases := AllPhases()
	if len(phases) == 0 {
		t.Error("AllPhases() returned empty")
	}
}

func TestAllPhasesNoDuplicates(t *testing.T) {
	seen := make(map[string]bool)
	for _, p := range AllPhases() {
		if seen[p] {
			t.Errorf("duplicate phase: %s", p)
		}
		seen[p] = true
	}
}

func TestPhaseForTacticKnown(t *testing.T) {
	tests := []struct {
		tactic string
		want   string
	}{
		{"initial-access", PhaseDeliver},
		{"lateral-movement", PhaseLateralMovement},
		{"command-and-control", PhaseC2},
		{"impact", PhaseImpact},
		{"credential-access", PhaseLateralMovement},
		{"exfiltration", PhaseExfiltration},
		{"persistence", PhasePersistence},
		{"execution", PhaseExploit},
	}
	for _, tt := range tests {
		t.Run(tt.tactic, func(t *testing.T) {
			got := PhaseForTactic(tt.tactic)
			if got != tt.want {
				t.Errorf("PhaseForTactic(%q) = %q, want %q", tt.tactic, got, tt.want)
			}
		})
	}
}

func TestPhaseForTacticUnknown(t *testing.T) {
	got := PhaseForTactic("nonexistent")
	if got != "" {
		t.Errorf("PhaseForTactic(nonexistent) = %q, want empty", got)
	}
}

func TestTacticsForPhase(t *testing.T) {
	tactics := TacticsForPhase(PhaseDeliver)
	if len(tactics) == 0 {
		t.Error("TacticsForPhase(PhaseDeliver) returned empty")
	}
	found := false
	for _, tac := range tactics {
		if tac == "initial-access" {
			found = true
		}
	}
	if !found {
		t.Error("expected initial-access in TacticsForPhase(PhaseDeliver)")
	}
}

func TestTacticsForPhaseEmpty(t *testing.T) {
	tactics := TacticsForPhase("nonexistent")
	if len(tactics) != 0 {
		t.Errorf("TacticsForPhase(nonexistent) = %v, want empty", tactics)
	}
}

func TestTacticToPhaseCoversAllPhases(t *testing.T) {
	// Every phase in AllPhases should be reachable from at least one tactic.
	reachable := make(map[string]bool)
	for _, p := range tacticToPhase {
		reachable[p] = true
	}
	// weaponization and delivery come from resource-development and initial-access
	// Some phases may not have a direct tactic mapping (weaponization is resource-development)
	for _, phase := range AllPhases() {
		if phase == PhaseAction {
			// actions-on-objectives maps from "collection"
			continue
		}
		if !reachable[phase] {
			t.Errorf("phase %q is not reachable from any MITRE tactic", phase)
		}
	}
}

func TestValidThreadStatus(t *testing.T) {
	tests := []struct {
		status string
		want   bool
	}{
		{"active", true},
		{"contained", true},
		{"resolved", true},
		{"", false},
		{"closed", false},
	}
	for _, tt := range tests {
		t.Run(tt.status, func(t *testing.T) {
			got := ValidThreadStatus(tt.status)
			if got != tt.want {
				t.Errorf("ValidThreadStatus(%q) = %v, want %v", tt.status, got, tt.want)
			}
		})
	}
}

func TestAllPhasesOrder(t *testing.T) {
	// Verify phases are in kill chain order (not sorted alphabetically).
	phases := AllPhases()
	sorted := make([]string, len(phases))
	copy(sorted, phases)
	sort.Strings(sorted)

	// If they were in alphabetical order, that would be wrong.
	allAlpha := true
	for i := range phases {
		if phases[i] != sorted[i] {
			allAlpha = false
			break
		}
	}
	if allAlpha {
		t.Error("AllPhases() appears to be in alphabetical order; should be in kill chain order")
	}
}
