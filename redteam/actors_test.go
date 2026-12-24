package redteam

import "testing"

func TestDefaultActors(t *testing.T) {
	actors := DefaultActors()
	if len(actors) != 10 {
		t.Errorf("DefaultActors() returned %d actors, want 10", len(actors))
	}
	for _, a := range actors {
		if a.Name == "" {
			t.Error("actor has empty name")
		}
		if len(a.TechniqueIDs) == 0 {
			t.Errorf("actor %q has no technique IDs", a.Name)
		}
		if a.Attribution == "" {
			t.Errorf("actor %q has no attribution", a.Name)
		}
	}
}

func TestActorsForTechnique(t *testing.T) {
	actors := DefaultActors()
	// T1059.001 (PowerShell) should be used by multiple actors
	result := ActorsForTechnique("T1059.001", actors)
	if len(result) < 3 {
		t.Errorf("ActorsForTechnique(T1059.001) = %d actors, want >= 3", len(result))
	}
	// Nonexistent technique should return empty
	result = ActorsForTechnique("T9999", actors)
	if len(result) != 0 {
		t.Errorf("ActorsForTechnique(T9999) = %d actors, want 0", len(result))
	}
}

func TestTechniquesForActor(t *testing.T) {
	actors := DefaultActors()
	techs := TechniquesForActor("APT28", actors)
	if len(techs) == 0 {
		t.Error("TechniquesForActor(APT28) returned empty")
	}
	techs = TechniquesForActor("Nonexistent", actors)
	if techs != nil {
		t.Error("TechniquesForActor(Nonexistent) should return nil")
	}
}
