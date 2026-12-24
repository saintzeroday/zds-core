package redteam

import "testing"

func TestDetectionGaps(t *testing.T) {
	techniques := []AttackCoverage{
		{TechniqueID: "T1059.001", TechniqueName: "PowerShell", Tactic: TacticExecution},
		{TechniqueID: "T1558.003", TechniqueName: "Kerberoasting", Tactic: TacticCredentialAccess},
		{TechniqueID: "T9999", TechniqueName: "Fake Technique", Tactic: TacticImpact},
	}
	rules := []RuleMitreIDs{
		{RuleName: "Encoded PowerShell", MitreIDs: []string{"T1059.001"}},
	}
	actors := DefaultActors()

	gaps := DetectionGaps(techniques, rules, actors)
	// T1059.001 is covered, so only T1558.003 and T9999 should be gaps
	if len(gaps) != 2 {
		t.Errorf("DetectionGaps() = %d gaps, want 2", len(gaps))
	}
}

func TestActorDetectionScore(t *testing.T) {
	actor := ThreatActor{
		Name:         "TestActor",
		TechniqueIDs: []string{"T1059.001", "T1558.003", "T1486", "T9999"},
	}
	rules := []RuleMitreIDs{
		{RuleName: "PowerShell", MitreIDs: []string{"T1059.001"}},
		{RuleName: "Kerberoasting", MitreIDs: []string{"T1558.003"}},
	}
	score := ActorDetectionScore(actor, rules)
	// 2 out of 4 = 50%
	if score < 49 || score > 51 {
		t.Errorf("ActorDetectionScore() = %f, want ~50", score)
	}
}

func TestActorDetectionScoreParentMatch(t *testing.T) {
	actor := ThreatActor{
		Name:         "TestActor",
		TechniqueIDs: []string{"T1059.001"},
	}
	rules := []RuleMitreIDs{
		{RuleName: "Scripting", MitreIDs: []string{"T1059"}},
	}
	score := ActorDetectionScore(actor, rules)
	if score != 100 {
		t.Errorf("ActorDetectionScore() with parent match = %f, want 100", score)
	}
}
