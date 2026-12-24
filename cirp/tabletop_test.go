package cirp

import "testing"

func TestValidScenarioCategory(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{CategoryRansomware, true},
		{CategoryDataBreach, true},
		{CategoryInsiderThreat, true},
		{CategoryPhishing, true},
		{CategorySupplyChain, true},
		{CategoryDDoS, true},
		{CategoryUnauthorizedAccess, true},
		{CategoryBEC, true},
		{"apt", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := ValidScenarioCategory(tt.input); got != tt.want {
				t.Errorf("ValidScenarioCategory(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestValidDifficulty(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{DifficultyBeginner, true},
		{DifficultyIntermediate, true},
		{DifficultyAdvanced, true},
		{"expert", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := ValidDifficulty(tt.input); got != tt.want {
				t.Errorf("ValidDifficulty(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestValidExerciseStatus(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{ExerciseScheduled, true},
		{ExerciseInProgress, true},
		{ExerciseCompleted, true},
		{ExerciseCancelled, true},
		{"paused", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := ValidExerciseStatus(tt.input); got != tt.want {
				t.Errorf("ValidExerciseStatus(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestValidExerciseTransition(t *testing.T) {
	tests := []struct {
		from, to string
		want     bool
	}{
		{ExerciseScheduled, ExerciseInProgress, true},
		{ExerciseScheduled, ExerciseCancelled, true},
		{ExerciseScheduled, ExerciseCompleted, false},
		{ExerciseInProgress, ExerciseCompleted, true},
		{ExerciseInProgress, ExerciseCancelled, true},
		{ExerciseInProgress, ExerciseScheduled, false},
		{ExerciseCompleted, ExerciseScheduled, false},
		{ExerciseCancelled, ExerciseInProgress, false},
	}
	for _, tt := range tests {
		name := tt.from + "_to_" + tt.to
		t.Run(name, func(t *testing.T) {
			if got := ValidExerciseTransition(tt.from, tt.to); got != tt.want {
				t.Errorf("ValidExerciseTransition(%q, %q) = %v, want %v", tt.from, tt.to, got, tt.want)
			}
		})
	}
}

func TestValidInjectPhase(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{PhaseDetection, true},
		{PhaseAnalysis, true},
		{PhaseContainment, true},
		{PhaseEradication, true},
		{PhaseRecovery, true},
		{PhasePostIncident, true},
		{"preparation", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := ValidInjectPhase(tt.input); got != tt.want {
				t.Errorf("ValidInjectPhase(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestValidFindingCategory(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{FindingStrength, true},
		{FindingGap, true},
		{FindingRecommendation, true},
		{"weakness", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := ValidFindingCategory(tt.input); got != tt.want {
				t.Errorf("ValidFindingCategory(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestDefaultScenarios(t *testing.T) {
	scenarios := DefaultScenarios()
	if len(scenarios) != 6 {
		t.Errorf("DefaultScenarios() returned %d scenarios, want 6", len(scenarios))
	}

	for _, s := range scenarios {
		t.Run(s.Title, func(t *testing.T) {
			if s.Title == "" {
				t.Error("scenario has empty title")
			}
			if !ValidScenarioCategory(s.Category) {
				t.Errorf("scenario has invalid category: %q", s.Category)
			}
			if !ValidDifficulty(s.Difficulty) {
				t.Errorf("scenario has invalid difficulty: %q", s.Difficulty)
			}
			if s.DurationMinutes <= 0 {
				t.Errorf("scenario has invalid duration: %d", s.DurationMinutes)
			}
			if len(s.Injects) == 0 {
				t.Error("scenario has no injects")
			}
			if !s.IsTemplate {
				t.Error("default scenario should be a template")
			}

			for _, inj := range s.Injects {
				if inj.Title == "" {
					t.Errorf("inject %d has empty title", inj.InjectNumber)
				}
				if inj.Description == "" {
					t.Errorf("inject %d has empty description", inj.InjectNumber)
				}
				if !ValidInjectPhase(inj.Phase) {
					t.Errorf("inject %d has invalid phase: %q", inj.InjectNumber, inj.Phase)
				}
			}
		})
	}
}

func TestComputeScoreCard(t *testing.T) {
	scenario := &Scenario{
		Title: "Test Scenario",
		Injects: []Inject{
			{InjectNumber: 1, Phase: PhaseDetection},
			{InjectNumber: 2, Phase: PhaseContainment},
			{InjectNumber: 3, Phase: PhaseRecovery},
		},
	}

	ex := &Exercise{ID: 1}

	responses := []Response{
		{Score: 8},
		{Score: 6},
		{Score: 9},
	}

	findings := []Finding{
		{Category: FindingStrength, Description: "Quick detection"},
		{Category: FindingGap, Description: "Slow escalation"},
		{Category: FindingRecommendation, Description: "Add playbook"},
	}

	sc := ComputeScoreCard(ex, scenario, responses, findings)

	if sc.ExerciseID != 1 {
		t.Errorf("ExerciseID = %d, want 1", sc.ExerciseID)
	}
	if sc.TotalInjects != 3 {
		t.Errorf("TotalInjects = %d, want 3", sc.TotalInjects)
	}
	if sc.InjectsCompleted != 3 {
		t.Errorf("InjectsCompleted = %d, want 3", sc.InjectsCompleted)
	}
	// Overall = (8+6+9)*10/3 = 76
	if sc.OverallScore != 76 {
		t.Errorf("OverallScore = %d, want 76", sc.OverallScore)
	}
	if sc.DetectionScore != 80 {
		t.Errorf("DetectionScore = %d, want 80", sc.DetectionScore)
	}
	if sc.ContainmentScore != 60 {
		t.Errorf("ContainmentScore = %d, want 60", sc.ContainmentScore)
	}
	if sc.RecoveryScore != 90 {
		t.Errorf("RecoveryScore = %d, want 90", sc.RecoveryScore)
	}
	if len(sc.Strengths) != 1 {
		t.Errorf("Strengths count = %d, want 1", len(sc.Strengths))
	}
	if len(sc.Gaps) != 1 {
		t.Errorf("Gaps count = %d, want 1", len(sc.Gaps))
	}
	if len(sc.Recommendations) != 1 {
		t.Errorf("Recommendations count = %d, want 1", len(sc.Recommendations))
	}
}

func TestComputeScoreCardEmpty(t *testing.T) {
	scenario := &Scenario{Title: "Empty"}
	ex := &Exercise{ID: 1}

	sc := ComputeScoreCard(ex, scenario, nil, nil)
	if sc.OverallScore != 0 {
		t.Errorf("OverallScore = %d, want 0 for empty responses", sc.OverallScore)
	}
}
