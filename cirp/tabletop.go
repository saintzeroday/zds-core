package cirp

import "time"

// Scenario categories (aligned with incident.go categories).
const (
	CategoryRansomware         = "ransomware"
	CategoryDataBreach         = "data_breach"
	CategoryInsiderThreat      = "insider_threat"
	CategoryPhishing           = "phishing"
	CategorySupplyChain        = "supply_chain"
	CategoryDDoS               = "ddos"
	CategoryUnauthorizedAccess = "unauthorized_access"
	CategoryBEC                = "bec"
)

// Difficulty levels for scenarios.
const (
	DifficultyBeginner     = "beginner"
	DifficultyIntermediate = "intermediate"
	DifficultyAdvanced     = "advanced"
)

// Exercise status lifecycle.
const (
	ExerciseScheduled  = "scheduled"
	ExerciseInProgress = "in_progress"
	ExerciseCompleted  = "completed"
	ExerciseCancelled  = "cancelled"
)

// Inject phases aligned to NIST 800-61 lifecycle.
const (
	PhaseDetection   = "detection"
	PhaseAnalysis    = "analysis"
	PhaseContainment = "containment"
	PhaseEradication = "eradication"
	PhaseRecovery    = "recovery"
	PhasePostIncident = "post_incident"
)

// Finding categories for after-action reports.
const (
	FindingStrength       = "strength"
	FindingGap            = "gap"
	FindingRecommendation = "recommendation"
)

// FindingPriority values.
const (
	PriorityCritical = "critical"
	PriorityHigh     = "high"
	PriorityMedium   = "medium"
	PriorityLow      = "low"
)

// ValidScenarioCategory reports whether c is a valid scenario category.
func ValidScenarioCategory(c string) bool {
	switch c {
	case CategoryRansomware, CategoryDataBreach, CategoryInsiderThreat,
		CategoryPhishing, CategorySupplyChain, CategoryDDoS,
		CategoryUnauthorizedAccess, CategoryBEC:
		return true
	}
	return false
}

// ValidDifficulty reports whether d is a valid difficulty level.
func ValidDifficulty(d string) bool {
	switch d {
	case DifficultyBeginner, DifficultyIntermediate, DifficultyAdvanced:
		return true
	}
	return false
}

// ValidExerciseStatus reports whether s is a valid exercise status.
func ValidExerciseStatus(s string) bool {
	switch s {
	case ExerciseScheduled, ExerciseInProgress, ExerciseCompleted, ExerciseCancelled:
		return true
	}
	return false
}

// ValidExerciseTransition reports whether moving from current to next is allowed.
func ValidExerciseTransition(current, next string) bool {
	switch current {
	case ExerciseScheduled:
		return next == ExerciseInProgress || next == ExerciseCancelled
	case ExerciseInProgress:
		return next == ExerciseCompleted || next == ExerciseCancelled
	}
	return false
}

// ValidInjectPhase reports whether p is a valid inject phase.
func ValidInjectPhase(p string) bool {
	switch p {
	case PhaseDetection, PhaseAnalysis, PhaseContainment,
		PhaseEradication, PhaseRecovery, PhasePostIncident:
		return true
	}
	return false
}

// ValidFindingCategory reports whether c is a valid AAR finding category.
func ValidFindingCategory(c string) bool {
	switch c {
	case FindingStrength, FindingGap, FindingRecommendation:
		return true
	}
	return false
}

// Scenario is a tabletop exercise template with a sequence of injects.
type Scenario struct {
	ID              int64
	TenantID        int64
	Title           string
	Description     string
	Category        string
	Difficulty      string
	DurationMinutes int
	Industry        string   // target industry for relevance
	ObjectivesJSON  string   // JSON array of exercise objectives
	IsTemplate      bool     // true = pre-built, false = custom
	Injects         []Inject // populated on load
	CreatedAt       time.Time
}

// Inject is a single event/revelation within a tabletop scenario.
type Inject struct {
	ID              int64
	ScenarioID      int64
	InjectNumber    int
	Title           string
	Description     string // the situation presented to participants
	DelayMinutes    int    // minutes after exercise start
	Phase           string // NIST 800-61 phase
	QuestionsJSON   string // JSON array of discussion prompts
	ExpectedJSON    string // JSON array of expected actions (scoring guide)
}

// Exercise represents an actual execution of a tabletop scenario.
type Exercise struct {
	ID              int64
	TenantID        int64
	ScenarioID      int64
	PlanID          int64  // linked CIRP being tested
	Title           string
	Facilitator     string
	Status          string
	ParticipantsJSON string // JSON array of participant names/roles
	CurrentInject   int    // which inject we're on (0 = not started)
	OverallScore    int    // 0-100, computed after completion
	ScheduledAt     *time.Time
	StartedAt       *time.Time
	CompletedAt     *time.Time
	CreatedAt       time.Time
}

// Response captures the team's answer to a specific inject during an exercise.
type Response struct {
	ID           int64
	ExerciseID   int64
	InjectID     int64
	ResponseText string // what the team said they'd do
	ActionsJSON  string // JSON array of actions taken
	Score        int    // 1-10 per inject
	Strengths    string // what went well
	Gaps         string // what was missed
	Timestamp    time.Time
}

// Finding is an after-action report observation.
type Finding struct {
	ID          int64
	ExerciseID  int64
	Category    string // strength, gap, recommendation
	Description string
	Priority    string // critical, high, medium, low
	AssignedTo  string
	DueDate     string // YYYY-MM-DD
	Status      string // open, in_progress, resolved
	CreatedAt   time.Time
	ResolvedAt  *time.Time
}

// ScoreCard summarizes an exercise's results.
type ScoreCard struct {
	ExerciseID         int64
	ScenarioTitle      string
	TotalInjects       int
	InjectsCompleted   int
	OverallScore       int   // 0-100
	DetectionScore     int   // 0-100
	CommunicationScore int   // 0-100
	ContainmentScore   int   // 0-100
	RecoveryScore      int   // 0-100
	DecisionScore      int   // 0-100
	Strengths          []string
	Gaps               []string
	Recommendations    []string
}

// ComputeScoreCard builds a ScoreCard from exercise responses.
func ComputeScoreCard(ex *Exercise, scenario *Scenario, responses []Response, findings []Finding) *ScoreCard {
	sc := &ScoreCard{
		ExerciseID:    ex.ID,
		ScenarioTitle: scenario.Title,
		TotalInjects:  len(scenario.Injects),
		InjectsCompleted: len(responses),
	}

	if len(responses) == 0 {
		return sc
	}

	// Phase-based scoring buckets
	var detScores, commScores, contScores, recScores, decScores []int
	totalScore := 0

	for i, resp := range responses {
		totalScore += resp.Score
		// Map inject phase to score bucket
		if i < len(scenario.Injects) {
			switch scenario.Injects[i].Phase {
			case PhaseDetection:
				detScores = append(detScores, resp.Score)
			case PhaseAnalysis:
				commScores = append(commScores, resp.Score)
			case PhaseContainment, PhaseEradication:
				contScores = append(contScores, resp.Score)
			case PhaseRecovery:
				recScores = append(recScores, resp.Score)
			case PhasePostIncident:
				decScores = append(decScores, resp.Score)
			}
		}
	}

	// Overall = average of all response scores, scaled to 100
	sc.OverallScore = (totalScore * 10) / len(responses)
	if sc.OverallScore > 100 {
		sc.OverallScore = 100
	}
	sc.DetectionScore = avgScaled(detScores)
	sc.CommunicationScore = avgScaled(commScores)
	sc.ContainmentScore = avgScaled(contScores)
	sc.RecoveryScore = avgScaled(recScores)
	sc.DecisionScore = avgScaled(decScores)

	// Collect findings by category
	for _, f := range findings {
		switch f.Category {
		case FindingStrength:
			sc.Strengths = append(sc.Strengths, f.Description)
		case FindingGap:
			sc.Gaps = append(sc.Gaps, f.Description)
		case FindingRecommendation:
			sc.Recommendations = append(sc.Recommendations, f.Description)
		}
	}

	return sc
}

func avgScaled(scores []int) int {
	if len(scores) == 0 {
		return 0
	}
	total := 0
	for _, s := range scores {
		total += s
	}
	result := (total * 10) / len(scores)
	if result > 100 {
		return 100
	}
	return result
}
