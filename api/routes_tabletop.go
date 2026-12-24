package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/saintzeroday/zds-core/cirp"
)

func (s *Server) handleListScenarios(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	scenarios, err := s.db.ListScenarios(tid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list scenarios"})
		return
	}
	writeJSON(w, http.StatusOK, scenarios)
}

func (s *Server) handleListScenarioTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, cirp.DefaultScenarios())
}

func (s *Server) handleGetScenario(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scenario id"})
		return
	}

	tid := tenantID(r)
	scenario, err := s.db.GetScenario(id, tid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "scenario not found"})
		return
	}

	// Also load injects
	injects, err := s.db.ListInjects(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load injects"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"scenario": scenario,
		"injects":  injects,
	})
}

func (s *Server) handleCreateScenario(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title           string `json:"title"`
		Description     string `json:"description"`
		Category        string `json:"category"`
		Difficulty      string `json:"difficulty"`
		DurationMinutes int    `json:"duration_minutes"`
		Industry        string `json:"industry"`
		ObjectivesJSON  string `json:"objectives_json"`
		Injects         []struct {
			Title         string `json:"title"`
			Description   string `json:"description"`
			DelayMinutes  int    `json:"delay_minutes"`
			Phase         string `json:"phase"`
			QuestionsJSON string `json:"questions_json"`
			ExpectedJSON  string `json:"expected_json"`
		} `json:"injects"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.Title == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "title is required"})
		return
	}
	if !cirp.ValidScenarioCategory(req.Category) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid category"})
		return
	}
	if req.Difficulty == "" {
		req.Difficulty = cirp.DifficultyIntermediate
	}
	if !cirp.ValidDifficulty(req.Difficulty) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid difficulty"})
		return
	}
	if req.DurationMinutes <= 0 {
		req.DurationMinutes = 60
	}

	tid := tenantID(r)
	scenarioID, err := s.db.InsertScenario(tid, req.Title, req.Description, req.Category,
		req.Difficulty, req.DurationMinutes, req.Industry, req.ObjectivesJSON, false)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create scenario"})
		return
	}

	for i, inj := range req.Injects {
		if !cirp.ValidInjectPhase(inj.Phase) {
			inj.Phase = cirp.PhaseDetection
		}
		if _, err := s.db.InsertInject(scenarioID, i+1, inj.Title, inj.Description,
			inj.DelayMinutes, inj.Phase, inj.QuestionsJSON, inj.ExpectedJSON); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create inject"})
			return
		}
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{"id": scenarioID})
}

func (s *Server) handleSeedScenarioTemplate(w http.ResponseWriter, r *http.Request) {
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid template index"})
		return
	}

	templates := cirp.DefaultScenarios()
	if idx < 0 || idx >= len(templates) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "template index out of range"})
		return
	}

	tmpl := templates[idx]
	tid := tenantID(r)
	scenarioID, err := s.db.InsertScenario(tid, tmpl.Title, tmpl.Description, tmpl.Category,
		tmpl.Difficulty, tmpl.DurationMinutes, tmpl.Industry, tmpl.ObjectivesJSON, true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to seed scenario"})
		return
	}

	for _, inj := range tmpl.Injects {
		if _, err := s.db.InsertInject(scenarioID, inj.InjectNumber, inj.Title, inj.Description,
			inj.DelayMinutes, inj.Phase, inj.QuestionsJSON, inj.ExpectedJSON); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to seed inject"})
			return
		}
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{"id": scenarioID})
}

// --- Exercise endpoints ---

func (s *Server) handleListExercises(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	exercises, err := s.db.ListTabletopExercises(tid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list exercises"})
		return
	}
	writeJSON(w, http.StatusOK, exercises)
}

func (s *Server) handleCreateExercise(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ScenarioID       int64  `json:"scenario_id"`
		PlanID           int64  `json:"plan_id"`
		Title            string `json:"title"`
		Facilitator      string `json:"facilitator"`
		ParticipantsJSON string `json:"participants_json"`
		ScheduledAt      string `json:"scheduled_at"` // RFC3339
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.ScenarioID == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scenario_id is required"})
		return
	}
	if req.Title == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "title is required"})
		return
	}
	if req.ParticipantsJSON == "" {
		req.ParticipantsJSON = "[]"
	}

	var scheduledAt *time.Time
	if req.ScheduledAt != "" {
		t, err := time.Parse(time.RFC3339, req.ScheduledAt)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scheduled_at format, use RFC3339"})
			return
		}
		scheduledAt = &t
	}

	tid := tenantID(r)
	id, err := s.db.InsertTabletopExercise(tid, req.ScenarioID, req.PlanID, req.Title,
		req.Facilitator, req.ParticipantsJSON, scheduledAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create exercise"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{"id": id})
}

func (s *Server) handleGetExercise(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid exercise id"})
		return
	}

	tid := tenantID(r)
	ex, err := s.db.GetTabletopExercise(id, tid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "exercise not found"})
		return
	}

	// Load scenario and injects for context
	scenario, _ := s.db.GetScenario(ex.ScenarioID, tid)
	var injects interface{}
	if scenario != nil {
		injects, _ = s.db.ListInjects(scenario.ID)
	}

	// Load responses and findings
	responses, _ := s.db.ListTabletopResponses(id)
	findings, _ := s.db.ListTabletopFindings(id)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"exercise":  ex,
		"scenario":  scenario,
		"injects":   injects,
		"responses": responses,
		"findings":  findings,
	})
}

func (s *Server) handleUpdateExerciseStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid exercise id"})
		return
	}

	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !cirp.ValidExerciseStatus(req.Status) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status"})
		return
	}

	// Validate transition
	tid := tenantID(r)
	ex, err := s.db.GetTabletopExercise(id, tid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "exercise not found"})
		return
	}
	if !cirp.ValidExerciseTransition(ex.Status, req.Status) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status transition from " + ex.Status + " to " + req.Status})
		return
	}

	if err := s.db.UpdateTabletopExerciseStatus(id, tid, req.Status); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update status"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleAdvanceExerciseInject(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid exercise id"})
		return
	}

	tid := tenantID(r)
	ex, err := s.db.GetTabletopExercise(id, tid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "exercise not found"})
		return
	}
	if ex.Status != cirp.ExerciseInProgress {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "exercise must be in_progress to advance"})
		return
	}

	nextInject := ex.CurrentInject + 1
	if err := s.db.UpdateTabletopExerciseInject(id, tid, nextInject); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to advance inject"})
		return
	}

	// Load the next inject to return to the facilitator
	injects, _ := s.db.ListInjects(ex.ScenarioID)
	var currentInject interface{}
	for _, inj := range injects {
		if inj.InjectNumber == nextInject {
			currentInject = inj
			break
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"current_inject": nextInject,
		"inject":         currentInject,
	})
}

func (s *Server) handleRecordResponse(w http.ResponseWriter, r *http.Request) {
	exerciseID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid exercise id"})
		return
	}

	var req struct {
		InjectID     int64  `json:"inject_id"`
		ResponseText string `json:"response_text"`
		ActionsJSON  string `json:"actions_json"`
		Score        int    `json:"score"`
		Strengths    string `json:"strengths"`
		Gaps         string `json:"gaps"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.InjectID == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "inject_id is required"})
		return
	}
	if req.Score < 0 || req.Score > 10 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "score must be 0-10"})
		return
	}
	if req.ActionsJSON == "" {
		req.ActionsJSON = "[]"
	}

	// Ownership gate: refuse to record a response on another tenant's exercise.
	if ex, eerr := s.db.GetTabletopExercise(exerciseID, tenantID(r)); eerr != nil || ex == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "exercise not found"})
		return
	}

	id, err := s.db.InsertTabletopResponse(exerciseID, req.InjectID, req.ResponseText,
		req.ActionsJSON, req.Score, req.Strengths, req.Gaps)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to record response"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{"id": id})
}

func (s *Server) handleAddExerciseFinding(w http.ResponseWriter, r *http.Request) {
	exerciseID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid exercise id"})
		return
	}

	var req struct {
		Category    string `json:"category"`
		Description string `json:"description"`
		Priority    string `json:"priority"`
		AssignedTo  string `json:"assigned_to"`
		DueDate     string `json:"due_date"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !cirp.ValidFindingCategory(req.Category) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid finding category"})
		return
	}
	if req.Description == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "description is required"})
		return
	}
	if req.Priority == "" {
		req.Priority = cirp.PriorityMedium
	}

	// Ownership gate: refuse to add a finding to another tenant's exercise.
	if ex, eerr := s.db.GetTabletopExercise(exerciseID, tenantID(r)); eerr != nil || ex == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "exercise not found"})
		return
	}

	id, err := s.db.InsertTabletopFinding(exerciseID, req.Category, req.Description,
		req.Priority, req.AssignedTo, req.DueDate)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to add finding"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{"id": id})
}

func (s *Server) handleCompleteExercise(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid exercise id"})
		return
	}

	tid := tenantID(r)
	ex, err := s.db.GetTabletopExercise(id, tid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "exercise not found"})
		return
	}
	if ex.Status != cirp.ExerciseInProgress {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "exercise must be in_progress to complete"})
		return
	}

	// Compute score from responses
	responses, _ := s.db.ListTabletopResponses(id)
	if len(responses) > 0 {
		total := 0
		for _, resp := range responses {
			total += resp.Score
		}
		score := (total * 10) / len(responses)
		if score > 100 {
			score = 100
		}
		_ = s.db.UpdateTabletopExerciseScore(id, tenantID(r), score)
	}

	if err := s.db.UpdateTabletopExerciseStatus(id, tid, cirp.ExerciseCompleted); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to complete exercise"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "completed"})
}
