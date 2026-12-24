package store

import "time"

// ScenarioRow is the database representation of a tabletop scenario.
type ScenarioRow struct {
	ID              int64
	TenantID        int64
	Title           string
	Description     string
	Category        string
	Difficulty      string
	DurationMinutes int
	Industry        string
	ObjectivesJSON  string
	IsTemplate      bool
	CreatedAt       time.Time
}

// InjectRow is the database representation of a tabletop inject.
type InjectRow struct {
	ID            int64
	ScenarioID    int64
	InjectNumber  int
	Title         string
	Description   string
	DelayMinutes  int
	Phase         string
	QuestionsJSON string
	ExpectedJSON  string
}

// ExerciseRow is the database representation of a tabletop exercise.
type ExerciseRow struct {
	ID               int64
	TenantID         int64
	ScenarioID       int64
	PlanID           int64
	Title            string
	Facilitator      string
	Status           string
	ParticipantsJSON string
	CurrentInject    int
	OverallScore     int
	ScheduledAt      *time.Time
	StartedAt        *time.Time
	CompletedAt      *time.Time
	CreatedAt        time.Time
}

// ResponseRow is the database representation of a tabletop response.
type ResponseRow struct {
	ID           int64
	ExerciseID   int64
	InjectID     int64
	ResponseText string
	ActionsJSON  string
	Score        int
	Strengths    string
	Gaps         string
	Timestamp    time.Time
}

// TabletopFindingRow is the database representation of an AAR finding.
type TabletopFindingRow struct {
	ID          int64
	ExerciseID  int64
	Category    string
	Description string
	Priority    string
	AssignedTo  string
	DueDate     string
	Status      string
	CreatedAt   time.Time
	ResolvedAt  *time.Time
}

// --- Scenario CRUD ---

// InsertScenario creates a new tabletop scenario.
func (db *DB) InsertScenario(tenantID int64, title, description, category, difficulty string, durationMinutes int, industry, objectivesJSON string, isTemplate bool) (int64, error) {
	tmpl := 0
	if isTemplate {
		tmpl = 1
	}
	res, err := db.conn.Exec(`
		INSERT INTO tabletop_scenarios (tenant_id, title, description, category, difficulty,
			duration_minutes, industry, objectives_json, is_template)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, title, description, category, difficulty,
		durationMinutes, industry, objectivesJSON, tmpl)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetScenario returns a single scenario by ID, scoped to tenantID; returns nil
// if not found or owned by another tenant. Shared templates (is_template = 1)
// are visible to any tenant, mirroring ListScenarios.
func (db *DB) GetScenario(id, tenantID int64) (*ScenarioRow, error) {
	row := db.conn.QueryRow(`
		SELECT id, tenant_id, title, description, category, difficulty,
			duration_minutes, industry, objectives_json, is_template, created_at
		FROM tabletop_scenarios WHERE id = ? AND (tenant_id = ? OR is_template = 1)`, id, tenantID)

	s := &ScenarioRow{}
	var tmpl int
	err := row.Scan(&s.ID, &s.TenantID, &s.Title, &s.Description, &s.Category,
		&s.Difficulty, &s.DurationMinutes, &s.Industry, &s.ObjectivesJSON, &tmpl, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	s.IsTemplate = tmpl == 1
	return s, nil
}

// ListScenarios returns all scenarios for a tenant (including templates).
func (db *DB) ListScenarios(tenantID int64) ([]ScenarioRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, title, description, category, difficulty,
			duration_minutes, industry, objectives_json, is_template, created_at
		FROM tabletop_scenarios
		WHERE tenant_id = ? OR is_template = 1
		ORDER BY is_template DESC, created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var scenarios []ScenarioRow
	for rows.Next() {
		var s ScenarioRow
		var tmpl int
		if err := rows.Scan(&s.ID, &s.TenantID, &s.Title, &s.Description, &s.Category,
			&s.Difficulty, &s.DurationMinutes, &s.Industry, &s.ObjectivesJSON, &tmpl, &s.CreatedAt); err != nil {
			return nil, err
		}
		s.IsTemplate = tmpl == 1
		scenarios = append(scenarios, s)
	}
	return scenarios, rows.Err()
}

// --- Inject CRUD ---

// InsertInject creates a new inject for a scenario.
func (db *DB) InsertInject(scenarioID int64, injectNumber int, title, description string, delayMinutes int, phase, questionsJSON, expectedJSON string) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO tabletop_injects (scenario_id, inject_number, title, description,
			delay_minutes, phase, questions_json, expected_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		scenarioID, injectNumber, title, description,
		delayMinutes, phase, questionsJSON, expectedJSON)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListInjects returns all injects for a scenario in order.
func (db *DB) ListInjects(scenarioID int64) ([]InjectRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, scenario_id, inject_number, title, description,
			delay_minutes, phase, questions_json, expected_json
		FROM tabletop_injects WHERE scenario_id = ? ORDER BY inject_number`, scenarioID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var injects []InjectRow
	for rows.Next() {
		var inj InjectRow
		if err := rows.Scan(&inj.ID, &inj.ScenarioID, &inj.InjectNumber, &inj.Title,
			&inj.Description, &inj.DelayMinutes, &inj.Phase,
			&inj.QuestionsJSON, &inj.ExpectedJSON); err != nil {
			return nil, err
		}
		injects = append(injects, inj)
	}
	return injects, rows.Err()
}

// --- Exercise CRUD ---

// InsertExercise creates a new tabletop exercise.
func (db *DB) InsertTabletopExercise(tenantID, scenarioID, planID int64, title, facilitator, participantsJSON string, scheduledAt *time.Time) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO tabletop_exercises (tenant_id, scenario_id, plan_id, title,
			facilitator, participants_json, scheduled_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tenantID, scenarioID, planID, title, facilitator, participantsJSON, scheduledAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetTabletopExercise returns a single exercise by ID, scoped to tenantID;
// returns nil if not found or owned by another tenant.
func (db *DB) GetTabletopExercise(id, tenantID int64) (*ExerciseRow, error) {
	row := db.conn.QueryRow(`
		SELECT id, tenant_id, scenario_id, plan_id, title, facilitator, status,
			participants_json, current_inject, overall_score,
			scheduled_at, started_at, completed_at, created_at
		FROM tabletop_exercises WHERE id = ? AND tenant_id = ?`, id, tenantID)

	e := &ExerciseRow{}
	err := row.Scan(&e.ID, &e.TenantID, &e.ScenarioID, &e.PlanID, &e.Title,
		&e.Facilitator, &e.Status, &e.ParticipantsJSON, &e.CurrentInject,
		&e.OverallScore, &e.ScheduledAt, &e.StartedAt, &e.CompletedAt, &e.CreatedAt)
	if err != nil {
		return nil, err
	}
	return e, nil
}

// ListExercises returns all exercises for a tenant.
func (db *DB) ListTabletopExercises(tenantID int64) ([]ExerciseRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, scenario_id, plan_id, title, facilitator, status,
			participants_json, current_inject, overall_score,
			scheduled_at, started_at, completed_at, created_at
		FROM tabletop_exercises WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var exercises []ExerciseRow
	for rows.Next() {
		var e ExerciseRow
		if err := rows.Scan(&e.ID, &e.TenantID, &e.ScenarioID, &e.PlanID, &e.Title,
			&e.Facilitator, &e.Status, &e.ParticipantsJSON, &e.CurrentInject,
			&e.OverallScore, &e.ScheduledAt, &e.StartedAt, &e.CompletedAt, &e.CreatedAt); err != nil {
			return nil, err
		}
		exercises = append(exercises, e)
	}
	return exercises, rows.Err()
}

// UpdateTabletopExerciseStatus updates an exercise's status and timestamps,
// scoped to tenantID; affects no rows if not found or owned by another tenant.
func (db *DB) UpdateTabletopExerciseStatus(id, tenantID int64, status string) error {
	now := time.Now()
	switch status {
	case "in_progress":
		_, err := db.conn.Exec(`UPDATE tabletop_exercises SET status = ?, started_at = ? WHERE id = ? AND tenant_id = ?`, status, now, id, tenantID)
		return err
	case "completed":
		_, err := db.conn.Exec(`UPDATE tabletop_exercises SET status = ?, completed_at = ? WHERE id = ? AND tenant_id = ?`, status, now, id, tenantID)
		return err
	default:
		_, err := db.conn.Exec(`UPDATE tabletop_exercises SET status = ? WHERE id = ? AND tenant_id = ?`, status, id, tenantID)
		return err
	}
}

// UpdateTabletopExerciseInject advances the current inject number, scoped to
// tenantID; affects no rows if not found or owned by another tenant.
func (db *DB) UpdateTabletopExerciseInject(id, tenantID int64, injectNum int) error {
	_, err := db.conn.Exec(`UPDATE tabletop_exercises SET current_inject = ? WHERE id = ? AND tenant_id = ?`, injectNum, id, tenantID)
	return err
}

// UpdateExerciseScore sets the overall score.
func (db *DB) UpdateTabletopExerciseScore(id, tenantID int64, score int) error {
	_, err := db.conn.Exec(`UPDATE tabletop_exercises SET overall_score = ? WHERE id = ? AND tenant_id = ?`, score, id, tenantID)
	return err
}

// --- Response CRUD ---

// InsertResponse records a team's response to an inject.
func (db *DB) InsertTabletopResponse(exerciseID, injectID int64, responseText, actionsJSON string, score int, strengths, gaps string) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO tabletop_responses (exercise_id, inject_id, response_text,
			actions_json, score, strengths, gaps)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		exerciseID, injectID, responseText, actionsJSON, score, strengths, gaps)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListResponses returns all responses for an exercise.
func (db *DB) ListTabletopResponses(exerciseID int64) ([]ResponseRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, exercise_id, inject_id, response_text, actions_json,
			score, strengths, gaps, timestamp
		FROM tabletop_responses WHERE exercise_id = ? ORDER BY timestamp`, exerciseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var responses []ResponseRow
	for rows.Next() {
		var r ResponseRow
		if err := rows.Scan(&r.ID, &r.ExerciseID, &r.InjectID, &r.ResponseText,
			&r.ActionsJSON, &r.Score, &r.Strengths, &r.Gaps, &r.Timestamp); err != nil {
			return nil, err
		}
		responses = append(responses, r)
	}
	return responses, rows.Err()
}

// --- Tabletop Finding CRUD ---

// InsertTabletopFinding creates an AAR finding.
func (db *DB) InsertTabletopFinding(exerciseID int64, category, description, priority, assignedTo, dueDate string) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO tabletop_findings (exercise_id, category, description, priority, assigned_to, due_date)
		VALUES (?, ?, ?, ?, ?, ?)`,
		exerciseID, category, description, priority, assignedTo, dueDate)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListTabletopFindings returns all findings for an exercise.
func (db *DB) ListTabletopFindings(exerciseID int64) ([]TabletopFindingRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, exercise_id, category, description, priority,
			assigned_to, due_date, status, created_at, resolved_at
		FROM tabletop_findings WHERE exercise_id = ? ORDER BY created_at`, exerciseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []TabletopFindingRow
	for rows.Next() {
		var f TabletopFindingRow
		if err := rows.Scan(&f.ID, &f.ExerciseID, &f.Category, &f.Description,
			&f.Priority, &f.AssignedTo, &f.DueDate, &f.Status,
			&f.CreatedAt, &f.ResolvedAt); err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

// UpdateTabletopFindingStatus updates a finding's status.
func (db *DB) UpdateTabletopFindingStatus(id int64, status string) error {
	if status == "resolved" {
		now := time.Now()
		_, err := db.conn.Exec(`UPDATE tabletop_findings SET status = ?, resolved_at = ? WHERE id = ?`, status, now, id)
		return err
	}
	_, err := db.conn.Exec(`UPDATE tabletop_findings SET status = ? WHERE id = ?`, status, id)
	return err
}
