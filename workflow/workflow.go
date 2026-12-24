// Package workflow implements automated security response workflows.
//
// A workflow is a sequence of steps triggered by security events. The engine
// executes steps sequentially, supports approval gates (pausing for human review),
// and handles failures according to per-step policy (stop, continue, or skip remaining).
//
// Architecture:
//   - Workflow defines the template: trigger type, conditions, and ordered steps
//   - Engine.Execute() runs a workflow, creating an Execution record with step-by-step tracking
//   - Each step dispatches to an ActionExecutor via the ActionRegistry (see actions.go)
//   - If no registry is configured, actions fall back to simulateAction() for testing
//   - Execution state is persisted to the store after every step change
//
// Trigger types: finding_created, severity_match, cve_match, agent_offline,
// cert_expiring, manual, tier0_change
//
// Action types: deploy_patch, isolate_host, notify, create_ticket, run_scan,
// disable_account, webhook
//
// Step failure policies:
//   - "stop" (default): mark execution as failed, stop immediately
//   - "continue": log the failure, proceed to next step
//   - "skip": mark all remaining steps as skipped, mark execution as completed
package workflow

import (
	"context"
	"fmt"
	"time"
)

// Trigger types that can start a workflow.
var validTriggers = map[string]bool{
	"finding_created":  true,
	"severity_match":   true,
	"cve_match":        true,
	"agent_offline":    true,
	"cert_expiring":    true,
	"manual":           true,
	"tier0_change":     true,
	"edr_tampering":    true,
	"byovd_detected":   true,
	"fleet_edr_outage": true,
}

// Action types that workflow steps can perform.
var validActions = map[string]bool{
	"deploy_patch":    true,
	"isolate_host":    true,
	"notify":          true,
	"create_ticket":   true,
	"run_scan":        true,
	"disable_account": true,
	"webhook":         true,
	"forensic_scan":   true,
}

// Step status values.
var validStepStatuses = map[string]bool{
	"pending":           true,
	"approved":          true,
	"interrupted":       true,
	"running":           true,
	"completed":         true,
	"failed":            true,
	"skipped":           true,
	"awaiting_approval": true,
}

// Execution status values.
var validExecStatuses = map[string]bool{
	"running":   true,
	"completed": true,
	"failed":    true,
	"cancelled": true,
	"paused":    true,
}

// ValidTrigger returns true if t is a valid trigger type.
func ValidTrigger(t string) bool {
	return validTriggers[t]
}

// ValidAction returns true if a is a valid action type.
func ValidAction(a string) bool {
	return validActions[a]
}

// ValidStepStatus returns true if s is a valid step status.
func ValidStepStatus(s string) bool {
	return validStepStatuses[s]
}

// ValidExecStatus returns true if s is a valid execution status.
func ValidExecStatus(s string) bool {
	return validExecStatuses[s]
}

// Workflow defines an automated response procedure.
type Workflow struct {
	ID          int64
	TenantID    int64
	Name        string
	Description string
	Enabled     bool
	Trigger     string
	Conditions  string // JSON
	Steps       []WorkflowStep
	CreatedAt   time.Time
	RunCount    int
}

// WorkflowStep is a single step within a workflow.
type WorkflowStep struct {
	StepNumber      int               `json:"step_number"`
	Name            string            `json:"name"`
	Action          string            `json:"action"`
	Config          map[string]string `json:"config"`
	RequireApproval bool              `json:"require_approval"`
	OnFailure       string            `json:"on_failure"` // "stop", "continue", "skip"
	TimeoutSecs     int               `json:"timeout_secs"`
}

// Execution tracks a single run of a workflow.
type Execution struct {
	ID           int64
	WorkflowID   int64
	TenantID     int64
	Status       string
	TriggerEvent string
	Steps        []StepExecution
	StartedAt    time.Time
	CompletedAt  *time.Time
	Error        string
}

// StepExecution tracks the result of a single step within an execution.
type StepExecution struct {
	// Frozen is the versioned, detached policy/configuration captured before execution.
	Frozen      *FrozenStep `json:"frozen,omitempty"`
	StepNumber  int         `json:"step_number"`
	Name        string      `json:"name"`
	Action      string      `json:"action"`
	Status      string      `json:"status"`
	Output      string      `json:"output"`
	Error       string      `json:"error"`
	StartedAt   *time.Time  `json:"started_at"`
	CompletedAt *time.Time  `json:"completed_at"`
	ApprovedBy  string      `json:"approved_by"`
}

// Store defines the persistence operations the engine needs.
type Store interface {
	InsertExecution(workflowID, tenantID int64, status, triggerEvent, stepsJSON string) (int64, error)
	UpdateExecution(id int64, status, stepsJSON, errMsg string, completedAt *time.Time) error
	IncrementWorkflowRunCount(id int64) error
}

// Engine runs workflows and persists execution state. When a registry is
// configured, actions are dispatched to registered executors. Their reports are
// not independent proof of effects. A nil registry produces simulation only.
type Engine struct {
	store    Store
	registry *ActionRegistry
	scope    *hostScope
}

// NewEngine creates an engine backed by the given store. Actions are simulated
// unless a registry is provided via SetRegistry.
func NewEngine(s Store) *Engine {
	return &Engine{store: s}
}

// SetRegistry configures the action executor registry. When set, Execute
// dispatches steps to registered executors instead of simulateAction. Configure
// it before concurrent use; a missing configured executor fails closed.
func (e *Engine) SetRegistry(r *ActionRegistry) {
	e.registry = r
}

// Execute runs a detached workflow snapshot. A nil registry is explicitly legacy
// simulation; a configured registry never falls back to simulation. store.DB
// supplies durable CAS transitions; older Store implementations support only a
// single invocation, without restart or atomic completion guarantees.
func (e *Engine) Execute(wf *Workflow, triggerEvent string) (*Execution, error) {
	return e.ExecuteContext(context.Background(), wf, triggerEvent)
}

// ApproveStep is retained for build compatibility only. Its signature cannot bind
// tenant or trusted host policy and therefore cannot safely approve anything.
// Deprecated: use NewScopedEngine and ApproveStepScoped.
func (e *Engine) ApproveStep(executionID int64, stepNumber int, approvedBy string) error {
	return fmt.Errorf("tenant-scoped host approval required")
}

// CancelExecution cannot safely infer a tenant or preserve history through the
// old Store interface. Deprecated: use CancelExecutionScoped.
func (e *Engine) CancelExecution(executionID int64) error {
	return fmt.Errorf("tenant-scoped cancellation required")
}

// simulateAction pretends to run an action and returns simulated output.
func simulateAction(step WorkflowStep) (string, error) {
	switch step.Action {
	case "deploy_patch":
		return "patch deployment simulated", nil
	case "isolate_host":
		return "host isolation simulated", nil
	case "notify":
		return "notification simulated", nil
	case "create_ticket":
		return "ticket creation simulated", nil
	case "run_scan":
		return "scan execution simulated", nil
	case "disable_account":
		return "account disable simulated", nil
	case "webhook":
		return "webhook call simulated", nil
	default:
		return "", fmt.Errorf("unknown action: %s", step.Action)
	}
}

// DefaultTemplates returns pre-built workflow templates.
func DefaultTemplates() []Workflow {
	return []Workflow{
		{
			Name:        "Critical Finding Auto-Response",
			Description: "Automatically respond to critical severity findings",
			Trigger:     "severity_match",
			Conditions:  `{"severity":"critical"}`,
			Enabled:     true,
			Steps: []WorkflowStep{
				{StepNumber: 1, Name: "Create ticket", Action: "create_ticket", Config: map[string]string{"priority": "critical"}, OnFailure: "continue", TimeoutSecs: 30},
				{StepNumber: 2, Name: "Notify SOC", Action: "notify", Config: map[string]string{"channel": "soc"}, OnFailure: "continue", TimeoutSecs: 30},
				{StepNumber: 3, Name: "Run vulnerability scan", Action: "run_scan", Config: map[string]string{"type": "vuln"}, OnFailure: "stop", TimeoutSecs: 300},
			},
		},
		{
			Name:        "KEV Finding Response",
			Description: "Respond to findings matching CISA KEV entries",
			Trigger:     "finding_created",
			Conditions:  `{"in_kev":true}`,
			Enabled:     true,
			Steps: []WorkflowStep{
				{StepNumber: 1, Name: "Create priority ticket", Action: "create_ticket", Config: map[string]string{"priority": "critical", "label": "kev"}, OnFailure: "continue", TimeoutSecs: 30},
				{StepNumber: 2, Name: "Deploy patch", Action: "deploy_patch", RequireApproval: true, Config: map[string]string{}, OnFailure: "stop", TimeoutSecs: 600},
				{StepNumber: 3, Name: "Notify leadership", Action: "notify", Config: map[string]string{"channel": "leadership"}, OnFailure: "continue", TimeoutSecs: 30},
			},
		},
		{
			Name:        "Agent Offline Alert",
			Description: "Alert when an agent stops reporting",
			Trigger:     "agent_offline",
			Conditions:  `{"threshold_minutes":30}`,
			Enabled:     true,
			Steps: []WorkflowStep{
				{StepNumber: 1, Name: "Create ticket", Action: "create_ticket", Config: map[string]string{"priority": "high"}, OnFailure: "continue", TimeoutSecs: 30},
				{StepNumber: 2, Name: "Notify IT", Action: "notify", Config: map[string]string{"channel": "it-ops"}, OnFailure: "continue", TimeoutSecs: 30},
			},
		},
		{
			Name:        "Certificate Expiry Response",
			Description: "Respond to certificates nearing expiry",
			Trigger:     "cert_expiring",
			Conditions:  `{"days_before":30}`,
			Enabled:     true,
			Steps: []WorkflowStep{
				{StepNumber: 1, Name: "Create renewal ticket", Action: "create_ticket", Config: map[string]string{"priority": "medium", "label": "cert-renewal"}, OnFailure: "stop", TimeoutSecs: 30},
				{StepNumber: 2, Name: "Notify cert owner", Action: "notify", Config: map[string]string{"channel": "cert-owners"}, OnFailure: "continue", TimeoutSecs: 30},
			},
		},
		{
			Name:        "Tier 0 Change Detection",
			Description: "Respond to changes in tier 0 AD assets",
			Trigger:     "tier0_change",
			Conditions:  `{}`,
			Enabled:     true,
			Steps: []WorkflowStep{
				{StepNumber: 1, Name: "Alert SOC", Action: "notify", Config: map[string]string{"channel": "soc", "urgency": "immediate"}, OnFailure: "continue", TimeoutSecs: 30},
				{StepNumber: 2, Name: "Create investigation ticket", Action: "create_ticket", Config: map[string]string{"priority": "critical"}, OnFailure: "continue", TimeoutSecs: 30},
				{StepNumber: 3, Name: "Run AD scan", Action: "run_scan", Config: map[string]string{"type": "ad"}, RequireApproval: true, OnFailure: "stop", TimeoutSecs: 600},
			},
		},
	}
}
