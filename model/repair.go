package model

import (
	"encoding/json"
	"time"
)

// RepairContract is trusted local input, not a model response. Cases and expected
// answers stay with the controller; only the current input enters each sandbox.
type RepairContract struct {
	Version        int               `json:"version"`
	ID             string            `json:"id"`
	TenantID       int64             `json:"tenant_id"`
	Objective      string            `json:"objective"`
	Classification string            `json:"classification"`
	BaseFiles      map[string]string `json:"base_files"`
	AllowedPaths   []string          `json:"allowed_paths"`
	Command        []string          `json:"command"`
	Cases          []RepairCase      `json:"cases"`
	MaxAttempts    int               `json:"max_attempts"`
	Deadline       time.Time         `json:"deadline"`
	Image          string            `json:"image"`
}
type RepairCase struct {
	Name     string          `json:"name"`
	Input    json.RawMessage `json:"input"`
	Expected json.RawMessage `json:"expected"`
}
type RepairChange struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Delete  bool   `json:"delete"`
}
type RepairProposal struct {
	BaseSHA256 string         `json:"base_sha256"`
	Hypothesis string         `json:"hypothesis"`
	Changes    []RepairChange `json:"changes"`
	Lesson     string         `json:"lesson"`
}
type RepairCheck struct {
	Name     string          `json:"name"`
	Passed   bool            `json:"passed"`
	Actual   json.RawMessage `json:"actual,omitempty"`
	Expected json.RawMessage `json:"expected"`
	Reason   string          `json:"reason"`
}
type RepairRequest struct {
	RunID        string            `json:"run_id"`
	Attempt      int               `json:"attempt"`
	Objective    string            `json:"objective"`
	BaseSHA256   string            `json:"base_sha256"`
	Files        map[string]string `json:"files"`
	AllowedPaths []string          `json:"allowed_paths"`
	Feedback     []RepairCheck     `json:"feedback"`
}
type RepairAttempt struct {
	Number       int             `json:"number"`
	Request      RepairRequest   `json:"request"`
	Proposal     *RepairProposal `json:"proposal,omitempty"`
	Checks       []RepairCheck   `json:"checks,omitempty"`
	LessonStatus string          `json:"lesson_status"`
}
type RepairRun struct {
	Contract          RepairContract    `json:"contract"`
	ContractSHA256    string            `json:"contract_sha256"`
	Revision          int               `json:"revision"`
	Status            string            `json:"status"`
	ResumeStatus      string            `json:"resume_status,omitempty"`
	PauseRequested    bool              `json:"pause_requested"`
	Candidate         map[string]string `json:"candidate"`
	Baseline          []RepairCheck     `json:"baseline,omitempty"`
	Attempts          []RepairAttempt   `json:"attempts"`
	LastFailureSHA256 string            `json:"last_failure_sha256,omitempty"`
}
