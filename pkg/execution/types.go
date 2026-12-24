// Package execution provides isolated compute beneath ZDS workflows. Providers
// do not own policy, identity, approvals, task queues, or evaluation.
package execution

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

var (
	ErrDenied           = errors.New("execution denied")
	ErrApprovalRequired = errors.New("human approval required")
	ErrUnsupported      = errors.New("execution capability unsupported")
	ErrOutputLimit      = errors.New("command output limit exceeded")
)

// CommandExitError identifies an observed candidate failure separately from
// infrastructure, audit and cleanup errors. Those latter errors must not be
// mistaken for ordinary feedback eligible for automatic repair.
type CommandExitError struct{ Code int }

func (e *CommandExitError) Error() string { return fmt.Sprintf("worker exited with code %d", e.Code) }

type NetworkPolicy struct {
	Mode  string   `json:"mode"` // offline, loopback (fixed config backend), allowlist, internet, proxy-only
	Allow []string `json:"allow,omitempty"`
}

// CapabilityPolicy describes requests, never authority. Host access and runtime
// sockets have no representation: no provider may grant them through TaskSpec.
type CapabilityPolicy struct {
	Shell      bool          `json:"shell"`
	Network    NetworkPolicy `json:"network"`
	Secrets    []string      `json:"secrets,omitempty"`
	Persistent bool          `json:"persistent"`
}

type Limits struct {
	CPUs           int `json:"cpus"`
	MemoryMiB      int `json:"memory_mib"`
	WorkspaceMiB   int `json:"workspace_mib"`
	PIDs           int `json:"pids"`
	TimeoutSeconds int `json:"timeout_seconds"`
	OutputBytes    int `json:"output_bytes"`
	ArtifactBytes  int `json:"artifact_bytes"`
	Retries        int `json:"retries"`
}

func DefaultLimits() Limits {
	return Limits{CPUs: 1, MemoryMiB: 512, WorkspaceMiB: 128, PIDs: 64,
		TimeoutSeconds: 300, OutputBytes: 65536, ArtifactBytes: 1 << 20}
}

type Command struct {
	Argv []string `json:"argv"`
}

type Validation struct {
	Name    string  `json:"name"`
	Command Command `json:"command"`
}

// TaskSpec is a bounded compute request resolved by the trusted control plane.
// Inputs are explicit bytes, not host paths. Repository/base_revision are
// provenance supplied by that resolver; they do not trigger a clone or mount.
type TaskSpec struct {
	TaskID            string            `json:"task_id"`
	TenantID          int64             `json:"tenant_id"`
	WorkerID          string            `json:"worker_id"`
	WorkerRole        string            `json:"worker_role"`
	Model             string            `json:"model,omitempty"`
	ModelProvider     string            `json:"model_provider,omitempty"`
	Repository        string            `json:"repository,omitempty"`
	BaseRevision      string            `json:"base_revision,omitempty"`
	Backend           string            `json:"execution_backend"`
	Image             string            `json:"image"`
	Capabilities      CapabilityPolicy  `json:"capabilities"`
	Limits            Limits            `json:"limits"`
	Prompt            string            `json:"prompt"`
	Command           Command           `json:"command"`
	Inputs            map[string][]byte `json:"inputs,omitempty"`
	ExpectedArtifacts []string          `json:"expected_artifacts,omitempty"`
	Validation        []Validation      `json:"validation"`
}

type ExecutionEnvironment struct {
	ID      string `json:"id"`
	Backend string `json:"backend"`
	Image   string `json:"image"`
}

type CommandResult struct {
	ExitCode  int           `json:"exit_code"`
	Stdout    string        `json:"stdout"`
	Stderr    string        `json:"stderr"`
	Duration  time.Duration `json:"duration_ns"`
	Truncated bool          `json:"truncated"`
}

type ValidationResult struct {
	Name string `json:"name"`
	CommandResult
	Passed bool `json:"passed"`
}

type Artifact struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
	Data   []byte `json:"-"` // bytes remain quarantined, never executed or auto-applied
}

type ExecutionResult struct {
	TaskID       string               `json:"task_id"`
	TenantID     int64                `json:"tenant_id"`
	Environment  ExecutionEnvironment `json:"environment"`
	Status       string               `json:"status"`
	Evaluation   string               `json:"evaluation"`
	Approval     string               `json:"approval"`
	Commands     []CommandResult      `json:"commands"`
	Validation   []ValidationResult   `json:"validation"`
	Artifacts    []Artifact           `json:"artifacts"`
	StartedAt    time.Time            `json:"started_at"`
	Duration     time.Duration        `json:"duration_ns"`
	CleanupError string               `json:"cleanup_error,omitempty"`
	Error        string               `json:"error,omitempty"`
}

// Backend is used only by the trusted Manager, never handed to workers.
// Create must return the reserved identity even on partial creation failure so
// Manager can destroy it. Every operation must respect context cancellation.
type Backend interface {
	Name() string
	Check(context.Context, TaskSpec) error
	Create(context.Context, TaskSpec) (ExecutionEnvironment, error)
	Start(context.Context, ExecutionEnvironment) error
	Execute(context.Context, ExecutionEnvironment, Command, int) (CommandResult, error)
	Upload(context.Context, ExecutionEnvironment, string, []byte) error
	Download(context.Context, ExecutionEnvironment, string, int) ([]byte, error)
	Stop(context.Context, ExecutionEnvironment) error
	Destroy(context.Context, ExecutionEnvironment) error
	Status(context.Context, ExecutionEnvironment) (string, error)
}

// PlannedEnvironmentBackend is trusted opt-in wiring. Its identity is journaled
// before Create; workers cannot select it through TaskSpec.
type PlannedEnvironmentBackend interface {
	PlannedEnvironment(TaskSpec) (ExecutionEnvironment, error)
}

// Optional extensions describe actual features, not pretend implementations.
// Snapshot implementations must specify disk-only vs live state and re-admit
// each child under the original or narrower policy before running it.
type Snapshot struct{ ID, Kind, Image, PolicyDigest string }
type SnapshotBackend interface {
	Snapshot(context.Context, ExecutionEnvironment) (Snapshot, error)
	Fork(context.Context, Snapshot, TaskSpec) (ExecutionEnvironment, error)
}

// Decode rejects unknown fields (including host mounts and approved booleans)
// and trailing JSON. Callers must also bound the input reader.
func Decode(r io.Reader, v any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("expected exactly one JSON document")
	}
	return nil
}
