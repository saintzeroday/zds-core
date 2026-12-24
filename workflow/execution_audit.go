package workflow

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/saintzeroday/zds-core/auditlog"
	"github.com/saintzeroday/zds-core/eventbus"
	"github.com/saintzeroday/zds-core/pkg/execution"
)

// ExecutionAuditSink matches the existing auditlog.Logger. No second audit
// database or service is introduced for isolated workers.
type ExecutionAuditSink interface {
	RecordFull(*auditlog.AuditEvent) (int64, error)
}

// ExecutionAuditRecorder binds trusted workflow identity to lifecycle evidence.
// User identity is supplied by authenticated control-plane wiring, never a task.
type ExecutionAuditRecorder struct {
	Logger   ExecutionAuditSink
	Journal  execution.Recorder
	TenantID int64
	UserID   string
	Bus      *eventbus.Bus // optional best-effort notifications, never audit authority
}

func (r *ExecutionAuditRecorder) Record(e execution.Event) error {
	if r.Logger == nil || r.Journal == nil || r.TenantID < 1 || r.UserID == "" || e.TenantID != r.TenantID {
		return fmt.Errorf("execution audit identity mismatch or sink unavailable")
	}
	if err := r.Journal.Record(e); err != nil {
		return err
	}
	data, err := json.Marshal(e.Data)
	if err != nil {
		return err
	}
	success := true
	switch d := e.Data.(type) {
	case execution.Decision:
		success = d.Outcome == execution.Allow
	case execution.CommandResult:
		success = d.ExitCode == 0 && !d.Truncated
	case execution.ExecutionResult:
		success = d.Status == "awaiting_review"
	case execution.ValidationResult:
		success = d.Passed
	}
	if e.Type == "environment.cleanup_failed" {
		success = false
	}
	_, err = r.Logger.RecordFull(&auditlog.AuditEvent{TenantID: r.TenantID, Timestamp: e.At, Action: auditlog.UserAction(e.Type), UserID: r.UserID, Resource: "execution", ResourceID: e.TaskID, Detail: "isolated execution lifecycle", Success: success, Metadata: map[string]string{"evidence": string(data)}})
	if err == nil && r.Bus != nil {
		payload, marshalErr := json.Marshal(e)
		if marshalErr != nil {
			return marshalErr
		}
		r.Bus.Publish(context.Background(), eventbus.Event{Topic: e.Type, TenantID: r.TenantID, Timestamp: e.At, Source: "execution", Payload: payload})
	}
	return err
}
