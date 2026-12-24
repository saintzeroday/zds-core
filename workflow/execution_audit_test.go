package workflow

import (
	"errors"
	"testing"

	"github.com/saintzeroday/zds-core/auditlog"
	"github.com/saintzeroday/zds-core/pkg/execution"
)

type executionAuditTestSink struct {
	event *auditlog.AuditEvent
	fail  bool
}

func (s *executionAuditTestSink) RecordFull(e *auditlog.AuditEvent) (int64, error) {
	s.event = e
	if s.fail {
		return 0, errors.New("audit unavailable")
	}
	return 1, nil
}

type executionJournalTestSink struct{}

func (executionJournalTestSink) Record(execution.Event) error { return nil }
func TestExecutionAuditIdentityAndFailure(t *testing.T) {
	sink := &executionAuditTestSink{}
	r := &ExecutionAuditRecorder{Logger: sink, Journal: executionJournalTestSink{}, TenantID: 7, UserID: "authenticated-user"}
	e := execution.Event{Type: "command.completed", TenantID: 7, TaskID: "task"}
	if err := r.Record(e); err != nil {
		t.Fatal(err)
	}
	if sink.event.UserID != "authenticated-user" || sink.event.ResourceID != "task" || sink.event.TenantID != 7 {
		t.Error("audit identity not bound")
	}
	sink.event = nil
	e.TenantID = 8
	if err := r.Record(e); err == nil || sink.event != nil {
		t.Error("cross tenant audit accepted")
	}
	e.TenantID = 7
	sink.fail = true
	if err := r.Record(e); err == nil {
		t.Error("audit failure hidden")
	}
}
