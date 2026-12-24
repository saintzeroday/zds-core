package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/sentinel"
	"github.com/google/uuid"
)

func TestAcceptAgentResultsSentinelTriage(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "zds.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	agentID := uuid.NewString()
	if _, err := db.InsertAgent(&model.Agent{
		AgentID:   agentID,
		TenantID:  1,
		Hostname:  "mac-sentinel-01",
		IPAddress: "127.0.0.1",
		OSFamily:  "darwin",
		Status:    "active",
	}); err != nil {
		t.Fatalf("insert agent: %v", err)
	}

	validReport := sentinel.TriageReport{
		SchemaVersion:  1,
		AgentID:        agentID,
		Hostname:       "mac-sentinel-01",
		EvidenceSHA256: strings.Repeat("a", 64),
		Authorization:  sentinel.AuthorizationNoGrant,
		FinalTier:      sentinel.TierLocal,
		FinalModel:     "Qwen4-35B-A3B-Q4_K_M",
		Verdict:        "benign",
		Severity:       "low",
		Confidence:     0.95,
		Summary:        "Host listeners match expected local services",
	}
	rawValid, _ := json.Marshal(validReport)
	subID := uuid.NewString()
	req := agent.ResultSubmission{
		AgentID:      agentID,
		ScanType:     "sentinel_triage",
		SubmissionID: subID,
		Results:      rawValid,
	}
	if err := db.AcceptAgentResults(context.Background(), req); err != nil {
		t.Fatalf("AcceptAgentResults(valid sentinel_triage) = %v", err)
	}
	// Exact v2 retry must succeed idempotently.
	if err := db.AcceptAgentResults(context.Background(), req); err != nil {
		t.Errorf("AcceptAgentResults(idempotent retry) = %v", err)
	}

	// Forged authorization must fail closed.
	forged := validReport
	forged.Authorization = "grant_shell"
	rawForged, _ := json.Marshal(forged)
	err = db.AcceptAgentResults(context.Background(), agent.ResultSubmission{
		AgentID:      agentID,
		ScanType:     "sentinel_triage",
		SubmissionID: uuid.NewString(),
		Results:      rawForged,
	})
	if !errors.Is(err, ErrAgentSubmissionInvalid) {
		t.Errorf("AcceptAgentResults(forged auth) = %v, want ErrAgentSubmissionInvalid", err)
	}
}
