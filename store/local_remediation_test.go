package store

import (
	"context"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/proof"
)

func TestLocalRemediationCompletionRejectsDiagnosticCapability(t *testing.T) {
	fixture := setupLocal(t, false, nil)
	if err := fixture.s.p.CompleteLocalRemediation(context.Background(), fixture.h, localFinding(), nil, proof.Expectations{}, nil, proof.EvidenceInput{}); err == nil {
		t.Fatal("checksum capability permitted finding remediation")
	}
	other := setupLocal(t, false, nil)
	if err := other.s.p.CompleteLocalRemediation(context.Background(), fixture.h, localFinding(), nil, proof.Expectations{}, nil, proof.EvidenceInput{}); err == nil {
		t.Fatal("unrelated principal accepted another handle")
	}
}
