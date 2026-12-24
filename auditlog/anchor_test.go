package auditlog

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/store"
)

// TestAuditAnchorTamperDetection proves the end-to-end tamper-evidence loop: an
// audit event is anchored into the ledger on write; recomputing its hash from the
// (unchanged) event matches the immutable anchor; recomputing from a CHANGED event
// does not — which is exactly how `chain audit-verify` detects a tampered row.
func TestAuditAnchorTamperDetection(t *testing.T) {
	dir := t.TempDir()
	anchor, err := chain.Open(filepath.Join(dir, "chain"))
	if err != nil {
		t.Fatalf("chain.Open() error = %v", err)
	}
	chain.SetDefault(anchor) // process-wide; fine for a single test binary

	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer db.Close()

	lg := NewLogger(db)
	orig := &AuditEvent{
		TenantID: 1, Action: "test.action", UserID: "u1",
		Resource: "finding", ResourceID: "7", Detail: "original detail", Success: true,
	}
	id, err := lg.RecordFull(orig)
	if err != nil {
		t.Fatalf("RecordFull() error = %v", err)
	}

	anchored, found, err := anchor.LookupHash(fmt.Sprintf("audit:%d", id))
	if err != nil {
		t.Fatalf("LookupHash() error = %v", err)
	}
	if !found {
		t.Fatal("audit event was not anchored into the ledger")
	}

	// Clean recompute (no metadata → meta is "{}", matching RecordFull) must match.
	clean := chain.Hash([]byte(AnchorContent(orig, "{}")))
	if anchored != clean {
		t.Error("anchored hash != clean recompute — verification would false-positive")
	}

	// Tampered recompute (Detail changed) must NOT match → tamper detected.
	tamperedEvt := *orig
	tamperedEvt.Detail = "nothing to see here"
	tampered := chain.Hash([]byte(AnchorContent(&tamperedEvt, "{}")))
	if anchored == tampered {
		t.Error("tamper not detected: a changed event still matched the immutable anchor")
	}
}
