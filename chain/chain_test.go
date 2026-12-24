package chain

import "testing"

func TestEmbeddedAppendVerify(t *testing.T) {
	a, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if !a.Enabled() {
		t.Error("embedded anchor should report Enabled() = true")
	}
	if err := a.Append("audit:1", RecordAudit, Hash([]byte("login by admin")), "default", 0); err != nil {
		t.Fatalf("Append(audit) error = %v", err)
	}
	if err := a.Append("finding:abc", RecordFinding, Hash([]byte("CVE-2021-44228 on host-1")), "default", 0); err != nil {
		t.Fatalf("Append(finding) error = %v", err)
	}
	valid, brokenAt, err := a.Verify()
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !valid {
		t.Errorf("Verify() valid = false (brokenAt %d), want valid chain", brokenAt)
	}
	if brokenAt != -1 {
		t.Errorf("Verify() brokenAt = %d, want -1 for a valid chain", brokenAt)
	}
}

func TestNoopAnchor(t *testing.T) {
	var a Anchor = noop{}
	if a.Enabled() {
		t.Error("noop should report Enabled() = false")
	}
	if err := a.Append("x", RecordAudit, Hash([]byte("x")), "default", 0); err != nil {
		t.Errorf("noop Append should never error, got %v", err)
	}
	if valid, _, _ := a.Verify(); !valid {
		t.Error("noop Verify should report valid")
	}
}
