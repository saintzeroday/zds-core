package chain

import (
	"os"
	"testing"
	"time"
)

// TestRemoteAgainstDaemon exercises the remote Anchor against a live SaintChain
// daemon. It is skipped unless SAINTCHAIN_URL is set, so it never runs in CI:
//
//	SAINTCHAIN_URL=http://127.0.0.1:7433 go test ./chain/ -run TestRemoteAgainstDaemon -v
func TestRemoteAgainstDaemon(t *testing.T) {
	url := os.Getenv("SAINTCHAIN_URL")
	if url == "" {
		t.Skip("set SAINTCHAIN_URL to run against a live SaintChain daemon")
	}
	a := Remote(url)

	rec := "zdsgo:test-anchor"
	content := Hash([]byte("zds-core remote anchor proof"))
	if err := a.Append(rec, RecordAudit, content, "default", 0); err != nil {
		t.Fatalf("Append() error = %v", err)
	}
	// The daemon seals pending entries on a 60s timer. Poll until the record is
	// sealed (becomes queryable) or we time out.
	var got [32]byte
	var found bool
	var err error
	deadline := time.Now().Add(75 * time.Second)
	for time.Now().Before(deadline) {
		got, found, err = a.LookupHash(rec)
		if err != nil {
			t.Fatalf("LookupHash() error = %v", err)
		}
		if found {
			break
		}
		time.Sleep(3 * time.Second)
	}
	if !found {
		t.Fatal("record not sealed/queryable within the seal window")
	}
	if got != content {
		t.Errorf("anchored hash != content: the daemon stored a different hash")
	}
	// A tampered recompute must NOT match the anchored hash.
	if got == Hash([]byte("TAMPERED")) {
		t.Error("tamper not detected against the daemon")
	}
	if valid, brokenAt, err := a.Verify(); err != nil || !valid {
		t.Errorf("Verify() valid=%v brokenAt=%d err=%v, want valid", valid, brokenAt, err)
	}
}
