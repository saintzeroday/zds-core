package chain

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedLedgerLockTimeoutDoesNotHang(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zds-chain")
	first, err := Open(dir)
	if err != nil {
		t.Fatalf("first Open() error = %v", err)
	}
	if c, ok := first.(*embedded); ok {
		defer c.Close()
	}

	start := time.Now()
	_, err = Open(dir)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected second concurrent Open() to fail with lock timeout, got nil")
	}
	if !strings.Contains(err.Error(), "locked") {
		t.Errorf("expected helpful lock error message, got %v", err)
	}
	if elapsed > 10*time.Second {
		t.Errorf("second Open() took %v, expected <= 10s", elapsed)
	}
}
