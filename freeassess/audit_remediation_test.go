package freeassess

import (
	"context"
	"strings"
	"testing"
)

func TestAssessorTimedRecoversPanic(t *testing.T) {
	a := New()
	cs := a.timed(context.Background(), "panic_check", func(ctx context.Context) error {
		panic("simulated whois slice bounds out of range")
	})
	if cs.OK {
		t.Fatal("expected panicked check to have OK=false")
	}
	if !strings.Contains(cs.Error, "panicked") {
		t.Errorf("expected panic message in CheckStatus.Error, got %q", cs.Error)
	}
}

func TestSplitWhoisEmptyNameServerSafe(t *testing.T) {
	key, val, ok := splitWhoisLine("Name Server:")
	if !ok || key != "name server" || val != "" {
		t.Fatalf("splitWhoisLine unexpected: key=%q val=%q ok=%v", key, val, ok)
	}
	if len(strings.Fields(val)) != 0 {
		t.Fatalf("expected 0 fields for blank Name Server line")
	}
}
