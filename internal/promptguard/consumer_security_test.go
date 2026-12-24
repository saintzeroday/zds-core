package promptguard

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestConsumerOutputJSONBackport(t *testing.T) {
	for _, raw := range []string{`{"amount":999,"amount":1}`, `{"amount":1,"x":"\ud800"}`, "\u00a0{\"amount\":1}", "{\"amount\":1,\"x\":\"\xff\"}", strings.Repeat(" ", (1<<20)+1) + `{"amount":1}`} {
		if result := NewFormatScanner("json", nil).ScanOutput(context.Background(), "", raw); result.Verdict != VerdictMalicious {
			t.Error("format accepted ambiguous or oversized JSON")
		}
		if result := NewBoundsScanner("amount", 0, 2).ScanOutput(context.Background(), "", raw); result.Verdict == VerdictClean {
			t.Error("bounds accepted ambiguous or oversized JSON")
		}
	}
	if result := NewFormatScanner("json", nil).ScanOutput(context.Background(), "", `{"x":"\ud83d\ude00 café","extension":1e99999}`); result.Verdict != VerdictClean {
		t.Error("valid Unicode or unknown numeric extension rejected")
	}
	if result := NewBoundsScanner("amount", 0, 9007199254740992).ScanOutput(context.Background(), "", `{"amount":9007199254740993}`); result.Verdict == VerdictClean {
		t.Error("out-of-range exact integer rounded into bounds")
	}
}

func TestConsumerPrivacyAndCancellationBackport(t *testing.T) {
	const marker = "synthetic-private-marker-6b86"
	result := NewLeakScanner([]string{marker}).ScanOutput(context.Background(), "", marker)
	encoded, err := json.Marshal(result)
	if err != nil || result.Verdict != VerdictMalicious || strings.Contains(string(encoded), marker) {
		t.Error("leak result reveals protected marker or fails detection")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, scanner := range []OutputScanner{NewLeakScanner(nil), NewFormatScanner("json", nil), NewBoundsScanner("amount", 0, 2)} {
		if got := scanner.ScanOutput(ctx, "", `{"amount":1}`); got.Verdict != VerdictMalicious {
			t.Error("direct output scanner did not fail closed on cancellation")
		}
	}
	for _, result := range []PipelineResult{NewPipeline().ScanInput(ctx, "normal"), NewPipeline().ScanOutput(ctx, "", "normal")} {
		if !result.Blocked {
			t.Error("canceled pipeline allowed incomplete scan")
		}
	}
}

type consumerInvalidScanner struct{}

func (consumerInvalidScanner) Name() string { return "synthetic" }
func (consumerInvalidScanner) ScanInput(context.Context, string) ScanResult {
	return ScanResult{Verdict: VerdictClean, Score: math.NaN()}
}

func TestConsumerNormalInputAPIAndInvalidResults(t *testing.T) {
	// These are the same constructor APIs configured by Intel's classifier.
	pipeline := NewPipeline(WithInputScanner(NewPatternScanner()), WithInputScanner(NewEncodingScanner()))
	if result := pipeline.ScanInput(context.Background(), "Summarize today's firewall inventory."); result.Blocked || result.Verdict != VerdictClean {
		t.Error("normal configured input pipeline changed")
	}
	invalid := NewPipeline(WithInputScanner(consumerInvalidScanner{})).ScanInput(context.Background(), "normal")
	if !invalid.Blocked {
		t.Error("invalid scanner result allowed")
	}
	if _, err := json.Marshal(invalid); err != nil {
		t.Error("invalid scanner result cannot be serialized safely")
	}
}
