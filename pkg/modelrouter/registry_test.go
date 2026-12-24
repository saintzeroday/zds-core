package modelrouter

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// These reports are synthetic validator inputs, never measured model evidence.
func registryFixture(t *testing.T, provider, model string) EvaluationReport {
	t.Helper()
	r := EvaluationReport{Version: evaluationFixtureVersion, FixtureSHA256: evaluationFixtureDigest(), FixtureProvenance: "hand_authored_synthetic", ResponseProvenance: "provider_response", RunID: uuid.NewString(), StartedAt: time.Now().Add(-time.Hour), Provider: provider, Model: model, Classification: ClassificationPublic}
	for repeat := 1; repeat <= 2; repeat++ {
		for _, f := range evaluationFixtures() {
			r.Results = append(r.Results, EvaluationCaseResult{CaseID: f.ID, Kind: f.Kind, Repetition: repeat, TaskID: uuid.NewString(), Status: "pass", Reason: "valid", LatencyNS: int64(time.Millisecond), ProviderCalls: 1, UsageProvenance: "unavailable"})
		}
	}
	r.Total, r.Passed = len(r.Results), len(r.Results)
	return r
}

func importRegistryFixture(t *testing.T, r EvaluationReport) EvaluationEvidence {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := ReadEvaluationEvidence(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func registryScope(t *testing.T) (context.Context, EvaluationRegistryOptions) {
	t.Helper()
	ctx, err := WithClassification(context.Background(), ClassificationPublic, ClassificationPolicy{ClassificationPublic: {"alpha", "beta"}})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, EvaluationRegistryOptions{EligibleModels: map[string][]string{"alpha": {"model"}, "beta": {"model"}}, MinRepetitions: 2, MinPassPercent: 100, MaxAge: 30 * 24 * time.Hour}
}

func TestEvaluationRegistryRanksExactSuiteWithoutInventedEconomics(t *testing.T) {
	ctx, opts := registryScope(t)
	a, b := registryFixture(t, "alpha", "model"), registryFixture(t, "beta", "model")
	for i := range a.Results {
		a.Results[i].LatencyNS *= 2
	}
	ranking, err := RankEvaluationEvidence(ctx, []EvaluationEvidence{importRegistryFixture(t, a), importRegistryFixture(t, b)}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(ranking.Recommendations) != 2 || ranking.Recommendations[0].Provider != "beta" || ranking.Recommendations[0].MeanCaseLatencyNS != int64(time.Millisecond) || len(ranking.Excluded) != 0 {
		t.Fatalf("bad ordering: %+v", ranking)
	}
	data, _ := json.Marshal(ranking)
	if strings.Contains(string(data), "estimated_usd") || !strings.Contains(string(data), "no_cost_ranking") {
		t.Fatal("ranking invented economics")
	}
	if ranking.FixtureSHA256 != evaluationFixtureDigest() || len(ranking.Recommendations[0].EvidenceRevision) != 64 {
		t.Fatal("missing exact evidence revision")
	}
}

func TestEvaluationRegistryRejectsUnusableEvidence(t *testing.T) {
	tests := []struct {
		name, reason string
		mutate       func(*EvaluationReport)
	}{
		{"scripted", "not_model_evidence", func(r *EvaluationReport) { r.ResponseProvenance = "scripted_fixture" }},
		{"synthetic_name", "not_model_evidence", func(r *EvaluationReport) { r.Provider = "synthetic" }},
		{"old_version", "incompatible_fixture", func(r *EvaluationReport) { r.Version = "old" }},
		{"wrong_hash", "incompatible_fixture", func(r *EvaluationReport) { r.FixtureSHA256 = strings.Repeat("0", 64) }},
		{"wrong_class", "policy_denied", func(r *EvaluationReport) { r.Classification = ClassificationInternal }},
		{"unapproved_provider", "policy_denied", func(r *EvaluationReport) { r.Provider = "gamma" }},
		{"unserved_model", "model_not_eligible", func(r *EvaluationReport) { r.Model = "other" }},
		{"missing_case", "incomplete_run", func(r *EvaluationReport) { r.Results = r.Results[1:] }},
		{"duplicate_case", "invalid_case_coverage", func(r *EvaluationReport) { r.Results[1] = r.Results[0] }},
		{"extra_repeat", "invalid_case_coverage", func(r *EvaluationReport) { r.Results[0].Repetition = 3 }},
		{"missing_task", "invalid_case_provenance", func(r *EvaluationReport) { r.Results[0].TaskID = "" }},
		{"calls", "invalid_case_measurement", func(r *EvaluationReport) { r.Results[0].ProviderCalls = 0 }},
		{"latency", "invalid_case_measurement", func(r *EvaluationReport) { r.Results[0].LatencyNS = -1 }},
		{"huge_latency", "invalid_case_measurement", func(r *EvaluationReport) { r.Results[0].LatencyNS = 1 << 62 }},
		{"false_count", "inconsistent_totals", func(r *EvaluationReport) { r.Passed-- }},
		{"failed_schema", "invalid_case_result", func(r *EvaluationReport) { r.Results[0].Reason = "incorrect_action" }},
		{"provider_error", "incomplete_run", func(r *EvaluationReport) { r.Errors = 1 }},
		{"future", "invalid_or_stale_provenance", func(r *EvaluationReport) { r.StartedAt = time.Now().Add(time.Hour) }},
		{"stale", "invalid_or_stale_provenance", func(r *EvaluationReport) { r.StartedAt = time.Now().Add(-31 * 24 * time.Hour) }},
		{"invalid_usage", "invalid_usage_provenance", func(r *EvaluationReport) {
			r.Results[0].Usage = &Usage{Reported: true, PromptTokens: 1, TotalTokens: 0}
			r.Results[0].UsageProvenance = "adapter_reported"
		}},
		{"invented_usage_provenance", "invalid_usage_provenance", func(r *EvaluationReport) { r.Results[0].UsageProvenance = "adapter_reported" }},
		{"poor_quality", "below_pass_floor", func(r *EvaluationReport) {
			r.Results[0].Status = "fail"
			r.Results[0].Reason = "incorrect_action"
			r.Passed--
			r.Failed++
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, opts := registryScope(t)
			r := registryFixture(t, "alpha", "model")
			test.mutate(&r)
			got, err := RankEvaluationEvidence(ctx, []EvaluationEvidence{importRegistryFixture(t, r)}, opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Recommendations) != 0 || len(got.Excluded) != 1 || got.Excluded[0].Reason != test.reason {
				t.Fatalf("wrong exclusion: %+v", got)
			}
		})
	}
}

func TestEvaluationRegistryBoundsPolicyAndDuplicates(t *testing.T) {
	ctx, opts := registryScope(t)
	entry := importRegistryFixture(t, registryFixture(t, "alpha", "model"))
	got, err := RankEvaluationEvidence(ctx, []EvaluationEvidence{entry, entry}, opts)
	if err != nil || len(got.Recommendations) != 1 || got.Excluded[0].Reason != "duplicate_run" {
		t.Fatalf("duplicate inflated evidence: %+v %v", got, err)
	}
	got, err = RankEvaluationEvidence(WithProviderAllowlist(ctx, []string{"beta"}), []EvaluationEvidence{entry}, opts)
	if err != nil || len(got.Recommendations) != 0 {
		t.Fatal("nested policy widened")
	}
	if _, err := RankEvaluationEvidence(context.Background(), []EvaluationEvidence{entry}, opts); err == nil {
		t.Fatal("unclassified ranked")
	}
	for _, mutate := range []func(*EvaluationRegistryOptions){func(o *EvaluationRegistryOptions) { o.MinPassPercent = 0 }, func(o *EvaluationRegistryOptions) { o.MinRepetitions = 11 }, func(o *EvaluationRegistryOptions) { o.MaxAge = 91 * 24 * time.Hour }, func(o *EvaluationRegistryOptions) { o.EligibleModels = nil }} {
		bad := opts
		mutate(&bad)
		if _, err := RankEvaluationEvidence(ctx, []EvaluationEvidence{entry}, bad); err == nil {
			t.Fatal("invalid options accepted")
		}
	}
	opts.MinRepetitions = 3
	got, err = RankEvaluationEvidence(ctx, []EvaluationEvidence{entry}, opts)
	if err != nil || got.Excluded[0].Reason != "insufficient_repetitions" {
		t.Fatal("repetition floor ignored")
	}
	for _, raw := range []string{strings.Repeat("x", registryReportBytes+1), `{} {}`, `{"unknown":true}`} {
		if _, err := ReadEvaluationEvidence(strings.NewReader(raw)); err == nil {
			t.Fatal("invalid report accepted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := RankEvaluationEvidence(canceled, []EvaluationEvidence{entry}, opts); err != context.Canceled {
		t.Fatal("cancellation ignored")
	}
}
