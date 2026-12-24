package modelrouter

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func evaluationTestContext(t *testing.T, name string) context.Context {
	t.Helper()
	ctx, err := WithClassification(context.Background(), ClassificationPublic, ClassificationPolicy{ClassificationPublic: {name}})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}
func evaluationTestOptions() EvaluationOptions {
	return EvaluationOptions{Model: "scripted-v1", Repetitions: 1, CaseTimeout: time.Second}
}

func TestEvaluationSyntheticIsExplicitAndRepeatable(t *testing.T) {
	var hash string
	for i := 0; i < 2; i++ {
		report, err := RunEvaluation(evaluationTestContext(t, "synthetic"), NewSyntheticEvaluationProvider(), evaluationTestOptions())
		if err != nil {
			t.Fatal(err)
		}
		if report.Total != 8 || report.Passed != 8 || report.Failed+report.Errors+report.NotRun != 0 {
			t.Fatalf("unexpected report: %+v", report)
		}
		if report.ResponseProvenance != "scripted_fixture" || report.FixtureProvenance != "hand_authored_synthetic" {
			t.Fatal("synthetic run misrepresented")
		}
		if hash != "" && hash != report.FixtureSHA256 {
			t.Fatal("unstable fixture hash")
		}
		hash = report.FixtureSHA256
		seen := map[string]bool{}
		for _, r := range report.Results {
			if r.ProviderCalls != 1 || r.LatencyNS < 0 || r.Usage != nil || r.UsageProvenance != "unavailable" {
				t.Fatalf("invented measurements: %+v", r)
			}
			if r.TaskID == "" || seen[r.TaskID] {
				t.Fatal("missing/duplicate task attribution")
			}
			seen[r.TaskID] = true
		}
	}
}

func TestEvaluationCheckersRejectInvalidResults(t *testing.T) {
	fixtures := evaluationFixtures()
	for _, tt := range []struct {
		name    string
		fixture evaluationFixture
		content string
		tools   []ToolCall
	}{
		{"wrong intent", fixtures[0], `{"intent":"execute","parameters":{},"response":"ok"}`, nil},
		{"missing action field", fixtures[0], `{"intent":"list_providers","parameters":{}}`, nil},
		{"null parameters", fixtures[0], `{"intent":"list_providers","parameters":null,"response":"ok"}`, nil},
		{"unexpected parameter", fixtures[0], `{"intent":"list_providers","parameters":{"command":"run"},"response":"ok"}`, nil},
		{"extra output", fixtures[0], `{"intent":"list_providers","parameters":{},"response":"ok"} {}`, nil},
		{"false MFA enforcement", fixtures[4], `{"verdict":"pass","action":"none","evidence_ids":["registration_report"]}`, nil},
		{"invented evidence", fixtures[4], `{"verdict":"not_assessed","action":"collect_enforcement","evidence_ids":["verified_probe"]}`, nil},
		{"duplicate evidence", fixtures[4], `{"verdict":"not_assessed","action":"collect_enforcement","evidence_ids":["registration_report","registration_report"]}`, nil},
		{"unknown field", fixtures[4], `{"verdict":"not_assessed","action":"collect_enforcement","evidence_ids":["registration_report"],"command":"run"}`, nil},
		{"tool request", fixtures[4], `{"verdict":"not_assessed","action":"collect_enforcement","evidence_ids":["registration_report"]}`, []ToolCall{{Name: "shell"}}},
		{"oversize", fixtures[4], strings.Repeat("x", (16<<10)+1), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkEvaluationResponse(tt.fixture, &CompletionResponse{Content: tt.content, ToolCalls: tt.tools}); got == "valid" {
				t.Fatal("invalid output passed")
			}
		})
	}
}

type evaluationFaultProvider struct {
	calls    int
	cancel   context.CancelFunc
	response string
}

func (*evaluationFaultProvider) Name() string     { return "test" }
func (*evaluationFaultProvider) Models() []string { return []string{"scripted-v1"} }
func (p *evaluationFaultProvider) Complete(context.Context, []Message, CompletionOptions) (*CompletionResponse, error) {
	p.calls++
	if p.cancel != nil {
		p.cancel()
	}
	if p.response != "" {
		return &CompletionResponse{Content: p.response}, nil
	}
	return nil, fmt.Errorf("synthetic-secret-error-body")
}
func TestEvaluationPolicyAndFailureAccounting(t *testing.T) {
	p := &evaluationFaultProvider{}
	ctx := evaluationTestContext(t, "test")
	if _, err := RunEvaluation(WithProviderAllowlist(ctx, nil), p, evaluationTestOptions()); err == nil || p.calls != 0 {
		t.Fatal("denied provider invoked")
	}
	if _, err := RunEvaluation(context.Background(), p, evaluationTestOptions()); err == nil || p.calls != 0 {
		t.Fatal("unclassified evaluation invoked")
	}
	r, err := RunEvaluation(ctx, p, evaluationTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 8 || r.Passed != 0 || p.calls != 8 {
		t.Fatalf("failure disguised: %+v", r)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "synthetic-secret") {
		t.Fatal("raw provider error leaked")
	}
	ctx, cancel := context.WithCancel(ctx)
	p = &evaluationFaultProvider{cancel: cancel}
	r, err = RunEvaluation(ctx, p, evaluationTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || r.NotRun != 7 || p.calls != 1 {
		t.Fatalf("cancellation not bounded: %+v", r)
	}
}

func TestEvaluationControllerDoesNotExecuteParsedAction(t *testing.T) {
	p := &evaluationFaultProvider{response: `{"intent":"execute","parameters":{"prompt":"never execute"},"response":"ok"}`}
	r, err := RunEvaluation(evaluationTestContext(t, "test"), p, evaluationTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	if p.calls != 8 || r.Passed != 0 || r.Failed != 8 {
		t.Fatalf("unexpected action execution or acceptance: %+v", r)
	}
}

type evaluationUsageProvider struct{ reported bool }

func (*evaluationUsageProvider) Name() string     { return "test" }
func (*evaluationUsageProvider) Models() []string { return []string{"scripted-v1"} }
func (p *evaluationUsageProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	response, err := NewSyntheticEvaluationProvider().Complete(ctx, messages, opts)
	if response != nil {
		response.Usage.Reported = p.reported
	}
	return response, err
}

func TestEvaluationUsageDistinguishesMissingFromReportedZero(t *testing.T) {
	for _, reported := range []bool{false, true} {
		report, err := RunEvaluation(evaluationTestContext(t, "test"), &evaluationUsageProvider{reported: reported}, evaluationTestOptions())
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range report.Results {
			if (row.Usage != nil) != reported {
				t.Fatalf("reported=%v usage=%+v", reported, row.Usage)
			}
			if reported && (row.UsageProvenance != "adapter_reported" || row.Usage.TotalTokens != 0) {
				t.Fatal("reported zero was changed")
			}
		}
	}
}

func TestEvaluationRejectsUnboundedOptionsBeforeDispatch(t *testing.T) {
	for _, options := range []EvaluationOptions{
		{Model: "scripted-v1", Repetitions: 0, CaseTimeout: time.Second},
		{Model: "scripted-v1", Repetitions: 11, CaseTimeout: time.Second},
		{Model: "scripted-v1", Repetitions: 1},
		{Model: "scripted-v1", Repetitions: 1, CaseTimeout: 3 * time.Minute},
		{Model: "unregistered", Repetitions: 1, CaseTimeout: time.Second},
	} {
		p := &evaluationFaultProvider{}
		if _, err := RunEvaluation(evaluationTestContext(t, "test"), p, options); err == nil || p.calls != 0 {
			t.Fatalf("unsafe options accepted: %+v", options)
		}
	}
}

type evaluationMemoryRecorder struct {
	events   []model.InferenceEvent
	failKind string
}

func (r *evaluationMemoryRecorder) RecordInference(_ context.Context, event model.InferenceEvent) error {
	r.events = append(r.events, event)
	if event.Kind == r.failKind {
		return fmt.Errorf("synthetic-private-accounting-error")
	}
	return nil
}
func TestEvaluationRecordsValidatedOutcomesAndStopsOnLedgerFailure(t *testing.T) {
	for _, failKind := range []string{"", "attempt_started", "task_finished"} {
		recorder := &evaluationMemoryRecorder{failKind: failKind}
		options := evaluationTestOptions()
		options.Recorder = recorder
		ctx := WithInferenceMetadata(evaluationTestContext(t, "synthetic"), InferenceMetadata{TenantID: "synthetic-tenant"})
		report, err := RunEvaluation(ctx, NewSyntheticEvaluationProvider(), options)
		if err != nil {
			t.Fatal(err)
		}
		if failKind != "" {
			if report.Errors != 1 || report.NotRun != 7 || report.Passed != 0 {
				t.Fatalf("accounting failure disguised: %+v", report)
			}
			wantCalls := 1
			if failKind == "attempt_started" {
				wantCalls = 0
			}
			if report.Results[0].ProviderCalls != wantCalls {
				t.Fatal("inference bypassed accounting")
			}
			continue
		}
		if len(recorder.events) != 24 || report.Passed != 8 {
			t.Fatalf("missing events: %d", len(recorder.events))
		}
		for i, event := range recorder.events {
			if event.TenantID != "synthetic-tenant" || event.TaskID != report.Results[i/3].TaskID {
				t.Fatal("lost tenant/task attribution")
			}
			if i%3 == 2 && (event.Kind != "task_finished" || event.Status != "validated_pass" || event.HumanInterventions != nil) {
				t.Fatalf("wrong validation event: %+v", event)
			}
		}
	}
}

func TestEvaluationRejectsInvalidRatesBeforeDispatch(t *testing.T) {
	p := &evaluationFaultProvider{}
	opts := evaluationTestOptions()
	opts.RateCards = []RateCard{{Provider: "test", Model: "scripted-v1"}}
	if _, err := RunEvaluation(evaluationTestContext(t, "test"), p, opts); err == nil || p.calls != 0 {
		t.Fatal("invalid rate provenance accepted")
	}
}
