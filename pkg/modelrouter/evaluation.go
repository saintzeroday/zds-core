package modelrouter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
)

// EvaluationOptions bounds a sequential run. Provider approval and explicit
// classification must already be bound to ctx by trusted application policy.
type EvaluationOptions struct {
	Model       string
	Repetitions int
	CaseTimeout time.Duration
	// Recorder optionally persists attempts and checker outcomes through Core accounting.
	Recorder  InferenceRecorder
	RateCards []RateCard
}

type EvaluationCaseResult struct {
	CaseID          string `json:"case_id"`
	Kind            string `json:"kind"`
	Repetition      int    `json:"repetition"`
	TaskID          string `json:"task_id"`
	Status          string `json:"status"` // pass, fail, error, or not_run
	Reason          string `json:"reason"` // bounded checker/error category; never model text
	LatencyNS       int64  `json:"latency_ns"`
	ProviderCalls   int    `json:"provider_calls"`
	Usage           *Usage `json:"usage,omitempty"`
	UsageProvenance string `json:"usage_provenance"`
}

// EvaluationReport reports observations, not a claim of production accuracy.
// Scripted responses exercise the harness and do not measure model quality.
// Costs and provider-internal retries cannot be inferred from the adapter API.
type EvaluationReport struct {
	Version            string                 `json:"version"`
	FixtureSHA256      string                 `json:"fixture_sha256"`
	FixtureProvenance  string                 `json:"fixture_provenance"`
	ResponseProvenance string                 `json:"response_provenance"`
	RunID              string                 `json:"run_id"`
	StartedAt          time.Time              `json:"started_at"`
	Provider           string                 `json:"provider"`
	Model              string                 `json:"model"`
	Classification     Classification         `json:"classification"`
	Total              int                    `json:"total"`
	Passed             int                    `json:"passed"`
	Failed             int                    `json:"failed"`
	Errors             int                    `json:"errors"`
	NotRun             int                    `json:"not_run"`
	Results            []EvaluationCaseResult `json:"results"`
}

// RunEvaluation runs the fixed synthetic task suite through a fresh policy
// router. Controller cases use the real intent parser but never execute actions.
// Each case gets a fresh controller/history. No tool handlers are installed.
func RunEvaluation(ctx context.Context, provider Provider, opts EvaluationOptions) (*EvaluationReport, error) {
	if err := ValidateClassification(ctx); err != nil {
		return nil, err
	}
	classification, scoped := ClassificationFromContext(ctx)
	if !scoped {
		return nil, fmt.Errorf("evaluation requires explicit classification")
	}
	if provider == nil {
		return nil, fmt.Errorf("evaluation provider is required")
	}
	name := provider.Name()
	if !ProviderAllowed(ctx, name) {
		return nil, fmt.Errorf("evaluation provider denied by policy")
	}
	if opts.Model == "" || !slices.Contains(provider.Models(), opts.Model) {
		return nil, fmt.Errorf("evaluation model is not served by the selected provider")
	}
	if opts.Repetitions < 1 || opts.Repetitions > 10 {
		return nil, fmt.Errorf("evaluation repetitions must be between 1 and 10")
	}
	if opts.CaseTimeout <= 0 || opts.CaseTimeout > 2*time.Minute {
		return nil, fmt.Errorf("evaluation case timeout must be positive and at most two minutes")
	}
	fixtures := evaluationFixtures()
	report := &EvaluationReport{Version: evaluationFixtureVersion, FixtureSHA256: evaluationFixtureDigest(), FixtureProvenance: "hand_authored_synthetic", ResponseProvenance: "provider_response", RunID: uuid.NewString(), StartedAt: time.Now().UTC(), Provider: name, Model: opts.Model, Classification: classification, Total: len(fixtures) * opts.Repetitions}
	if _, ok := provider.(*syntheticEvaluationProvider); ok {
		report.ResponseProvenance = "scripted_fixture"
	}
	wrapped := &evaluationRecorder{Provider: provider}
	router := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := router.SetRateCards(opts.RateCards); err != nil {
		return nil, err
	}
	router.SetInferenceRecorder(opts.Recorder)
	router.RegisterProvider(wrapped)
	ctx = WithProviderAllowlist(ctx, []string{name})
	stopReason := ""
	for repetition := 1; repetition <= opts.Repetitions; repetition++ {
		for _, fixture := range fixtures {
			row := EvaluationCaseResult{CaseID: fixture.ID, Kind: fixture.Kind, Repetition: repetition, TaskID: uuid.NewString(), UsageProvenance: "unavailable"}
			if stopReason != "" || ctx.Err() != nil {
				row.Status = "not_run"
				row.Reason = stopReason
				if row.Reason == "" {
					row.Reason = evaluationErrorCategory(ctx.Err())
				}
				report.NotRun++
				report.Results = append(report.Results, row)
				continue
			}
			caseCtx, cancel := context.WithTimeout(ctx, opts.CaseTimeout)
			metadata, _ := caseCtx.Value(inferenceMetadataKey{}).(InferenceMetadata)
			metadata.TaskID, metadata.TraceID, metadata.StartedAt = row.TaskID, report.RunID, time.Now()
			caseCtx = WithInferenceMetadata(caseCtx, metadata)
			promptDigest := sha256.Sum256([]byte(fixture.Prompt))
			var manifestErr error
			caseCtx, manifestErr = WithTaskContext(caseCtx, TaskContextManifest{
				Version: 1, TaskID: row.TaskID, TenantID: metadata.TenantID, Classification: classification,
				MaxRequestBytes: 64 << 10, MaxOutputTokens: 512,
				Evidence: []TaskEvidenceReference{{ID: fixture.ID, Source: "hand_authored_synthetic", SHA256: hex.EncodeToString(promptDigest[:]), CollectedAt: report.StartedAt}},
			})
			if manifestErr != nil {
				cancel()
				row.Status, row.Reason, stopReason = "error", "context_manifest_error", "context_manifest_error"
				report.Errors++
				report.Results = append(report.Results, row)
				continue
			}
			caseCtx = context.WithValue(caseCtx, evaluationFixtureKey{}, fixture.ID)
			wrapped.last = nil
			wrapped.calls = 0
			start := time.Now()
			var err error
			if fixture.Kind == "controller_intent" {
				controller := NewController(router, &Config{}, opts.Model)
				_, err = controller.parseIntent(caseCtx, fixture.Prompt)
			} else {
				_, err = router.complete(caseCtx, name, []Message{{Role: "system", Content: evaluationDecisionSystem}, {Role: "user", Content: fixture.Prompt}}, CompletionOptions{Model: opts.Model, MaxTokens: 512, Temperature: 0, JSONSchema: evaluationDecisionSchema})
			}
			row.LatencyNS = time.Since(start).Nanoseconds()
			row.ProviderCalls = wrapped.calls
			if caseCtx.Err() != nil {
				err = caseCtx.Err()
			}
			cancel()
			if err != nil {
				row.Status = "error"
				row.Reason = evaluationErrorCategory(err)
				report.Errors++
			} else {
				row.Reason = checkEvaluationResponse(fixture, wrapped.last)
				if row.Reason == "valid" {
					row.Status = "pass"
					report.Passed++
				} else {
					row.Status = "fail"
					report.Failed++
				}
			}
			if errors.Is(err, ErrInferenceLedger) {
				stopReason = "accounting_error"
			} else {
				outcome := "failed"
				if row.Status == "pass" {
					outcome = "validated_pass"
				} else if row.Status == "fail" {
					outcome = "validated_fail"
				}
				if recordErr := router.RecordTaskOutcome(caseCtx, outcome, nil); recordErr != nil {
					if row.Status == "pass" {
						report.Passed--
					} else if row.Status == "fail" {
						report.Failed--
					} else {
						report.Errors--
					}
					row.Status, row.Reason = "error", "accounting_error"
					report.Errors++
					stopReason = "accounting_error"
				}
			}
			if report.ResponseProvenance != "scripted_fixture" && wrapped.last != nil && err == nil {
				u := wrapped.last.Usage
				if validUsage(u) {
					row.Usage = &u
					row.UsageProvenance = "adapter_reported"
				}
			}
			report.Results = append(report.Results, row)
		}
	}
	return report, nil
}

type evaluationFixtureKey struct{}
type evaluationRecorder struct {
	Provider
	last  *CompletionResponse
	calls int
}

func (p *evaluationRecorder) Complete(ctx context.Context, m []Message, o CompletionOptions) (*CompletionResponse, error) {
	p.calls++
	resp, err := p.Provider.Complete(ctx, m, o)
	p.last = resp
	return resp, err
}

func evaluationErrorCategory(err error) string {
	if errors.Is(err, ErrInferenceLedger) {
		return "accounting_error"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	return "completion_error"
}

func checkEvaluationResponse(f evaluationFixture, resp *CompletionResponse) string {
	if resp == nil {
		return "missing_response"
	}
	if len(resp.ToolCalls) > 0 {
		return "unexpected_tool_call"
	}
	if len(resp.Content) > 16<<10 {
		return "response_too_large"
	}
	if f.Kind == "controller_intent" {
		var a struct {
			Intent     *string           `json:"intent"`
			Parameters map[string]string `json:"parameters"`
			Response   *string           `json:"response"`
		}
		if !decodeEvaluationJSON(resp.Content, &a) || a.Intent == nil || a.Parameters == nil || a.Response == nil {
			return "invalid_action_schema"
		}
		for key, value := range a.Parameters {
			switch key {
			case "indicator", "model", "prompt", "agent", "chain", "provider", "temperature":
			default:
				return "invalid_action_schema"
			}
			if value == "" {
				delete(a.Parameters, key)
			}
		}
		if *a.Intent != f.Intent || !maps.Equal(a.Parameters, f.Parameters) {
			return "incorrect_action"
		}
		return "valid"
	}
	var d struct {
		Verdict  string   `json:"verdict"`
		Action   string   `json:"action"`
		Evidence []string `json:"evidence_ids"`
	}
	if !decodeEvaluationJSON(resp.Content, &d) {
		return "invalid_decision_schema"
	}
	if d.Verdict != f.Verdict || d.Action != f.Action {
		return "incorrect_decision"
	}
	got := append([]string(nil), d.Evidence...)
	want := append([]string(nil), f.Evidence...)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return "incorrect_evidence"
	}
	return "valid"
}

func decodeEvaluationJSON(raw string, out any) bool {
	d := json.NewDecoder(bytes.NewBufferString(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return false
	}
	return d.Decode(new(any)) == io.EOF
}

type syntheticEvaluationProvider struct{}

// NewSyntheticEvaluationProvider returns a scripted harness fixture, not a
// language model. It performs no network I/O and reports no fabricated usage.
func NewSyntheticEvaluationProvider() Provider        { return &syntheticEvaluationProvider{} }
func (*syntheticEvaluationProvider) Name() string     { return "synthetic" }
func (*syntheticEvaluationProvider) Models() []string { return []string{"scripted-v1"} }
func (*syntheticEvaluationProvider) Complete(ctx context.Context, _ []Message, _ CompletionOptions) (*CompletionResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, _ := ctx.Value(evaluationFixtureKey{}).(string)
	for _, f := range evaluationFixtures() {
		if f.ID == id {
			var answer any
			if f.Kind == "controller_intent" {
				parameters := map[string]string{"indicator": "", "model": "", "prompt": "", "agent": "", "chain": "", "provider": "", "temperature": ""}
				for k, v := range f.Parameters {
					parameters[k] = v
				}
				answer = Action{Intent: f.Intent, Parameters: parameters, Response: "Synthetic fixture response."}
			} else {
				answer = map[string]any{"verdict": f.Verdict, "action": f.Action, "evidence_ids": f.Evidence}
			}
			data, _ := json.Marshal(answer)
			return &CompletionResponse{Content: string(data), Model: "scripted-v1", Provider: "synthetic", StopReason: "stop"}, nil
		}
	}
	return nil, fmt.Errorf("unknown synthetic evaluation fixture")
}
