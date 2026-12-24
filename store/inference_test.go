package store

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

type accountingProvider struct {
	name   string
	calls  int
	cancel context.CancelFunc
	fail   bool
}

func (p *accountingProvider) Name() string     { return p.name }
func (p *accountingProvider) Models() []string { return []string{p.name + "-model"} }
func (p *accountingProvider) Complete(context.Context, []modelrouter.Message, modelrouter.CompletionOptions) (*modelrouter.CompletionResponse, error) {
	p.calls++
	if p.cancel != nil {
		p.cancel()
		return nil, context.Canceled
	}
	if p.fail {
		return nil, errors.New("private-error-body")
	}
	return &modelrouter.CompletionResponse{Content: "private-response-body", Usage: modelrouter.Usage{Reported: true, PromptTokens: 3, CompletionTokens: 2, TotalTokens: 5}}, nil
}
func accountingContext() context.Context {
	return modelrouter.WithInferenceMetadata(context.Background(), modelrouter.InferenceMetadata{TenantID: "1", TaskID: "task-a", TraceID: "trace-a"})
}
func accountingRouter(t *testing.T, db *DB) (*modelrouter.Router, *accountingProvider) {
	t.Helper()
	recorder, err := db.NewInferenceRecorder(1)
	if err != nil {
		t.Fatal(err)
	}
	r := modelrouter.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.SetInferenceRecorder(recorder)
	p := &accountingProvider{name: "fixture"}
	r.RegisterProvider(p)
	return r, p
}

func TestInferenceAccountingPersistsTaskWithoutContents(t *testing.T) {
	db := mustOpen(t)
	r, p := accountingRouter(t, db)
	if err := r.SetRateCards([]modelrouter.RateCard{{Provider: p.name, Model: p.Models()[0], Revision: "fixture-rate-v1", EffectiveDate: "2026-01-01", Source: "https://example.com/synthetic-rates", InputMicrosPerMillion: 1000000, OutputMicrosPerMillion: 2000000}}); err != nil {
		t.Fatal(err)
	}
	ctx := accountingContext()
	response, err := r.Complete(ctx, []modelrouter.Message{{Role: "user", Content: "private-prompt-body"}}, modelrouter.CompletionOptions{Model: p.Models()[0]})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RecordTaskOutcome(ctx, "executed", nil); err != nil {
		t.Fatal(err)
	}
	summary, err := db.InferenceTaskSummary(ctx, 1, "task-a")
	if err != nil {
		t.Fatal(err)
	}
	if summary.StartedCalls != 1 || summary.FinishedCalls != 1 || summary.UnfinishedCalls != 0 || summary.KnownUsageCalls != 1 || summary.TotalTokens != 5 || summary.EstimatedUSDMicros != 7 || summary.KnownEstimateCalls != 1 || summary.Outcome != "executed" || summary.HumanInterventions != nil {
		t.Fatalf("summary = %+v", summary)
	}
	if response.TaskID != "task-a" || response.InferenceID == "" {
		t.Fatalf("response identifiers = %+v", response)
	}
	rows, err := db.ListAuditEvents(1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("events = %d", len(rows))
	}
	for _, row := range rows {
		for _, secret := range []string{"private-prompt-body", "private-response-body", "private-error-body"} {
			if strings.Contains(row.Metadata, secret) {
				t.Fatal("content leaked to durable accounting")
			}
		}
	}
	if _, err := db.InferenceTaskSummary(ctx, 2, "task-a"); err == nil {
		t.Fatal("cross-tenant accounting visible")
	}
	if err := r.RecordTaskOutcome(ctx, "validated_pass", nil); err != nil {
		t.Fatal(err)
	}
	summary, err = db.InferenceTaskSummary(ctx, 1, "task-a")
	if err != nil || summary.Outcome != "validated_pass" {
		t.Fatalf("validated outcome = %+v, %v", summary, err)
	}
}

func TestInferenceAccountingUnavailablePreventsDispatch(t *testing.T) {
	db := mustOpen(t)
	r, p := accountingRouter(t, db)
	db.Close()
	_, err := r.Complete(accountingContext(), nil, modelrouter.CompletionOptions{Model: p.Models()[0]})
	if !errors.Is(err, modelrouter.ErrInferenceLedger) || p.calls != 0 {
		t.Fatalf("err=%v calls=%d", err, p.calls)
	}
}

func TestInferenceAccountingCancellationKeepsFailure(t *testing.T) {
	db := mustOpen(t)
	r, p := accountingRouter(t, db)
	ctx, cancel := context.WithCancel(accountingContext())
	defer cancel()
	p.cancel = cancel
	_, err := r.Complete(ctx, nil, modelrouter.CompletionOptions{Model: p.Models()[0]})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	summary, err := db.InferenceTaskSummary(context.Background(), 1, "task-a")
	if err != nil {
		t.Fatal(err)
	}
	if summary.FailedCalls != 1 || summary.UnfinishedCalls != 0 || summary.KnownUsageCalls != 0 || summary.KnownEstimateCalls != 0 {
		t.Fatalf("summary = %+v", summary)
	}
}

type failingFinishRecorder struct{ delegate modelrouter.InferenceRecorder }

func (r failingFinishRecorder) RecordInference(ctx context.Context, event model.InferenceEvent) error {
	if event.Kind == "attempt_finished" {
		return errors.New("private-database-error")
	}
	return r.delegate.RecordInference(ctx, event)
}
func TestInferenceAccountingLostFinishStopsFallback(t *testing.T) {
	db := mustOpen(t)
	r, p := accountingRouter(t, db)
	p.fail = true
	recorder, err := db.NewInferenceRecorder(1)
	if err != nil {
		t.Fatal(err)
	}
	r.SetInferenceRecorder(failingFinishRecorder{recorder})
	other := &accountingProvider{name: "second"}
	r.RegisterProvider(other)
	r.SetFallbackChain("test", []string{p.name, other.name})
	_, err = r.CompleteWithFallback(accountingContext(), "test", nil, modelrouter.CompletionOptions{})
	if !errors.Is(err, modelrouter.ErrInferenceLedger) || p.calls != 1 || other.calls != 0 {
		t.Fatalf("error %v; calls %d/%d", err, p.calls, other.calls)
	}
	summary, err := db.InferenceTaskSummary(context.Background(), 1, "task-a")
	if err != nil {
		t.Fatal(err)
	}
	if summary.UnfinishedCalls != 1 || summary.Outcome != "unknown" {
		t.Fatalf("summary = %+v", summary)
	}
}
func TestInferenceAccountingTenantBinding(t *testing.T) {
	db := mustOpen(t)
	r, p := accountingRouter(t, db)
	ctx := modelrouter.WithInferenceMetadata(context.Background(), modelrouter.InferenceMetadata{TaskID: "task-a", TraceID: "trace-a", TenantID: "99"})
	if _, err := r.Complete(ctx, nil, modelrouter.CompletionOptions{Model: p.Models()[0]}); !errors.Is(err, modelrouter.ErrInferenceLedger) || p.calls != 0 {
		t.Fatalf("err=%v, calls=%d", err, p.calls)
	}
}

func TestInferenceAccountingRejectsCredentialBearingRateSource(t *testing.T) {
	db := mustOpen(t)
	recorder, err := db.NewInferenceRecorder(1)
	if err != nil {
		t.Fatal(err)
	}
	zero := int64(0)
	for _, source := range []string{"https://user:synthetic-secret@example.com/pricing", "https://example.com/pricing?token=synthetic-secret"} {
		event := model.InferenceEvent{Version: 1, Kind: "attempt_finished", Status: "ok", TaskID: "task", TraceID: "trace", InferenceID: "call", TenantID: "1", Provider: "fixture", Model: "model", Attempt: 1, Timestamp: time.Now().UTC(), Usage: &model.InferenceUsage{}, EstimatedUSDMicros: &zero, RateRevision: "v1", CostBasis: "operator_standard_uncached_estimate", Rate: &model.InferenceRate{Provider: "fixture", Model: "model", Revision: "v1", Source: source, EffectiveDate: "2026-01-01"}}
		if err := recorder.RecordInference(context.Background(), event); err == nil {
			t.Fatal("credential-bearing source persisted")
		}
	}
	var count int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE resource='inference_task'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("rejected metadata was written")
	}
}
