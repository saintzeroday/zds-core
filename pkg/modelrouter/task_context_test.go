package modelrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/saintzeroday/zds-core/model"
	"testing"
	"time"
)

func TestTaskContextScopesEvidenceAndBudgetsBeforeDispatch(t *testing.T) {
	ctx := WithInferenceMetadata(context.Background(), InferenceMetadata{TaskID: "task", TraceID: "trace", TenantID: "1"})
	ctx, err := WithClassification(ctx, ClassificationPublic, ClassificationPolicy{ClassificationPublic: {"fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("synthetic evidence"))
	manifest := TaskContextManifest{Version: 1, TaskID: "task", TenantID: "1", Classification: ClassificationPublic, MaxRequestBytes: 100, MaxOutputTokens: 10, Evidence: []TaskEvidenceReference{{ID: "E1", Source: "synthetic", SHA256: hex.EncodeToString(digest[:]), CollectedAt: time.Now().UTC()}}}
	ctx, err = WithTaskContext(ctx, manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Evidence[0].ID = "mutated"
	snapshot, hash, ok := TaskContextFromContext(ctx)
	if !ok || snapshot.Evidence[0].ID != "E1" || len(hash) != 64 {
		t.Fatal("manifest not copied")
	}
	snapshot.Evidence[0].ID = "also-mutated"
	p := &mockProvider{name: "fixture", models: []string{"fixture-model"}, response: &CompletionResponse{Content: "ok"}}
	router := NewRouter(nil)
	router.RegisterProvider(p)
	if _, err := router.Complete(ctx, []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{Model: "fixture-model", MaxTokens: 10}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		ctx      context.Context
		messages []Message
		max      int
	}{
		{ctx, nil, 11}, {ctx, nil, 0}, {ctx, []Message{{Role: "user", Content: string(make([]byte, 101))}}, 10},
		{WithInferenceMetadata(ctx, InferenceMetadata{TaskID: "task", TenantID: "2"}), nil, 10},
	} {
		if _, err := router.Complete(test.ctx, test.messages, CompletionOptions{Model: "fixture-model", MaxTokens: test.max}); err == nil {
			t.Fatal("invalid context dispatched")
		}
	}
	if p.callCount != 1 {
		t.Fatal("budget checks ran after provider")
	}
	snapshot, _, _ = TaskContextFromContext(ctx)
	snapshot.MaxRequestBytes++
	invalid, err := WithTaskContext(ctx, snapshot)
	if err == nil {
		t.Fatal("nested context replaced")
	}
	snapshot.MaxRequestBytes--
	if _, err := WithTaskContext(invalid, snapshot); err == nil {
		t.Fatal("invalid context repaired")
	}
}

type failFirstFinishRecorder struct{ failed bool }

func (r *failFirstFinishRecorder) RecordInference(_ context.Context, event model.InferenceEvent) error {
	if event.Kind == "attempt_finished" && !r.failed {
		r.failed = true
		return errors.New("synthetic ledger loss")
	}
	return nil
}
func TestControllerComparisonStopsAfterLostAccounting(t *testing.T) {
	router := NewRouter(nil)
	a := &mockProvider{name: "a", models: []string{"a-model"}, response: &CompletionResponse{Content: "ok"}}
	b := &mockProvider{name: "b", models: []string{"b-model"}, response: &CompletionResponse{Content: "ok"}}
	router.RegisterProvider(a)
	router.RegisterProvider(b)
	router.SetInferenceRecorder(&failFirstFinishRecorder{})
	controller := NewController(router, DefaultConfig(), "a-model")
	if _, err := controller.handleCompare(context.Background(), map[string]string{"prompt": "synthetic"}); !errors.Is(err, ErrInferenceLedger) {
		t.Fatalf("error=%v", err)
	}
	if a.callCount != 1 || b.callCount != 0 {
		t.Fatal("comparison continued after accounting loss")
	}
}
func TestControllerComparisonReturnsProviderFailure(t *testing.T) {
	router := NewRouter(nil)
	p := &mockProvider{name: "a", models: []string{"a-model"}, err: errors.New("synthetic provider failure")}
	router.RegisterProvider(p)
	controller := NewController(router, DefaultConfig(), "a-model")
	if result, err := controller.handleCompare(context.Background(), map[string]string{"prompt": "synthetic"}); err == nil || result == "" {
		t.Fatal("failed comparison reported success or lost review text")
	}
}

func TestTaskContextRejectsLargeManifestWithoutRetainingIt(t *testing.T) {
	ctx := WithInferenceMetadata(context.Background(), InferenceMetadata{TaskID: "task"})
	ctx, _ = WithClassification(ctx, ClassificationPublic, ClassificationPolicy{ClassificationPublic: {"fixture"}})
	manifest := TaskContextManifest{Version: 1, TaskID: "task", Classification: ClassificationPublic, MaxRequestBytes: 100, MaxOutputTokens: 10, Evidence: make([]TaskEvidenceReference, 65)}
	denied, err := WithTaskContext(ctx, manifest)
	if err == nil {
		t.Fatal("oversize manifest accepted")
	}
	if len(denied.Value(taskManifestKey{}).(taskManifestScope).manifest.Evidence) != 0 {
		t.Fatal("rejected manifest retained")
	}
	manifest.Evidence = nil
	ctx, err = WithTaskContext(ctx, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateTaskContext(ctx, make([]Message, 65), CompletionOptions{MaxTokens: 10}); err == nil {
		t.Fatal("empty elements bypassed budget")
	}
}

func TestControllerTemperatureRejectsNonFiniteAndTrailingInput(t *testing.T) {
	controller := setupController(Action{})
	for _, value := range []string{"NaN", "Inf", "-Inf", "0.3junk"} {
		before := controller.config.Agents["general"].Temperature
		controller.handleSetTemperature(map[string]string{"agent": "general", "temperature": value})
		if controller.config.Agents["general"].Temperature != before {
			t.Fatalf("invalid temperature %q applied", value)
		}
	}
}
