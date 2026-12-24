package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	promptguard "github.com/saintzeroday/zds-core/internal/promptguard"
)

func TestInferenceFallbackRecordsShareTaskWithoutContent(t *testing.T) {
	var log bytes.Buffer
	router := NewRouter(slog.New(slog.NewJSONHandler(&log, nil)))
	first := &mockProvider{name: "first", models: []string{"first-model"}, err: errors.New("synthetic-sensitive-error-body")}
	second := &mockProvider{name: "second", models: []string{"second-model"}, response: &CompletionResponse{
		Content: "synthetic-sensitive-output", Usage: Usage{PromptTokens: 10, CompletionTokens: 4, TotalTokens: 14},
	}}
	router.RegisterProvider(first)
	router.RegisterProvider(second)
	router.SetFallbackChain("default", []string{"first", "second"})
	ctx := WithInferenceMetadata(context.Background(), InferenceMetadata{TaskID: "task-test", TraceID: "trace-test", AgentRunID: "run-test", TenantID: "tenant-test"})
	response, err := router.CompleteWithFallback(ctx, "default", []Message{{Role: "user", Content: "synthetic-sensitive-input"}}, CompletionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), "synthetic-sensitive") {
		t.Fatal("inference telemetry contains request, response, or provider error content")
	}
	decoder := json.NewDecoder(&log)
	var records [2]map[string]any
	for i := range records {
		if err := decoder.Decode(&records[i]); err != nil {
			t.Fatal(err)
		}
		row := records[i]
		if row["task_id"] != "task-test" || row["trace_id"] != "trace-test" || row["agent_run_id"] != "run-test" || row["tenant_id"] != "tenant-test" || row["attempt"] != float64(i+1) {
			t.Errorf("incorrect task attribution: %#v", row)
		}
	}
	if records[0]["status"] != "error" || records[1]["status"] != "ok" || records[1]["input_tokens"] != float64(10) || records[1]["output_tokens"] != float64(4) {
		t.Errorf("incorrect invocation outcomes: %#v", records)
	}
	if _, ok := records[0]["input_tokens"]; ok {
		t.Error("unknown failed-attempt usage recorded as known")
	}
	if records[0]["inference_id"] == records[1]["inference_id"] || response.InferenceID != records[1]["inference_id"] || response.TaskID != "task-test" {
		t.Error("invocations must have distinct IDs and response must reference successful invocation")
	}
}

func TestControllerTaskAttributionAndContextBound(t *testing.T) {
	var log bytes.Buffer
	router := NewRouter(slog.New(slog.NewJSONHandler(&log, nil)))
	provider := &functionProvider{name: "test", complete: func(_ context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
		if opts.JSONSchema != nil {
			if messages[0].Role != "system" || messages[0].Content != controllerSystemPrompt {
				t.Error("stable system prefix changed")
			}
			size := 0
			for _, message := range messages {
				size += len(message.Content)
			}
			if len(messages) > controllerMaxHistoryMessages || size > controllerMaxHistoryBytes {
				t.Errorf("unbounded context: %d messages, %d bytes", len(messages), size)
			}
			return &CompletionResponse{Content: `{"intent":"execute","parameters":{"prompt":"synthetic task"},"response":"running"}`}, nil
		}
		return &CompletionResponse{Content: "done"}, nil
	}}
	router.RegisterProvider(provider)
	controller := NewController(router, DefaultConfig(), "test-model")
	for i := 0; i < 25; i++ {
		if _, err := controller.Handle(context.Background(), strings.Repeat("x", 8000)); err != nil {
			t.Fatal(err)
		}
		var first, second map[string]any
		decoder := json.NewDecoder(&log)
		if err := decoder.Decode(&first); err != nil {
			t.Fatal(err)
		}
		if err := decoder.Decode(&second); err != nil {
			t.Fatal(err)
		}
		if first["task_id"] == "" || first["task_id"] != second["task_id"] || first["trace_id"] != second["trace_id"] {
			t.Error("intent parsing and action execution did not share task attribution")
		}
		log.Reset()
	}
	if len(controller.history) > controllerMaxHistoryMessages {
		t.Error("stored context is unbounded")
	}
}

func TestControllerFailedInputDoesNotPoisonHistory(t *testing.T) {
	controller := setupController(Action{Intent: IntentChat, Response: "ok"})
	controller.router.WithPromptGuard(promptguard.NewPipeline(promptguard.WithInputScanner(blockingInputScanner{})))
	if _, err := controller.Handle(context.Background(), "blocked synthetic input"); err == nil {
		t.Fatal("expected blocked input")
	}
	if len(controller.history) != 1 {
		t.Error("blocked input retained in history")
	}
	controller.router.WithPromptGuard(nil)
	if _, err := controller.Handle(context.Background(), "clean input"); err != nil {
		t.Fatal(err)
	}
	if len(controller.history) != 3 {
		t.Error("clean exchange was not retained")
	}
	if _, err := controller.Handle(context.Background(), strings.Repeat("x", controllerMaxMessageBytes+1)); err == nil {
		t.Fatal("oversized input was accepted")
	}
	if len(controller.history) != 3 {
		t.Error("rejected input changed history")
	}
}

func TestProviderPolicyCoversControllerAndFallback(t *testing.T) {
	for _, path := range []string{"direct", "fallback", "compare", "intent"} {
		t.Run(path, func(t *testing.T) {
			router := NewRouter(nil)
			denied := &mockProvider{name: "cloud", models: []string{"cloud-model"}, response: &CompletionResponse{Content: "unexpected"}}
			allowed := &mockProvider{name: "approved", models: []string{"approved-model"}, response: &CompletionResponse{Content: "ok"}}
			router.RegisterProvider(denied)
			router.RegisterProvider(allowed)
			router.SetFallbackChain("default", []string{"cloud", "approved"})
			ctx := WithProviderAllowlist(context.Background(), []string{"approved"})
			controller := NewController(router, DefaultConfig(), "cloud-model")
			switch path {
			case "direct":
				if _, err := router.Complete(ctx, nil, CompletionOptions{Model: "cloud-model"}); err == nil {
					t.Error("direct denied provider accepted")
				}
			case "fallback":
				if _, err := router.CompleteWithFallback(ctx, "default", nil, CompletionOptions{}); err != nil {
					t.Fatal(err)
				}
			case "compare":
				if _, err := controller.handleCompare(ctx, map[string]string{"prompt": "test"}); err != nil {
					t.Fatal(err)
				}
			case "intent":
				if _, err := controller.Handle(ctx, "test"); err == nil {
					t.Error("intent sent to denied provider")
				}
			}
			if denied.callCount != 0 {
				t.Error("policy-denied provider was called")
			}
			if (path == "fallback" || path == "compare") && allowed.callCount != 1 {
				t.Error("eligible provider did not run")
			}
		})
	}
}

func TestProviderAllowlistCannotBeWidenedOrMutated(t *testing.T) {
	names := []string{"approved"}
	ctx := WithProviderAllowlist(context.Background(), names)
	names[0] = "cloud"
	if !ProviderAllowed(ctx, "approved") || ProviderAllowed(ctx, "cloud") {
		t.Error("caller mutated policy")
	}
	ctx = WithProviderAllowlist(ctx, []string{"approved", "cloud"})
	if ProviderAllowed(ctx, "cloud") {
		t.Error("nested scope widened policy")
	}
	ctx = WithProviderAllowlist(ctx, nil)
	if ProviderAllowed(ctx, "approved") {
		t.Error("explicit empty scope must deny all")
	}
}

func TestRouterConcurrentGuardConfiguration(t *testing.T) {
	router := NewRouter(nil)
	router.RegisterProvider(&functionProvider{name: "test", complete: func(context.Context, []Message, CompletionOptions) (*CompletionResponse, error) {
		return &CompletionResponse{}, nil
	}})
	router.SetFallbackChain("default", []string{"test"})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			router.WithPromptGuard(promptguard.NewPipeline())
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if _, err := router.CompleteWithFallback(context.Background(), "default", []Message{{Role: "user", Content: "test"}}, CompletionOptions{}); err != nil {
				t.Error(err)
			}
		}
	}()
	wg.Wait()
}

func TestRouterNilResponseDoesNotPanic(t *testing.T) {
	router := NewRouter(nil)
	router.RegisterProvider(&functionProvider{name: "test", complete: func(context.Context, []Message, CompletionOptions) (*CompletionResponse, error) { return nil, nil }})
	if _, err := router.Complete(context.Background(), nil, CompletionOptions{Model: "test-model"}); err == nil {
		t.Error("nil provider response accepted")
	}
}

func TestProviderErrorRenderingDoesNotExposeResponseBody(t *testing.T) {
	router := NewRouter(nil)
	sensitive := errors.New("synthetic-sensitive-provider-response")
	router.RegisterProvider(&mockProvider{name: "test", models: []string{"test-model"}, err: sensitive})
	router.SetFallbackChain("default", []string{"test"})
	for _, fallback := range []bool{false, true} {
		var err error
		if fallback {
			_, err = router.CompleteWithFallback(context.Background(), "default", nil, CompletionOptions{})
		} else {
			_, err = router.Complete(context.Background(), nil, CompletionOptions{Model: "test-model"})
		}
		if err == nil || strings.Contains(err.Error(), "synthetic-sensitive") || !errors.Is(err, sensitive) {
			t.Errorf("provider error must redact content and preserve identity: %v", err)
		}
	}
}
