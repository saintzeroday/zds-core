package modelrouter

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"
)

// mockProvider is a test double that returns canned responses.
type mockProvider struct {
	name      string
	models    []string
	response  *CompletionResponse
	err       error
	callCount int
}

func (m *mockProvider) Name() string    { return m.name }
func (m *mockProvider) Models() []string { return m.models }
func (m *mockProvider) Complete(_ context.Context, _ []Message, opts CompletionOptions) (*CompletionResponse, error) {
	m.callCount++
	if m.err != nil {
		return nil, m.err
	}
	resp := *m.response
	resp.Model = opts.Model
	return &resp, nil
}

func TestRouterComplete(t *testing.T) {
	router := NewRouter(slog.Default())
	mock := &mockProvider{
		name:   "test",
		models: []string{"test-model"},
		response: &CompletionResponse{
			Content:    "hello world",
			Provider:   "test",
			StopReason: "end_turn",
			Usage:      Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
		},
	}
	router.RegisterProvider(mock)

	msgs := []Message{{Role: "user", Content: "hi"}}
	opts := CompletionOptions{Model: "test-model"}

	resp, err := router.Complete(context.Background(), msgs, opts)
	if err != nil {
		t.Fatalf("Complete() error = %v", err)
	}

	if resp.Content != "hello world" {
		t.Errorf("Complete() content = %q, want %q", resp.Content, "hello world")
	}
	if resp.Provider != "test" {
		t.Errorf("Complete() provider = %q, want %q", resp.Provider, "test")
	}
	if resp.Usage.TotalTokens != 15 {
		t.Errorf("Complete() total tokens = %d, want %d", resp.Usage.TotalTokens, 15)
	}
	if mock.callCount != 1 {
		t.Errorf("Complete() call count = %d, want %d", mock.callCount, 1)
	}
}

func TestRouterCompleteUnknownModel(t *testing.T) {
	router := NewRouter(slog.Default())
	msgs := []Message{{Role: "user", Content: "hi"}}
	opts := CompletionOptions{Model: "nonexistent"}

	_, err := router.Complete(context.Background(), msgs, opts)
	if err == nil {
		t.Fatal("Complete() with unknown model should error")
	}
}

func TestRouterCompleteEmptyModel(t *testing.T) {
	router := NewRouter(slog.Default())
	msgs := []Message{{Role: "user", Content: "hi"}}
	opts := CompletionOptions{}

	_, err := router.Complete(context.Background(), msgs, opts)
	if err == nil {
		t.Fatal("Complete() with empty model should error")
	}
}

func TestFallbackChain(t *testing.T) {
	router := NewRouter(slog.Default())

	failing := &mockProvider{
		name:   "failing",
		models: []string{"fail-model"},
		err:    fmt.Errorf("service unavailable"),
	}
	working := &mockProvider{
		name:   "working",
		models: []string{"work-model"},
		response: &CompletionResponse{
			Content:  "fallback response",
			Provider: "working",
		},
	}

	router.RegisterProvider(failing)
	router.RegisterProvider(working)
	router.SetFallbackChain("test-chain", []string{"failing", "working"})

	msgs := []Message{{Role: "user", Content: "hi"}}
	opts := CompletionOptions{Model: "fail-model"}

	resp, err := router.CompleteWithFallback(context.Background(), "test-chain", msgs, opts)
	if err != nil {
		t.Fatalf("CompleteWithFallback() error = %v", err)
	}
	if resp.Content != "fallback response" {
		t.Errorf("CompleteWithFallback() content = %q, want %q", resp.Content, "fallback response")
	}
	if failing.callCount != 1 {
		t.Errorf("failing provider call count = %d, want %d", failing.callCount, 1)
	}
	if working.callCount != 1 {
		t.Errorf("working provider call count = %d, want %d", working.callCount, 1)
	}
}

func TestFallbackChainAllFail(t *testing.T) {
	router := NewRouter(slog.Default())

	p1 := &mockProvider{name: "p1", models: []string{"m1"}, err: fmt.Errorf("down")}
	p2 := &mockProvider{name: "p2", models: []string{"m2"}, err: fmt.Errorf("also down")}

	router.RegisterProvider(p1)
	router.RegisterProvider(p2)
	router.SetFallbackChain("doomed", []string{"p1", "p2"})

	msgs := []Message{{Role: "user", Content: "hi"}}
	_, err := router.CompleteWithFallback(context.Background(), "doomed", msgs, CompletionOptions{Model: "m1"})
	if err == nil {
		t.Fatal("CompleteWithFallback() with all failing should error")
	}
}

func TestFallbackChainNotFound(t *testing.T) {
	router := NewRouter(slog.Default())
	msgs := []Message{{Role: "user", Content: "hi"}}
	_, err := router.CompleteWithFallback(context.Background(), "nonexistent", msgs, CompletionOptions{})
	if err == nil {
		t.Fatal("CompleteWithFallback() with unknown chain should error")
	}
}

func TestBridgeLLMClient(t *testing.T) {
	router := NewRouter(slog.Default())
	mock := &mockProvider{
		name:   "test",
		models: []string{"test-model"},
		response: &CompletionResponse{
			Content:  `{"risk_score": 85}`,
			Provider: "test",
		},
	}
	router.RegisterProvider(mock)

	bridge := NewBridgeLLMClient(router, "test-model", 2048, 0.1)
	result, err := bridge.Complete(context.Background(), "You are an analyst.", "Classify 1.2.3.4")
	if err != nil {
		t.Fatalf("Bridge.Complete() error = %v", err)
	}
	if result != `{"risk_score": 85}` {
		t.Errorf("Bridge.Complete() = %q, want JSON", result)
	}
}

func TestBridgeLLMClientWithFallback(t *testing.T) {
	router := NewRouter(slog.Default())
	failing := &mockProvider{name: "p1", models: []string{"m1"}, err: fmt.Errorf("down")}
	working := &mockProvider{
		name:   "p2",
		models: []string{"m2"},
		response: &CompletionResponse{
			Content:  "ok",
			Provider: "p2",
		},
	}
	router.RegisterProvider(failing)
	router.RegisterProvider(working)
	router.SetFallbackChain("resilient", []string{"p1", "p2"})

	bridge := NewBridgeLLMClientWithFallback(router, "resilient", 1024, 0.5)
	result, err := bridge.Complete(context.Background(), "system", "user")
	if err != nil {
		t.Fatalf("BridgeWithFallback.Complete() error = %v", err)
	}
	if result != "ok" {
		t.Errorf("BridgeWithFallback.Complete() = %q, want %q", result, "ok")
	}
}

func TestProviderNames(t *testing.T) {
	router := NewRouter(slog.Default())
	p1 := &mockProvider{name: "alpha", models: []string{"a"}}
	p2 := &mockProvider{name: "beta", models: []string{"b"}}
	router.RegisterProvider(p1)
	router.RegisterProvider(p2)

	names := router.ProviderNames()
	if len(names) != 2 {
		t.Errorf("ProviderNames() returned %d, want 2", len(names))
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if len(cfg.Providers) != 4 {
		t.Errorf("DefaultConfig() providers = %d, want 4", len(cfg.Providers))
	}
	if len(cfg.Fallbacks) != 3 {
		t.Errorf("DefaultConfig() fallbacks = %d, want 3", len(cfg.Fallbacks))
	}
	if len(cfg.Agents) != 2 {
		t.Errorf("DefaultConfig() agents = %d, want 2", len(cfg.Agents))
	}

	// Config should be serializable.
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal(DefaultConfig()) error = %v", err)
	}

	var roundtrip Config
	if err := json.Unmarshal(data, &roundtrip); err != nil {
		t.Fatalf("Unmarshal(DefaultConfig()) error = %v", err)
	}
}
