package modelrouter

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	promptguard "github.com/saintzeroday/zds-core/internal/promptguard"
)

type functionProvider struct {
	name     string
	complete func(context.Context, []Message, CompletionOptions) (*CompletionResponse, error)
}

func (p *functionProvider) Name() string     { return p.name }
func (p *functionProvider) Models() []string { return []string{p.name + "-model"} }
func (p *functionProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	return p.complete(ctx, messages, opts)
}

type blockingInputScanner struct{}

func (blockingInputScanner) Name() string { return "test-blocker" }
func (blockingInputScanner) ScanInput(context.Context, string) promptguard.ScanResult {
	return promptguard.ScanResult{Verdict: promptguard.VerdictMalicious, Score: 1}
}

func TestCompareUsesRouterGuard(t *testing.T) {
	router := NewRouter(nil)
	provider := &mockProvider{name: "test", models: []string{"test-model"}, response: &CompletionResponse{Content: "unexpected"}}
	router.RegisterProvider(provider)
	router.WithPromptGuard(promptguard.NewPipeline(promptguard.WithInputScanner(blockingInputScanner{})))
	controller := NewController(router, DefaultConfig(), "test-model")
	response, _ := controller.handleCompare(context.Background(), map[string]string{"prompt": "synthetic blocked input"})
	if provider.callCount != 0 {
		t.Errorf("comparison dispatched blocked input %d times", provider.callCount)
	}
	if !strings.Contains(response, "blocked") {
		t.Errorf("comparison did not report blocked input: %q", response)
	}
}

func TestRouterCanceledBeforeDispatch(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprint(fallback), func(t *testing.T) {
			router := NewRouter(nil)
			provider := &mockProvider{name: "test", models: []string{"test-model"}, response: &CompletionResponse{}}
			router.RegisterProvider(provider)
			router.SetFallbackChain("default", []string{"test"})
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			var err error
			if fallback {
				_, err = router.CompleteWithFallback(ctx, "default", nil, CompletionOptions{Model: "test-model"})
			} else {
				_, err = router.Complete(ctx, nil, CompletionOptions{Model: "test-model"})
			}
			if !errors.Is(err, context.Canceled) || provider.callCount != 0 {
				t.Errorf("canceled dispatch: error = %v, provider calls = %d", err, provider.callCount)
			}
		})
	}
}

func TestFallbackStopsAfterCancellation(t *testing.T) {
	router := NewRouter(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := &functionProvider{name: "first", complete: func(context.Context, []Message, CompletionOptions) (*CompletionResponse, error) {
		cancel()
		return nil, errors.New("interrupted request")
	}}
	second := &mockProvider{name: "second", models: []string{"second-model"}, response: &CompletionResponse{}}
	router.RegisterProvider(first)
	router.RegisterProvider(second)
	router.SetFallbackChain("default", []string{"first", "second"})
	_, err := router.CompleteWithFallback(ctx, "default", nil, CompletionOptions{})
	if !errors.Is(err, context.Canceled) || second.callCount != 0 {
		t.Errorf("canceled fallback: error = %v, next provider calls = %d", err, second.callCount)
	}
}

func TestFallbackChainOwnsConfiguration(t *testing.T) {
	router := NewRouter(nil)
	allowed := &mockProvider{name: "allowed", models: []string{"allowed-model"}, response: &CompletionResponse{}}
	other := &mockProvider{name: "other", models: []string{"other-model"}, response: &CompletionResponse{}}
	router.RegisterProvider(allowed)
	router.RegisterProvider(other)
	chain := []string{"allowed"}
	router.SetFallbackChain("default", chain)
	chain[0] = "other"
	if _, err := router.CompleteWithFallback(context.Background(), "default", nil, CompletionOptions{}); err != nil {
		t.Fatal(err)
	}
	if other.callCount != 0 || allowed.callCount != 1 {
		t.Errorf("caller mutation changed routing: allowed = %d, other = %d", allowed.callCount, other.callCount)
	}
}

func TestRouterDoesNotHoldLockDuringProviderCall(t *testing.T) {
	router := NewRouter(nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	updated := make(chan struct{})
	provider := &functionProvider{name: "test", complete: func(ctx context.Context, _ []Message, _ CompletionOptions) (*CompletionResponse, error) {
		go func() {
			router.SetFallbackChain("new", []string{"test"})
			close(updated)
		}()
		select {
		case <-updated:
			return &CompletionResponse{}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	router.RegisterProvider(provider)
	if _, err := router.Complete(ctx, nil, CompletionOptions{Model: "test-model"}); err != nil {
		t.Errorf("provider could not update router during call: %v", err)
	}
	<-updated
}

func TestComparePropagatesCancellation(t *testing.T) {
	for _, cancelParent := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelParent), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			router := NewRouter(nil)
			router.RegisterProvider(&functionProvider{name: "test", complete: func(context.Context, []Message, CompletionOptions) (*CompletionResponse, error) {
				if cancelParent {
					cancel()
				}
				return nil, fmt.Errorf("request stopped: %w", context.Canceled)
			}})
			controller := NewController(router, DefaultConfig(), "test-model")
			if _, err := controller.handleCompare(ctx, map[string]string{"prompt": "test"}); !errors.Is(err, context.Canceled) {
				t.Errorf("comparison cancellation = %v, want context.Canceled", err)
			}
		})
	}
}

func TestCompareOverlappingModelNames(t *testing.T) {
	router := NewRouter(nil)
	first := &mockProvider{name: "first", models: []string{"shared-model"}, response: &CompletionResponse{Content: "first"}}
	second := &mockProvider{name: "second", models: []string{"shared-model"}, response: &CompletionResponse{Content: "second"}}
	router.RegisterProvider(first)
	router.RegisterProvider(second)
	controller := NewController(router, DefaultConfig(), "shared-model")
	if _, err := controller.handleCompare(context.Background(), map[string]string{"prompt": "test"}); err != nil {
		t.Fatal(err)
	}
	if first.callCount != 1 || second.callCount != 1 {
		t.Errorf("comparison routed to wrong provider: first = %d, second = %d", first.callCount, second.callCount)
	}
}

type cancelingInputScanner struct{ cancel context.CancelFunc }

func (cancelingInputScanner) Name() string { return "synthetic-canceling-scanner" }
func (s cancelingInputScanner) ScanInput(context.Context, string) promptguard.ScanResult {
	s.cancel()
	return promptguard.ScanResult{}
}

func TestFallbackCancellationDuringScanningStopsDispatch(t *testing.T) {
	router := NewRouter(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	router.WithPromptGuard(promptguard.NewPipeline(promptguard.WithInputScanner(cancelingInputScanner{cancel})))
	provider := &mockProvider{name: "test", models: []string{"test-model"}, response: &CompletionResponse{}}
	router.RegisterProvider(provider)
	router.SetFallbackChain("default", []string{"test"})
	_, err := router.CompleteWithFallback(ctx, "default", []Message{{Role: "user", Content: "synthetic request"}}, CompletionOptions{})
	if !errors.Is(err, context.Canceled) || provider.callCount != 0 {
		t.Fatalf("cancellation error=%v, provider calls=%d", err, provider.callCount)
	}
}
