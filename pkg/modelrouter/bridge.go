package modelrouter

import (
	"context"
	"fmt"
)

// LLMClient matches the interface in zds-intel/classifier/pipeline/llm.go.
// This duplicate definition allows the modelrouter package to provide a bridge
// without importing the pipeline package.
type LLMClient interface {
	Complete(ctx context.Context, systemPrompt, userPrompt string) (string, error)
}

// BridgeLLMClient wraps a Router to satisfy the existing LLMClient interface.
// Existing code (e.g. the threat classifier pipeline) can use this as a
// drop-in replacement for any direct API client.
type BridgeLLMClient struct {
	router *Router
	model  string
	opts   CompletionOptions
}

// NewBridgeLLMClient creates a bridge that routes LLMClient calls through the
// model router.
func NewBridgeLLMClient(router *Router, model string, maxTokens int, temperature float64) *BridgeLLMClient {
	if maxTokens == 0 {
		maxTokens = 2048
	}
	return &BridgeLLMClient{
		router: router,
		model:  model,
		opts: CompletionOptions{
			Model:       model,
			MaxTokens:   maxTokens,
			Temperature: temperature,
		},
	}
}

// Complete satisfies the LLMClient interface by converting the system+user
// prompt pair into a messages array and routing through the model router.
func (b *BridgeLLMClient) Complete(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	messages := []Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: userPrompt},
	}

	resp, err := b.router.Complete(ctx, messages, b.opts)
	if err != nil {
		return "", fmt.Errorf("bridge completion: %w", err)
	}

	return resp.Content, nil
}

// BridgeLLMClientWithFallback is like BridgeLLMClient but uses a fallback
// chain instead of a single model.
type BridgeLLMClientWithFallback struct {
	router    *Router
	chainName string
	opts      CompletionOptions
}

// NewBridgeLLMClientWithFallback creates a bridge that uses a named fallback
// chain for resilience.
func NewBridgeLLMClientWithFallback(router *Router, chainName string, maxTokens int, temperature float64) *BridgeLLMClientWithFallback {
	if maxTokens == 0 {
		maxTokens = 2048
	}
	return &BridgeLLMClientWithFallback{
		router:    router,
		chainName: chainName,
		opts: CompletionOptions{
			MaxTokens:   maxTokens,
			Temperature: temperature,
		},
	}
}

// Complete satisfies the LLMClient interface using the fallback chain.
func (b *BridgeLLMClientWithFallback) Complete(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	messages := []Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: userPrompt},
	}

	resp, err := b.router.CompleteWithFallback(ctx, b.chainName, messages, b.opts)
	if err != nil {
		return "", fmt.Errorf("bridge fallback completion: %w", err)
	}

	return resp.Content, nil
}
