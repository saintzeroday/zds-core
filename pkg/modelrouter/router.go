// Package modelrouter provides model-agnostic LLM routing with automatic
// fallback, structured output, and provider-level telemetry. Any agent in the
// ZDS platform can call any supported model (Claude, GPT-4o, Gemini, Ollama)
// without knowing which provider backs it.
package modelrouter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	promptguard "github.com/saintzeroday/zds-core/internal/promptguard"
)

// Message represents a single turn in a conversation.
type Message struct {
	Role    string `json:"role"` // system, user, assistant, tool
	Content string `json:"content"`
}

// Tool describes a function the model can call.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"` // JSON Schema
}

// ToolCall is a model-requested function invocation.
type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// Usage tracks token consumption.
type Usage struct {
	Reported                 bool `json:"reported"`
	CachedInputTokens        *int `json:"cached_input_tokens,omitempty"`
	CacheCreationInputTokens *int `json:"cache_creation_input_tokens,omitempty"`
	ReasoningTokens          *int `json:"reasoning_tokens,omitempty"`
	PromptTokens             int  `json:"prompt_tokens"`
	CompletionTokens         int  `json:"completion_tokens"`
	TotalTokens              int  `json:"total_tokens"`
}

// CompletionOptions configures a single completion request.
type CompletionOptions struct {
	Model       string          `json:"model,omitempty"`
	MaxTokens   int             `json:"max_tokens,omitempty"`
	Temperature float64         `json:"temperature,omitempty"`
	JSONSchema  json.RawMessage `json:"json_schema,omitempty"` // structured output
	Tools       []Tool          `json:"tools,omitempty"`
	Stop        []string        `json:"stop,omitempty"`
}

// CompletionResponse is the provider-agnostic result.
type CompletionResponse struct {
	Research    *ResearchEvidence `json:"research,omitempty"`
	TaskID      string            `json:"task_id,omitempty"`
	TraceID     string            `json:"trace_id,omitempty"`
	InferenceID string            `json:"inference_id,omitempty"`
	Content     string            `json:"content"`
	ToolCalls   []ToolCall        `json:"tool_calls,omitempty"`
	Usage       Usage             `json:"usage"`
	StopReason  string            `json:"stop_reason"`
	Provider    string            `json:"provider"`
	Model       string            `json:"model"`
	Latency     time.Duration     `json:"latency"`
}

// Provider is the interface every model backend must implement.
type Provider interface {
	// Complete sends a completion request and returns the response.
	Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error)

	// Name returns the provider identifier (e.g. "anthropic", "openai").
	Name() string

	// Models returns the list of models this provider serves.
	Models() []string
}

// providerError keeps response bodies and credentials out of ordinary error
// rendering while preserving errors.Is/errors.As for programmatic handling.
type providerError struct {
	provider string
	err      error
}

func (e *providerError) Error() string { return fmt.Sprintf("provider %q failed", e.provider) }
func (e *providerError) Unwrap() error { return e.err }

// Router dispatches completion requests to the right provider based on model
// name, with automatic fallback on failure.
type Router struct {
	mu        sync.RWMutex
	providers map[string]Provider // provider name → Provider
	modelMap  map[string]string   // model name → provider name
	fallbacks map[string][]string // chain name → ordered provider names
	logger    *slog.Logger
	guard     *promptguard.Pipeline // optional prompt injection scanner
	recorder  InferenceRecorder
	rates     map[rateKey]RateCard
}

// NewRouter creates an empty router. Register providers before use.
func NewRouter(logger *slog.Logger) *Router {
	if logger == nil {
		logger = slog.Default()
	}
	return &Router{
		providers: make(map[string]Provider),
		modelMap:  make(map[string]string),
		fallbacks: make(map[string][]string),
		logger:    logger,
	}
}

// WithPromptGuard configures a prompt injection scanning pipeline. When set,
// all user messages are scanned before being sent to any provider.
func (r *Router) WithPromptGuard(p *promptguard.Pipeline) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.guard = p
}

// scanMessages runs promptguard input scanning on all user messages. Returns an
// error if any message is blocked (malicious). Logs a warning for suspicious
// messages but allows them through.
func (r *Router) scanMessages(ctx context.Context, messages []Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.RLock()
	guard := r.guard
	r.mu.RUnlock()
	if err := isolatedGuardAllowed(ctx, guard != nil); err != nil {
		return err
	}
	if guard == nil {
		return nil
	}
	for _, m := range messages {
		if m.Role != "user" {
			continue
		}
		result := guard.ScanInput(ctx, m.Content)
		if err := ctx.Err(); err != nil {
			return err
		}
		if result.Blocked {
			r.logger.Warn("prompt blocked by promptguard",
				"verdict", result.Verdict.String(),
				"score", result.Score,
				"duration", result.Duration,
			)
			return fmt.Errorf("prompt blocked: input flagged as %s (score %.2f)", result.Verdict, result.Score)
		}
		if result.Verdict == promptguard.VerdictSuspicious {
			r.logger.Warn("suspicious prompt allowed",
				"verdict", result.Verdict.String(),
				"score", result.Score,
				"duration", result.Duration,
			)
		}
	}
	return nil
}

// RegisterProvider adds a provider and maps its models.
func (r *Router) RegisterProvider(p Provider) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.providers[p.Name()] = p
	for _, m := range p.Models() {
		r.modelMap[m] = p.Name()
	}
}

// SetFallbackChain defines a named fallback chain of provider names.
func (r *Router) SetFallbackChain(name string, providerNames []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fallbacks[name] = append([]string(nil), providerNames...)
}

// Complete routes a request to the provider that serves the requested model.
// The model field is required.
func (r *Router) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	return r.complete(ctx, "", messages, opts)
}

// complete also supports the controller's explicit provider comparison. It must
// use the same checks as model-based routing, including when model names overlap.
func (r *Router) complete(ctx context.Context, provName string, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	ctx = inferenceContext(ctx)
	if err := validateTaskContext(ctx, messages, opts); err != nil {
		return nil, err
	}
	if err := ValidateClassification(ctx); err != nil {
		return nil, err
	}
	model := opts.Model
	if model == "" {
		return nil, fmt.Errorf("model is required in CompletionOptions")
	}

	r.mu.RLock()
	if provName == "" {
		provName = r.modelMap[model]
	}
	p, ok := r.providers[provName]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no provider registered for model %q", model)
	}
	if !ProviderAllowed(ctx, provName) {
		return nil, fmt.Errorf("provider %q denied by task policy", provName)
	}
	if err := isolatedProviderAllowed(ctx, p); err != nil {
		return nil, err
	}
	if xai, ok := p.(*XAIProvider); ok {
		if err := xai.preflight(ctx, messages, opts); err != nil {
			return nil, err
		}
	}
	if err := r.scanMessages(ctx, messages); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := r.executeProvider(ctx, p, provName, messages, opts, "", 1)
	if err != nil {
		return nil, &providerError{provider: provName, err: err}
	}

	return resp, nil
}

// CompleteWithFallback tries each provider in the named chain until one succeeds.
func (r *Router) CompleteWithFallback(ctx context.Context, chain string, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	ctx = inferenceContext(ctx)
	if err := validateTaskContext(ctx, messages, opts); err != nil {
		return nil, err
	}
	if err := ValidateClassification(ctx); err != nil {
		return nil, err
	}
	r.mu.RLock()
	provNames, ok := r.fallbacks[chain]
	provNames = append([]string(nil), provNames...)
	r.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("fallback chain %q not found", chain)
	}
	if len(provNames) == 0 {
		return nil, fmt.Errorf("fallback chain %q is empty", chain)
	}

	// Scan once, only after finding an eligible registered destination. Denied
	// tasks must not reach configurable scanners (which can themselves do I/O).
	scanned := false
	var lastErr error
	attempt := 0
	for _, pName := range provNames {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !ProviderAllowed(ctx, pName) {
			lastErr = fmt.Errorf("provider %q denied by task policy", pName)
			continue
		}
		r.mu.RLock()
		p, exists := r.providers[pName]
		r.mu.RUnlock()

		if !exists {
			lastErr = fmt.Errorf("provider %q in chain %q not found", pName, chain)
			continue
		}

		if err := isolatedProviderAllowed(ctx, p); err != nil {
			lastErr = err
			continue
		}
		if _, ok := p.(*XAIProvider); ok {
			// Native research has a separate explicit entry and no fallback.
			lastErr = ErrResearchPolicy
			continue
		}
		if !scanned {
			if err := r.scanMessages(ctx, messages); err != nil {
				return nil, err
			}
			scanned = true
		}

		// Use the provider's default model if the caller's model isn't served here.
		localOpts := opts
		models := p.Models()
		if len(models) > 0 {
			// Check if requested model is served by this provider.
			served := false
			for _, m := range models {
				if m == opts.Model {
					served = true
					break
				}
			}
			if !served {
				localOpts.Model = models[0] // use provider's first (default) model
			}
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt++
		resp, err := r.executeProvider(ctx, p, pName, messages, localOpts, chain, attempt)
		if err != nil {
			if errors.Is(err, ErrInferenceLedger) {
				return nil, err
			}
			lastErr = &providerError{provider: pName, err: err}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			continue
		}

		return resp, nil
	}

	return nil, fmt.Errorf("all providers in chain %q failed, last error: %w", chain, lastErr)
}

// ProviderNames returns registered provider names.
func (r *Router) ProviderNames() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.providers))
	for n := range r.providers {
		names = append(names, n)
	}
	return names
}
