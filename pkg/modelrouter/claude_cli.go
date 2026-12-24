package modelrouter

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// ClaudeCLIProvider uses the operator's existing Claude login through the official
// print interface. It never extracts credentials or exposes tools to the model.
// This cloud provider is deliberately limited to PUBLIC structured text tasks.
type ClaudeCLIProvider struct{ executable, model string }

func NewClaudeCLIProvider(executable, model string) (*ClaudeCLIProvider, error) {
	if !filepath.IsAbs(executable) || strings.TrimSpace(model) == "" || len(model) > 100 || strings.HasPrefix(model, "-") || strings.ContainsAny(model, "\x00\r\n") {
		return nil, fmt.Errorf("trusted absolute claude executable and model required")
	}
	return &ClaudeCLIProvider{executable: executable, model: model}, nil
}
func (p *ClaudeCLIProvider) Name() string     { return "claude-cli" }
func (p *ClaudeCLIProvider) Models() []string { return []string{p.model} }

func (p *ClaudeCLIProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	class, ok := ClassificationFromContext(ctx)
	if !ok || class != ClassificationPublic || !ProviderAllowed(ctx, p.Name()) {
		return nil, fmt.Errorf("claude cli requires public classification and provider approval")
	}
	if opts.Model != p.model || opts.MaxTokens < 1 || opts.MaxTokens > 8192 || len(opts.Tools) > 0 || opts.Temperature != 0 || len(opts.Stop) > 0 || len(messages) != 2 || messages[0].Role != "system" || messages[1].Role != "user" {
		return nil, fmt.Errorf("unsupported claude cli request")
	}
	if len(messages[0].Content)+len(messages[1].Content) > 256<<10 || len(opts.JSONSchema) == 0 {
		return nil, fmt.Errorf("bounded structured claude request required")
	}
	if _, err := parseAdapterSchema(opts.JSONSchema, true); err != nil {
		return nil, fmt.Errorf("unsupported claude cli schema")
	}
	callCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	raw, err := runClaudeCLI(callCtx, p, messages, opts)
	if err != nil {
		return nil, err
	}
	return parseClaudeCLI(raw, p.model, opts.MaxTokens)
}

type claudeCLIUsage struct {
	Input      *int `json:"inputTokens"`
	Output     *int `json:"outputTokens"`
	CacheRead  *int `json:"cacheReadInputTokens"`
	CacheWrite *int `json:"cacheCreationInputTokens"`
	Reasoning  *int `json:"thinkingTokens"`
}

func parseClaudeCLI(raw []byte, model string, maxTokens int) (*CompletionResponse, error) {
	var envelope struct {
		Type    string                    `json:"type"`
		Subtype string                    `json:"subtype"`
		Error   bool                      `json:"is_error"`
		Output  json.RawMessage           `json:"structured_output"`
		Turns   int                       `json:"num_turns"`
		Denials []json.RawMessage         `json:"permission_denials"`
		Models  map[string]claudeCLIUsage `json:"modelUsage"`
	}
	if len(raw) > 512<<10 || json.Unmarshal(raw, &envelope) != nil || envelope.Type != "result" || envelope.Subtype != "success" || envelope.Error || envelope.Turns < 1 || envelope.Turns > 2 || len(envelope.Denials) > 0 || len(envelope.Output) == 0 || len(envelope.Output) > 256<<10 || string(envelope.Output) == "null" {
		return nil, fmt.Errorf("invalid or incomplete claude cli result")
	}
	// CLI counters describe the entire invocation, including helper-model usage.
	// The configured model labels the session; this is not single-model API usage.
	u := Usage{Reported: len(envelope.Models) > 0 && len(envelope.Models) <= 8}
	read, write, reasoning := 0, 0, 0
	reasoningKnown := true
	for _, part := range envelope.Models {
		for _, v := range []*int{part.Input, part.Output, part.CacheRead, part.CacheWrite} {
			if v == nil || *v < 0 || *v > 100000000 {
				return nil, fmt.Errorf("invalid claude cli usage")
			}
		}
		if part.Reasoning == nil {
			reasoningKnown = false
		} else if *part.Reasoning < 0 || *part.Reasoning > *part.Output {
			return nil, fmt.Errorf("invalid claude cli reasoning usage")
		} else {
			reasoning += *part.Reasoning
		}
		u.PromptTokens += *part.Input + *part.CacheRead + *part.CacheWrite
		u.CompletionTokens += *part.Output
		read += *part.CacheRead
		write += *part.CacheWrite
	}
	if !u.Reported || u.CompletionTokens > maxTokens {
		return nil, fmt.Errorf("claude cli usage unavailable or output budget exceeded")
	}
	u.TotalTokens = u.PromptTokens + u.CompletionTokens
	u.CachedInputTokens = &read
	u.CacheCreationInputTokens = &write
	if reasoningKnown {
		u.ReasoningTokens = &reasoning
	}
	if !validUsage(u) {
		return nil, fmt.Errorf("invalid claude cli usage")
	}
	return &CompletionResponse{Content: string(envelope.Output), Provider: "claude-cli", Model: model, StopReason: "stop", Usage: u}, nil
}
