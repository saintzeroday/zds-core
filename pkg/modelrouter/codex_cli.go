package modelrouter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"
)

const codexDisabledCodeModeNotice = "Code Mode is unavailable because code-mode host is disabled. Code mode will fail closed; enable `features.code_mode_host` and install `codex-code-mode-host`."

// CodexCLIProvider uses a signed-in Codex CLI for a single structured text turn.
// Candidate execution belongs to Core's independent offline evaluator.
type CodexCLIProvider struct{ executable, model string }

func NewCodexCLIProvider(executable, model string) (*CodexCLIProvider, error) {
	if _, err := NewClaudeCLIProvider(executable, model); err != nil {
		return nil, fmt.Errorf("trusted absolute codex executable and model required")
	}
	return &CodexCLIProvider{executable: executable, model: model}, nil
}
func (p *CodexCLIProvider) Name() string     { return "codex-cli" }
func (p *CodexCLIProvider) Models() []string { return []string{p.model} }
func (p *CodexCLIProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	class, ok := ClassificationFromContext(ctx)
	if !ok || class != ClassificationPublic || !ProviderAllowed(ctx, p.Name()) {
		return nil, fmt.Errorf("codex cli requires public classification and provider approval")
	}
	if opts.Model != p.model || opts.MaxTokens < 1 || opts.MaxTokens > 8192 || len(opts.Tools) > 0 || opts.Temperature != 0 || len(opts.Stop) > 0 || len(messages) != 2 || messages[0].Role != "system" || messages[1].Role != "user" {
		return nil, fmt.Errorf("unsupported codex cli request")
	}
	if len(messages[0].Content)+len(messages[1].Content) > 256<<10 || len(opts.JSONSchema) == 0 {
		return nil, fmt.Errorf("bounded structured codex request required")
	}
	if _, err := parseAdapterSchema(opts.JSONSchema, true); err != nil {
		return nil, fmt.Errorf("unsupported codex cli schema")
	}
	callCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	raw, err := runCodexCLI(callCtx, p, messages, opts)
	if err != nil {
		return nil, err
	}
	return parseCodexCLI(raw, p.model, opts.MaxTokens)
}
func parseCodexCLI(raw []byte, model string, maxTokens int) (*CompletionResponse, error) {
	if len(raw) > 512<<10 {
		return nil, fmt.Errorf("codex stream exceeded budget")
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), 512<<10)
	started, finished := false, false
	content := ""
	var usage Usage
	for scanner.Scan() {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		if finished {
			return nil, fmt.Errorf("codex data after turn completion")
		}
		var event struct {
			Type string `json:"type"`
			Item struct {
				Type    string `json:"type"`
				Text    string `json:"text"`
				Message string `json:"message"`
			} `json:"item"`
			Usage struct {
				Input     *int `json:"input_tokens"`
				Output    *int `json:"output_tokens"`
				Cached    *int `json:"cached_input_tokens"`
				Reasoning *int `json:"reasoning_output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(scanner.Bytes(), &event) != nil {
			return nil, fmt.Errorf("invalid codex event")
		}
		switch event.Type {
		case "thread.started":
			if started {
				return nil, fmt.Errorf("unexpected codex thread")
			}
		case "turn.started":
			if started {
				return nil, fmt.Errorf("multiple codex turns")
			}
			started = true
		case "item.started", "item.updated", "item.completed":
			// This exact pre-turn notice confirms a control we intentionally disabled.
			// All other errors, and this notice after turn start, still fail closed.
			if !started && event.Type == "item.completed" && event.Item.Type == "error" && event.Item.Message == codexDisabledCodeModeNotice {
				continue
			}
			if !started || (event.Item.Type != "agent_message" && event.Item.Type != "reasoning") {
				return nil, fmt.Errorf("unexpected codex tool or item")
			}
			if event.Type == "item.completed" && event.Item.Type == "agent_message" {
				content = event.Item.Text
			}
		case "turn.completed":
			if !started || !json.Valid([]byte(content)) || len(content) > 256<<10 || event.Usage.Input == nil || event.Usage.Output == nil {
				return nil, fmt.Errorf("incomplete codex result")
			}
			if *event.Usage.Input < 0 || *event.Usage.Input > 100000000 || *event.Usage.Output < 0 || *event.Usage.Output > maxTokens {
				return nil, fmt.Errorf("invalid or exceeded codex usage")
			}
			usage = Usage{Reported: true, PromptTokens: *event.Usage.Input, CompletionTokens: *event.Usage.Output, TotalTokens: *event.Usage.Input + *event.Usage.Output, CachedInputTokens: event.Usage.Cached, ReasoningTokens: event.Usage.Reasoning}
			if !validUsage(usage) {
				return nil, fmt.Errorf("invalid codex usage")
			}
			finished = true
		default:
			return nil, fmt.Errorf("codex failed or unsupported event")
		}
	}
	if scanner.Err() != nil || !finished {
		return nil, fmt.Errorf("codex turn did not complete")
	}
	return &CompletionResponse{Content: content, Provider: "codex-cli", Model: model, StopReason: "stop", Usage: usage}, nil
}
