package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
)

// OpenAIProvider implements Provider for OpenAI models using stdlib net/http.
type OpenAIProvider struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	models     []string
}

// NewOpenAIProvider creates an OpenAI provider with the given API key.
func NewOpenAIProvider(apiKey string) *OpenAIProvider {
	return &OpenAIProvider{
		apiKey:     apiKey,
		baseURL:    "https://api.openai.com/v1",
		httpClient: boundedProviderHTTPClient(),
		models:     []string{"gpt-4o", "gpt-4o-mini", "gpt-4-turbo", "o1", "o3-mini"},
	}
}

func (p *OpenAIProvider) Name() string     { return "openai" }
func (p *OpenAIProvider) Models() []string { return p.models }

type openAIChatCompletion struct {
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			ToolCalls []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens        *int64 `json:"prompt_tokens"`
		CompletionTokens    *int64 `json:"completion_tokens"`
		TotalTokens         *int64 `json:"total_tokens"`
		PromptTokensDetails *struct {
			CachedTokens *int64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionTokensDetails *struct {
			ReasoningTokens *int64 `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
}

// Complete sends a chat completion request to OpenAI and returns a
// provider-agnostic response.
func (p *OpenAIProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	model := opts.Model
	if model == "" && len(p.models) > 0 {
		model = p.models[0]
	}

	payload := map[string]any{
		"model":    model,
		"messages": convertMessages(messages),
	}

	if opts.MaxTokens > 0 {
		payload["max_tokens"] = opts.MaxTokens
	}
	if opts.Temperature > 0 {
		payload["temperature"] = opts.Temperature
	}
	if len(opts.Stop) > 0 {
		payload["stop"] = opts.Stop
	}

	// Structured output via JSON schema.
	if len(opts.JSONSchema) > 0 {
		var schema map[string]any
		if err := json.Unmarshal(opts.JSONSchema, &schema); err != nil {
			return nil, fmt.Errorf("parsing json schema: %w", err)
		}
		payload["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "structured_output",
				"schema": schema,
				"strict": true,
			},
		}
	}

	// Tool definitions.
	if len(opts.Tools) > 0 {
		tools := make([]map[string]any, len(opts.Tools))
		for i, t := range opts.Tools {
			var paramSchema map[string]any
			if len(t.Parameters) > 0 {
				if err := json.Unmarshal(t.Parameters, &paramSchema); err != nil {
					return nil, fmt.Errorf("parsing tool %q parameters: %w", t.Name, err)
				}
			}
			fn := map[string]any{
				"name":       t.Name,
				"parameters": paramSchema,
			}
			if t.Description != "" {
				fn["description"] = t.Description
			}
			tools[i] = map[string]any{
				"type":     "function",
				"function": fn,
			}
		}
		payload["tools"] = tools
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("openai request encode failed")
	}

	endpoint := strings.TrimRight(p.baseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("openai request build failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.apiKey)

	hc := p.httpClient
	if hc == nil {
		hc = boundedProviderHTTPClient()
	}

	httpResp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("openai completion failed")
	}
	defer httpResp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, (8<<20)+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("openai completion failed")
	}
	if len(respBytes) > 8<<20 || httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, fmt.Errorf("openai completion failed")
	}

	var raw openAIChatCompletion
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, fmt.Errorf("openai returned invalid json")
	}

	parsed, err := parseResponse(&raw, model)
	if err != nil {
		return nil, err
	}
	if len(opts.JSONSchema) > 0 && (parsed.StopReason != "stop" || !json.Valid([]byte(parsed.Content))) {
		return nil, fmt.Errorf("openai returned incomplete or invalid structured output")
	}
	return parsed, nil
}

// convertMessages translates internal Message types to OpenAI JSON message maps.
func convertMessages(msgs []Message) []map[string]string {
	out := make([]map[string]string, len(msgs))
	for i, m := range msgs {
		role := "user"
		switch m.Role {
		case "system", "assistant":
			role = m.Role
		}
		out[i] = map[string]string{"role": role, "content": m.Content}
	}
	return out
}

// parseResponse converts the OpenAI API response to a CompletionResponse.
func parseResponse(resp *openAIChatCompletion, model string) (*CompletionResponse, error) {
	if resp == nil || len(resp.Choices) == 0 {
		return nil, fmt.Errorf("openai returned no choices")
	}

	choice := resp.Choices[0]
	if strings.TrimSpace(choice.Message.Content) == "" && len(choice.Message.ToolCalls) == 0 {
		return nil, fmt.Errorf("openai returned no supported content")
	}
	usage := Usage{}
	if u := resp.Usage; u != nil && u.PromptTokens != nil && u.CompletionTokens != nil && u.TotalTokens != nil {
		counts := []*int64{u.PromptTokens, u.CompletionTokens, u.TotalTokens}
		if u.PromptTokensDetails != nil {
			counts = append(counts, u.PromptTokensDetails.CachedTokens)
		}
		if u.CompletionTokensDetails != nil {
			counts = append(counts, u.CompletionTokensDetails.ReasoningTokens)
		}
		for _, c := range counts {
			if c != nil && (*c < 0 || *c > int64(math.MaxInt)) {
				return nil, fmt.Errorf("openai returned invalid token usage")
			}
		}
		usage = Usage{
			Reported:         true,
			PromptTokens:     int(*u.PromptTokens),
			CompletionTokens: int(*u.CompletionTokens),
			TotalTokens:      int(*u.TotalTokens),
		}
		if u.PromptTokensDetails != nil && u.PromptTokensDetails.CachedTokens != nil {
			v := int(*u.PromptTokensDetails.CachedTokens)
			usage.CachedInputTokens = &v
		}
		if u.CompletionTokensDetails != nil && u.CompletionTokensDetails.ReasoningTokens != nil {
			v := int(*u.CompletionTokensDetails.ReasoningTokens)
			usage.ReasoningTokens = &v
		}
		if !validUsage(usage) {
			return nil, fmt.Errorf("openai returned invalid token usage")
		}
	}
	cr := &CompletionResponse{
		Content:    choice.Message.Content,
		StopReason: choice.FinishReason,
		Provider:   "openai",
		Model:      model,
		Usage:      usage,
	}

	if len(choice.Message.ToolCalls) > 0 {
		cr.ToolCalls = make([]ToolCall, len(choice.Message.ToolCalls))
		for i, tc := range choice.Message.ToolCalls {
			cr.ToolCalls[i] = ToolCall{
				ID:        tc.ID,
				Name:      tc.Function.Name,
				Arguments: json.RawMessage(tc.Function.Arguments),
			}
		}
	}

	return cr, nil
}
