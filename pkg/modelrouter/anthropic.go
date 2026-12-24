package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var defaultAnthropicModels = []string{
	"claude-opus-4-6",
	"claude-sonnet-4-6",
	"claude-haiku-4-5",
}

const anthropicAPIVersion = "2023-06-01"

type AnthropicProvider struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	models     []string
}

func NewAnthropicProvider(apiKey string) *AnthropicProvider {
	return &AnthropicProvider{
		apiKey:     apiKey,
		baseURL:    "https://api.anthropic.com",
		httpClient: boundedProviderHTTPClient(),
		models:     defaultAnthropicModels,
	}
}

func (p *AnthropicProvider) Name() string { return "anthropic" }

func (p *AnthropicProvider) Models() []string { return p.models }

type anthropicMessageResponse struct {
	ID         string `json:"id"`
	Model      string `json:"model"`
	StopReason string `json:"stop_reason"`
	Content    []struct {
		Type  string          `json:"type"`
		Text  string          `json:"text"`
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	} `json:"content"`
	Usage json.RawMessage `json:"usage"`
}

func (p *AnthropicProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	type textBlock struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	type msgParam struct {
		Role    string      `json:"role"`
		Content []textBlock `json:"content"`
	}

	var systemBlocks []textBlock
	var msgParams []msgParam

	for _, m := range messages {
		switch m.Role {
		case "system":
			systemBlocks = append(systemBlocks, textBlock{Type: "text", Text: m.Content})
		case "user":
			msgParams = append(msgParams, msgParam{Role: "user", Content: []textBlock{{Type: "text", Text: m.Content}}})
		case "assistant":
			msgParams = append(msgParams, msgParam{Role: "assistant", Content: []textBlock{{Type: "text", Text: m.Content}}})
		}
	}

	if len(msgParams) == 0 {
		return nil, fmt.Errorf("at least one non-system message is required")
	}

	if opts.MaxTokens < 0 {
		return nil, fmt.Errorf("invalid anthropic output token limit")
	}
	maxTokens := int64(opts.MaxTokens)
	if maxTokens == 0 {
		maxTokens = 1024
	}

	model := opts.Model
	if model == "" {
		model = defaultAnthropicModels[0]
	}

	payload := map[string]any{
		"model":      model,
		"messages":   msgParams,
		"max_tokens": maxTokens,
	}

	if len(systemBlocks) > 0 {
		payload["system"] = systemBlocks
	}
	if opts.Temperature != 0 {
		payload["temperature"] = opts.Temperature
	}
	if len(opts.Stop) > 0 {
		payload["stop_sequences"] = opts.Stop
	}
	if len(opts.JSONSchema) > 0 {
		schema, err := parseAdapterSchema(opts.JSONSchema, true)
		if err != nil {
			return nil, fmt.Errorf("anthropic output schema: %w", err)
		}
		payload["output_config"] = map[string]any{
			"format": map[string]any{
				"type":   "json_schema",
				"schema": schema,
			},
		}
	}

	if len(opts.Tools) > 0 {
		tools := make([]map[string]any, len(opts.Tools))
		for i, t := range opts.Tools {
			schema, err := parseAdapterSchema(t.Parameters, false)
			if err != nil {
				return nil, fmt.Errorf("anthropic tool schema: %w", err)
			}
			if schema["type"] != "object" || t.Name == "" {
				return nil, fmt.Errorf("anthropic tool requires a name and object schema")
			}
			toolDef := map[string]any{
				"name":         t.Name,
				"input_schema": schema,
			}
			if t.Description != "" {
				toolDef["description"] = t.Description
			}
			tools[i] = toolDef
		}
		payload["tools"] = tools
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("anthropic request encode failed")
	}

	endpoint := strings.TrimRight(p.baseURL, "/") + "/v1/messages"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("anthropic request build failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", p.apiKey)
	req.Header.Set("anthropic-version", anthropicAPIVersion)

	hc := p.httpClient
	if hc == nil {
		hc = boundedProviderHTTPClient()
	}

	start := time.Now()
	httpResp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("anthropic api call failed")
	}
	defer httpResp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, (8<<20)+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("anthropic api call failed")
	}
	if len(respBytes) > 8<<20 || httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, fmt.Errorf("anthropic api call failed")
	}

	var resp anthropicMessageResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("anthropic returned invalid json")
	}

	var content strings.Builder
	var toolCalls []ToolCall

	for _, block := range resp.Content {
		switch block.Type {
		case "text":
			content.WriteString(block.Text)
		case "tool_use":
			toolCalls = append(toolCalls, ToolCall{
				ID:        block.ID,
				Name:      block.Name,
				Arguments: block.Input,
			})
		}
	}
	if content.Len() == 0 && len(toolCalls) == 0 {
		return nil, fmt.Errorf("anthropic returned no supported content")
	}
	if len(opts.JSONSchema) > 0 && (resp.StopReason == "max_tokens" || !json.Valid([]byte(content.String()))) {
		return nil, fmt.Errorf("anthropic returned incomplete or invalid structured output")
	}

	respModel := resp.Model
	if respModel == "" {
		respModel = model
	}

	return &CompletionResponse{
		Content:    content.String(),
		ToolCalls:  toolCalls,
		Usage:      anthropicUsage(resp.Usage),
		StopReason: resp.StopReason,
		Provider:   "anthropic",
		Model:      respModel,
		Latency:    time.Since(start),
	}, nil
}

// This deliberately bounded common profile preserves every accepted constraint.
// Unsupported keywords fail locally instead of being ignored by a provider.
// Anthropic structured output requires closed objects; tool input and Gemini
// additionally support schema-valued additionalProperties.
func parseAdapterSchema(raw []byte, closedObjects bool) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > 64<<10 {
		return nil, fmt.Errorf("schema exceeds supported byte budget")
	}
	var schema map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !json.Valid(raw) || decoder.Decode(&schema) != nil || schema == nil {
		return nil, fmt.Errorf("schema must be a json object")
	}
	if err := validateAdapterSchema(schema, closedObjects, 0); err != nil {
		return nil, err
	}
	return schema, nil
}

func validateAdapterSchema(schema map[string]any, closedObjects bool, depth int) error {
	if depth > 32 {
		return fmt.Errorf("schema exceeds supported depth")
	}
	typeName, _ := schema["type"].(string)
	if typeName != "" && typeName != "object" && typeName != "array" && typeName != "string" && typeName != "integer" && typeName != "number" && typeName != "boolean" && typeName != "null" {
		return fmt.Errorf("unsupported schema type")
	}
	if typeName == "" && schema["anyOf"] == nil {
		return fmt.Errorf("schema requires a supported type or anyOf")
	}
	if closedObjects && typeName == "object" && schema["additionalProperties"] != false {
		return fmt.Errorf("structured object schema requires additionalProperties false")
	}
	for key, value := range schema {
		switch key {
		case "type":
			if _, ok := value.(string); !ok {
				return fmt.Errorf("unsupported schema type representation")
			}
		case "title", "description":
			if _, ok := value.(string); !ok {
				return fmt.Errorf("invalid schema annotation")
			}
		case "properties":
			properties, ok := value.(map[string]any)
			if !ok || typeName != "object" {
				return fmt.Errorf("invalid schema properties")
			}
			for _, property := range properties {
				child, ok := property.(map[string]any)
				if !ok {
					return fmt.Errorf("invalid property schema")
				}
				if err := validateAdapterSchema(child, closedObjects, depth+1); err != nil {
					return err
				}
			}
		case "required":
			values, ok := value.([]any)
			if !ok || typeName != "object" {
				return fmt.Errorf("invalid required properties")
			}
			properties, _ := schema["properties"].(map[string]any)
			seen := make(map[string]bool)
			for _, v := range values {
				name, ok := v.(string)
				if !ok || properties[name] == nil || seen[name] {
					return fmt.Errorf("required property is absent or duplicated")
				}
				seen[name] = true
			}
		case "additionalProperties":
			if typeName != "object" {
				return fmt.Errorf("additionalProperties requires an object")
			}
			if _, ok := value.(bool); ok {
				continue
			}
			child, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("unsupported additionalProperties")
			}
			if err := validateAdapterSchema(child, closedObjects, depth+1); err != nil {
				return err
			}
		case "items":
			child, ok := value.(map[string]any)
			if !ok || typeName != "array" {
				return fmt.Errorf("unsupported array items")
			}
			if err := validateAdapterSchema(child, closedObjects, depth+1); err != nil {
				return err
			}
		case "enum":
			values, ok := value.([]any)
			if !ok || len(values) == 0 {
				return fmt.Errorf("invalid schema enum")
			}
			for _, v := range values {
				switch v.(type) {
				case string, json.Number:
				default:
					return fmt.Errorf("unsupported schema enum value")
				}
			}
		case "anyOf":
			values, ok := value.([]any)
			if !ok || len(values) == 0 {
				return fmt.Errorf("invalid schema anyOf")
			}
			for _, v := range values {
				child, ok := v.(map[string]any)
				if !ok {
					return fmt.Errorf("invalid anyOf schema")
				}
				if err := validateAdapterSchema(child, closedObjects, depth+1); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unsupported schema keyword %q", key)
		}
	}
	if typeName == "array" && schema["items"] == nil {
		return fmt.Errorf("array schema requires items")
	}
	return nil
}

func anthropicUsage(rawJSON json.RawMessage) Usage {
	if len(rawJSON) == 0 {
		return Usage{}
	}
	var raw struct {
		Input   *int64 `json:"input_tokens"`
		Output  *int64 `json:"output_tokens"`
		Read    *int64 `json:"cache_read_input_tokens"`
		Create  *int64 `json:"cache_creation_input_tokens"`
		Details *struct {
			Thinking *int64 `json:"thinking_tokens"`
		} `json:"output_tokens_details"`
	}
	if json.Unmarshal(rawJSON, &raw) != nil || raw.Input == nil || raw.Output == nil {
		return Usage{}
	}
	u := Usage{Reported: true}
	counts := []*int64{raw.Input, raw.Output, raw.Read, raw.Create}
	if raw.Details != nil {
		counts = append(counts, raw.Details.Thinking)
	}
	for _, v := range counts {
		if v != nil && (*v < 0 || uint64(*v) > uint64(^uint(0)>>1)) {
			return Usage{}
		}
	}
	u.PromptTokens = int(*raw.Input)
	u.CompletionTokens = int(*raw.Output)
	for _, part := range []struct {
		raw *int64
		out **int
	}{{raw.Read, &u.CachedInputTokens}, {raw.Create, &u.CacheCreationInputTokens}} {
		if part.raw != nil {
			n := int(*part.raw)
			*part.out = &n
			if n > int(^uint(0)>>1)-u.PromptTokens {
				return Usage{}
			}
			u.PromptTokens += n
		}
	}
	if u.CompletionTokens > int(^uint(0)>>1)-u.PromptTokens {
		return Usage{}
	}
	u.TotalTokens = u.PromptTokens + u.CompletionTokens
	if raw.Details != nil && raw.Details.Thinking != nil {
		n := int(*raw.Details.Thinking)
		u.ReasoningTokens = &n
	}
	if !validUsage(u) {
		return Usage{}
	}
	return u
}
