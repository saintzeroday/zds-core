package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// GeminiProvider implements Provider for Google Gemini models using stdlib net/http.
type GeminiProvider struct {
	apiKey     string
	baseURL    string
	apiVersion string
	httpClient *http.Client
	models     []string
}

// NewGeminiProvider creates a Gemini provider backed by a bounded stdlib HTTP client.
func NewGeminiProvider(_ context.Context, apiKey string) (*GeminiProvider, error) {
	if apiKey == "" {
		return nil, fmt.Errorf("gemini api key is required")
	}

	return &GeminiProvider{
		apiKey:     apiKey,
		baseURL:    "https://generativelanguage.googleapis.com",
		apiVersion: "v1beta",
		httpClient: &http.Client{
			Transport:     geminiUsageTransport{base: http.DefaultTransport},
			Timeout:       60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		models: []string{"gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"},
	}, nil
}

func (g *GeminiProvider) Name() string { return "gemini" }

func (g *GeminiProvider) Models() []string { return g.models }

type geminiGenerateResponse struct {
	Candidates []*struct {
		FinishReason string `json:"finishReason"`
		Content      *struct {
			Parts []*struct {
				Text    string `json:"text"`
				Thought bool   `json:"thought"`
			} `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	UsageMetadata *geminiTokenCounters `json:"usageMetadata"`
}

func (g *GeminiProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	if len(opts.Tools) > 0 {
		return nil, fmt.Errorf("gemini tool calls are not supported by this adapter")
	}
	if opts.MaxTokens < 0 || int64(opts.MaxTokens) > 1<<31-1 {
		return nil, fmt.Errorf("invalid gemini output token limit")
	}
	model := opts.Model
	if model == "" {
		model = g.models[0]
	}

	type textPart struct {
		Text string `json:"text"`
	}
	type contentItem struct {
		Role  string     `json:"role,omitempty"`
		Parts []textPart `json:"parts"`
	}

	var systemParts []textPart
	var contents []contentItem

	for _, msg := range messages {
		switch msg.Role {
		case "system":
			systemParts = append(systemParts, textPart{Text: msg.Content})
		case "user":
			contents = append(contents, contentItem{Role: "user", Parts: []textPart{{Text: msg.Content}}})
		case "assistant":
			contents = append(contents, contentItem{Role: "model", Parts: []textPart{{Text: msg.Content}}})
		}
	}

	if len(contents) == 0 {
		return nil, fmt.Errorf("at least one non-system message is required")
	}

	payload := map[string]any{
		"contents": contents,
	}
	if len(systemParts) > 0 {
		payload["systemInstruction"] = map[string]any{"parts": systemParts}
	}

	genCfg := map[string]any{}
	if opts.Temperature > 0 {
		genCfg["temperature"] = float32(opts.Temperature)
	}
	if opts.MaxTokens > 0 {
		genCfg["maxOutputTokens"] = int32(opts.MaxTokens)
	}
	if opts.Stop != nil {
		genCfg["stopSequences"] = opts.Stop
	}
	if len(opts.JSONSchema) > 0 {
		schema, err := parseAdapterSchema(opts.JSONSchema, false)
		if err != nil {
			return nil, fmt.Errorf("gemini output schema: %w", err)
		}
		genCfg["responseMimeType"] = "application/json"
		genCfg["responseJsonSchema"] = schema
	}
	if len(genCfg) > 0 {
		payload["generationConfig"] = genCfg
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("gemini request encode failed")
	}

	ver := g.apiVersion
	if ver == "" {
		ver = "v1beta"
	}
	endpoint := fmt.Sprintf("%s/%s/models/%s:generateContent",
		strings.TrimRight(g.baseURL, "/"),
		url.PathEscape(ver),
		url.PathEscape(model),
	)

	capture := &geminiUsageCapture{}
	ctx = context.WithValue(ctx, geminiUsageContextKey{}, capture)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("gemini request build failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", g.apiKey)

	hc := g.httpClient
	if hc == nil {
		hc = &http.Client{
			Transport:     geminiUsageTransport{base: http.DefaultTransport},
			Timeout:       60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}

	start := time.Now()
	httpResp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("gemini generate failed")
	}
	defer httpResp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, (8<<20)+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("gemini generate failed")
	}
	if len(respBytes) > 8<<20 || httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, fmt.Errorf("gemini generate failed")
	}

	var result geminiGenerateResponse
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("gemini returned invalid json")
	}

	if len(result.Candidates) == 0 || result.Candidates[0] == nil || result.Candidates[0].Content == nil {
		return nil, fmt.Errorf("gemini returned no candidates")
	}

	var text strings.Builder
	for _, part := range result.Candidates[0].Content.Parts {
		if part != nil && !part.Thought && part.Text != "" {
			text.WriteString(part.Text)
		}
	}

	counters := capture.counters
	if counters == nil {
		counters = result.UsageMetadata
	}
	usage := normalizeGeminiUsage(counters)

	stopReason := "stop"
	if fr := result.Candidates[0].FinishReason; fr != "" {
		stopReason = fr
	}
	if text.Len() == 0 {
		return nil, fmt.Errorf("gemini returned no supported text content")
	}
	if len(opts.JSONSchema) > 0 && (stopReason != "STOP" || !json.Valid([]byte(text.String()))) {
		return nil, fmt.Errorf("gemini returned incomplete or invalid structured output")
	}

	return &CompletionResponse{
		Content:    text.String(),
		Usage:      usage,
		StopReason: stopReason,
		Provider:   "gemini",
		Model:      model,
		Latency:    time.Since(start),
	}, nil
}

type geminiUsageContextKey struct{}
type geminiUsageCapture struct{ counters *geminiTokenCounters }
type geminiTokenCounters struct {
	Prompt     *int64 `json:"promptTokenCount"`
	Candidates *int64 `json:"candidatesTokenCount"`
	Total      *int64 `json:"totalTokenCount"`
	Cached     *int64 `json:"cachedContentTokenCount"`
	Thoughts   *int64 `json:"thoughtsTokenCount"`
	ToolPrompt *int64 `json:"toolUsePromptTokenCount"`
}

type geminiUsageTransport struct{ base http.RoundTripper }

func (t geminiUsageTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	const maxResponseBytes = 8 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	response.Body.Close()
	if err != nil {
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		return nil, fmt.Errorf("read gemini response failed")
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf("gemini response exceeds byte budget")
	}
	if capture, ok := req.Context().Value(geminiUsageContextKey{}).(*geminiUsageCapture); ok {
		var envelope struct {
			Usage *geminiTokenCounters `json:"usageMetadata"`
		}
		if json.Unmarshal(data, &envelope) == nil {
			capture.counters = envelope.Usage
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(data))
	return response, nil
}

func normalizeGeminiUsage(raw *geminiTokenCounters) Usage {
	if raw == nil || raw.Prompt == nil || raw.Candidates == nil || raw.Total == nil {
		return Usage{}
	}
	for _, v := range []*int64{raw.Prompt, raw.Candidates, raw.Total, raw.Cached, raw.Thoughts, raw.ToolPrompt} {
		if v != nil && (*v < 0 || *v > 1<<31-1) {
			return Usage{}
		}
	}
	prompt, output := *raw.Prompt, *raw.Candidates
	if raw.ToolPrompt != nil && *raw.ToolPrompt != 0 {
		return Usage{}
	}
	if raw.Thoughts != nil {
		output += *raw.Thoughts
	}
	if prompt+output != *raw.Total || uint64(prompt+output) > uint64(^uint(0)>>1) {
		return Usage{}
	}
	u := Usage{Reported: true, PromptTokens: int(prompt), CompletionTokens: int(output), TotalTokens: int(*raw.Total)}
	if raw.Cached != nil {
		n := int(*raw.Cached)
		if *raw.Cached > *raw.Prompt {
			return Usage{}
		}
		u.CachedInputTokens = &n
	}
	if raw.Thoughts != nil {
		n := int(*raw.Thoughts)
		u.ReasoningTokens = &n
	}
	if !validUsage(u) {
		return Usage{}
	}
	return u
}
