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
	"time"
)

var defaultOllamaModels = []string{"llama3", "mistral", "codellama"}

// Local response budget, independent of model context limits.
const maxOllamaResponseBytes = 8 << 20

// OllamaProvider calls the Ollama HTTP API directly (no SDK dependencies).
type OllamaProvider struct {
	baseURL    string
	httpClient *http.Client
	models     []string
}

// NewOllamaProvider creates a provider that talks to a local or remote Ollama instance.
func NewOllamaProvider(baseURL string, models []string) *OllamaProvider {
	if baseURL == "" {
		baseURL = "http://localhost:11434"
	}
	if len(models) == 0 {
		models = defaultOllamaModels
	}
	return &OllamaProvider{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout: 120 * time.Second,
			// A redirect would bypass the configured endpoint boundary and can
			// replay the scoped prompt body on 307/308 responses.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		models: models,
	}
}

func (p *OllamaProvider) Name() string { return "ollama" }

func (p *OllamaProvider) Models() []string { return p.models }

// ollamaChatRequest is the POST body for /api/chat.
type ollamaChatRequest struct {
	Model    string          `json:"model"`
	Messages []ollamaChatMsg `json:"messages"`
	Stream   bool            `json:"stream"`
	Options  ollamaOptions   `json:"options,omitempty"`
	Format   json.RawMessage `json:"format,omitempty"`
}

type ollamaChatMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaOptions struct {
	Temperature float64 `json:"temperature,omitempty"`
	NumPredict  int     `json:"num_predict,omitempty"`
}

// ollamaChatResponse is the JSON returned by /api/chat (non-streaming).
type ollamaChatResponse struct {
	Model                 string          `json:"model"`
	Message               *ollamaChatMsg  `json:"message"`
	Done                  bool            `json:"done"`
	DoneReason            string          `json:"done_reason"`
	Error                 json.RawMessage `json:"error"`
	EvalCount             *int            `json:"eval_count"`
	PromptEvalCount       *int            `json:"prompt_eval_count"`
	PromptEvalCachedCount *int            `json:"prompt_eval_cached_count"`
}

func (p *OllamaProvider) Complete(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	if len(opts.Tools) != 0 {
		return nil, fmt.Errorf("ollama tool calls are unsupported by this text adapter")
	}
	model := opts.Model
	if model == "" && len(p.models) > 0 {
		model = p.models[0]
	}

	msgs := make([]ollamaChatMsg, len(messages))
	for i, m := range messages {
		msgs[i] = ollamaChatMsg{Role: m.Role, Content: m.Content}
	}

	temp := opts.Temperature
	if temp == 0 {
		temp = 0.7
	}
	maxTokens := opts.MaxTokens
	if maxTokens == 0 {
		maxTokens = 4096
	}

	reqBody := ollamaChatRequest{
		Model:    model,
		Messages: msgs,
		Stream:   false,
		Options:  ollamaOptions{Temperature: temp, NumPredict: maxTokens},
	}
	if len(opts.JSONSchema) > 0 {
		reqBody.Format = opts.JSONSchema
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshaling ollama request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("building ollama request failed")
	}
	req.Header.Set("Content-Type", "application/json")

	start := time.Now()
	resp, err := p.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("ollama api call: %w", ctx.Err())
		}
		return nil, fmt.Errorf("ollama api call failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Error bodies and redirect locations can echo prompts or credentials.
		// They are neither consumed nor included in returned diagnostics.
		return nil, fmt.Errorf("ollama returned status %d", resp.StatusCode)
	}

	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, maxOllamaResponseBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("reading ollama response: %w", ctx.Err())
		}
		return nil, fmt.Errorf("reading ollama response failed")
	}
	if len(responseBody) > maxOllamaResponseBytes {
		return nil, fmt.Errorf("ollama response exceeds the %d byte budget", maxOllamaResponseBytes)
	}
	var chatResp ollamaChatResponse
	if err := json.Unmarshal(responseBody, &chatResp); err != nil {
		return nil, fmt.Errorf("invalid ollama response json")
	}
	// /api/chat is explicitly non-streaming here. Missing fields, errors,
	// unfinished streams, or unsupported content-only omissions must not look
	// like a successful completion. Tool-only/thinking-only output is not yet
	// supported by this text adapter.
	if len(chatResp.Error) != 0 || !chatResp.Done || strings.TrimSpace(chatResp.Model) == "" ||
		chatResp.Message == nil || chatResp.Message.Role != "assistant" {
		return nil, fmt.Errorf("ollama response is not a completed assistant message")
	}
	if strings.TrimSpace(chatResp.Message.Content) == "" {
		return nil, fmt.Errorf("ollama response has no supported text content")
	}
	usage := Usage{}
	if chatResp.EvalCount != nil && chatResp.PromptEvalCount != nil {
		input, output := *chatResp.PromptEvalCount, *chatResp.EvalCount
		if input < 0 || output < 0 || input > math.MaxInt-output {
			return nil, fmt.Errorf("ollama response contains invalid token usage")
		}
		usage = Usage{Reported: true, PromptTokens: input, CompletionTokens: output, TotalTokens: input + output, CachedInputTokens: chatResp.PromptEvalCachedCount}
		if !validUsage(usage) {
			return nil, fmt.Errorf("ollama response contains invalid token usage")
		}
	} else if chatResp.EvalCount != nil && *chatResp.EvalCount < 0 || chatResp.PromptEvalCount != nil && *chatResp.PromptEvalCount < 0 {
		return nil, fmt.Errorf("ollama response contains invalid token usage")
	}
	stopReason := chatResp.DoneReason
	if stopReason == "" || stopReason == "stop" {
		stopReason = "end_turn"
	}

	return &CompletionResponse{
		Content:    chatResp.Message.Content,
		Usage:      usage,
		StopReason: stopReason,
		Provider:   "ollama",
		Model:      chatResp.Model,
		Latency:    time.Since(start),
	}, nil
}
