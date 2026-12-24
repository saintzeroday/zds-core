package modelrouter

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const adapterContractSchema = `{"type":"object","properties":{"answer":{"type":"string","enum":["ok","no"]},"items":{"type":"array","items":{"type":"integer"}}},"required":["answer"],"additionalProperties":false}`

func contractAnthropic(t *testing.T, handler http.HandlerFunc) *AnthropicProvider {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return &AnthropicProvider{apiKey: "synthetic-key", baseURL: server.URL, httpClient: server.Client(), models: []string{"synthetic-model"}}
}
func contractGemini(t *testing.T, handler http.HandlerFunc) *GeminiProvider {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	hc := server.Client()
	hc.Transport = geminiUsageTransport{base: hc.Transport}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &GeminiProvider{apiKey: "synthetic-key", baseURL: server.URL, apiVersion: "v1beta", httpClient: hc, models: []string{"synthetic-model"}}
}
func contractAnthropicResponse(w http.ResponseWriter, usage string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"id":"msg_synthetic","type":"message","role":"assistant","model":"synthetic-model","content":[{"type":"text","text":"{\"answer\":\"ok\"}"}],"stop_reason":"end_turn","usage":%s}`, usage)
}
func contractGeminiResponse(w http.ResponseWriter, usage string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"candidates":[{"content":{"role":"model","parts":[{"text":"internal thought","thought":true},{"text":"{\"answer\":\"ok\"}"}]},"finishReason":"STOP"}],"usageMetadata":%s}`, usage)
}
func contractSchemaEqual(t *testing.T, got any) {
	t.Helper()
	var want any
	if err := json.Unmarshal([]byte(adapterContractSchema), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("schema changed: got %#v want %#v", got, want)
	}
}

func TestAdapterContract_AnthropicSchemasAndCachedUsage(t *testing.T) {
	calls := 0
	p := contractAnthropic(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		tools := body["tools"].([]any)
		tool := tools[0].(map[string]any)
		contractSchemaEqual(t, tool["input_schema"])
		format := body["output_config"].(map[string]any)["format"].(map[string]any)
		if format["type"] != "json_schema" {
			t.Errorf("format=%v", format)
		}
		contractSchemaEqual(t, format["schema"])
		contractAnthropicResponse(w, `{"input_tokens":2,"cache_read_input_tokens":5,"cache_creation_input_tokens":7,"output_tokens":11,"output_tokens_details":{"thinking_tokens":3}}`)
	})
	resp, err := p.Complete(context.Background(), []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{JSONSchema: json.RawMessage(adapterContractSchema), Tools: []Tool{{Name: "lookup", Parameters: json.RawMessage(adapterContractSchema)}}})
	if err != nil {
		t.Fatal(err)
	}
	u := resp.Usage
	if calls != 1 || !u.Reported || u.PromptTokens != 14 || u.CompletionTokens != 11 || u.TotalTokens != 25 || u.CachedInputTokens == nil || *u.CachedInputTokens != 5 || u.CacheCreationInputTokens == nil || *u.CacheCreationInputTokens != 7 || u.ReasoningTokens == nil || *u.ReasoningTokens != 3 {
		t.Fatalf("calls=%d usage=%+v", calls, u)
	}
}

func TestAdapterContract_GeminiSchemaAndThinkingUsage(t *testing.T) {
	p := contractGemini(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		cfg := body["generationConfig"].(map[string]any)
		if cfg["responseMimeType"] != "application/json" || cfg["responseSchema"] != nil {
			t.Errorf("config=%v", cfg)
		}
		contractSchemaEqual(t, cfg["responseJsonSchema"])
		contractGeminiResponse(w, `{"promptTokenCount":10,"cachedContentTokenCount":4,"candidatesTokenCount":3,"thoughtsTokenCount":5,"totalTokenCount":18}`)
	})
	resp, err := p.Complete(context.Background(), []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{JSONSchema: json.RawMessage(adapterContractSchema)})
	if err != nil {
		t.Fatal(err)
	}
	u := resp.Usage
	if resp.Content != `{"answer":"ok"}` || !u.Reported || u.PromptTokens != 10 || u.CompletionTokens != 8 || u.TotalTokens != 18 || u.CachedInputTokens == nil || *u.CachedInputTokens != 4 || u.ReasoningTokens == nil || *u.ReasoningTokens != 5 {
		t.Fatalf("response=%+v", resp)
	}
}

func TestAdapterContract_UnsupportedSchemaFailsBeforeRequest(t *testing.T) {
	for _, raw := range []string{`true`, `{"type":"string","pattern":".*"}`, `{"oneOf":[{"type":"string"},{"type":"number"}]}`, `{"type":"object","required":["missing"]}`, `{"type":"array"}`, `{"type":"string","enum":[{}]}`, `{"type":"string"} {}`} {
		t.Run(raw, func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				t.Error("unsupported schema reached provider")
				http.Error(w, "unexpected", 400)
			}
			for _, p := range []Provider{contractAnthropic(t, handler), contractGemini(t, handler)} {
				if _, err := p.Complete(context.Background(), []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{JSONSchema: json.RawMessage(raw)}); err == nil {
					t.Fatalf("%s accepted %s", p.Name(), raw)
				}
			}
		})
	}
	if _, err := parseAdapterSchema([]byte(`{"type":"object","properties":{"nested":{"type":"object"}},"additionalProperties":false}`), true); err == nil {
		t.Fatal("accepted nested unclosed structured object")
	}
	if _, err := parseAdapterSchema([]byte(`{"type":"object","additionalProperties":{"type":"string"}}`), false); err != nil {
		t.Fatal(err)
	}
}

func TestAdapterContract_UsagePresenceAndInvalidCounters(t *testing.T) {
	cases := []struct {
		name, anthropic, gemini string
		reported, details       bool
	}{
		{"absent", `{}`, `{}`, false, false},
		{"explicit zero", `{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"output_tokens_details":{"thinking_tokens":0}}`, `{"promptTokenCount":0,"candidatesTokenCount":0,"totalTokenCount":0,"cachedContentTokenCount":0,"thoughtsTokenCount":0}`, true, true},
		{"optional absent", `{"input_tokens":2,"output_tokens":3}`, `{"promptTokenCount":2,"candidatesTokenCount":3,"totalTokenCount":5}`, true, false},
		{"partial", `{"input_tokens":2}`, `{"promptTokenCount":2,"totalTokenCount":2}`, false, false},
		{"negative", `{"input_tokens":-1,"output_tokens":3}`, `{"promptTokenCount":-1,"candidatesTokenCount":3,"totalTokenCount":2}`, false, false},
		{"invalid detail", `{"input_tokens":2,"output_tokens":3,"output_tokens_details":{"thinking_tokens":4}}`, `{"promptTokenCount":2,"candidatesTokenCount":3,"totalTokenCount":5,"cachedContentTokenCount":3}`, false, false},
		{"overflow or mismatch", `{"input_tokens":9223372036854775807,"output_tokens":1}`, `{"promptTokenCount":2,"candidatesTokenCount":3,"totalTokenCount":9}`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			providers := []Provider{contractAnthropic(t, func(w http.ResponseWriter, r *http.Request) { contractAnthropicResponse(w, tc.anthropic) }), contractGemini(t, func(w http.ResponseWriter, r *http.Request) { contractGeminiResponse(w, tc.gemini) })}
			for _, p := range providers {
				resp, err := p.Complete(context.Background(), []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if resp.Usage.Reported != tc.reported || (resp.Usage.CachedInputTokens != nil) != tc.details || (resp.Usage.ReasoningTokens != nil) != tc.details {
					t.Errorf("%s usage=%+v", p.Name(), resp.Usage)
				}
			}
		})
	}
}

func TestAdapterContract_GeminiMalformedAndBoundedResponse(t *testing.T) {
	for _, body := range []string{`{}`, `{"candidates":[null]}`, `{"candidates":[{"content":null}]}`, `{"candidates":[{"content":{"parts":[null]}}]}`, strings.Repeat("x", (8<<20)+1)} {
		p := contractGemini(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, body)
		})
		if _, err := p.Complete(context.Background(), []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{}); err == nil {
			t.Fatal("accepted unsupported or oversized response")
		}
	}
}

func TestAdapterContract_GeminiUsageRequestIsolation(t *testing.T) {
	p := contractGemini(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Contents []struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"contents"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		n := len(body.Contents[0].Parts[0].Text)
		contractGeminiResponse(w, fmt.Sprintf(`{"promptTokenCount":%d,"candidatesTokenCount":1,"totalTokenCount":%d}`, n, n+1))
	})
	var wg sync.WaitGroup
	for n := 1; n <= 8; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			resp, err := p.Complete(context.Background(), []Message{{Role: "user", Content: strings.Repeat("x", n)}}, CompletionOptions{})
			if err != nil {
				t.Error(err)
				return
			}
			if !resp.Usage.Reported || resp.Usage.PromptTokens != n {
				t.Errorf("request %d usage=%+v", n, resp.Usage)
			}
		}(n)
	}
	wg.Wait()
}

func TestAdapterContract_StructuredOutputMustComplete(t *testing.T) {
	for _, tc := range []struct{ provider, body string }{
		{"anthropic", `{"content":[{"type":"text","text":"{}"}],"stop_reason":"max_tokens"}`},
		{"anthropic", `{"content":[{"type":"text","text":"not json"}],"stop_reason":"end_turn"}`},
		{"gemini", `{"candidates":[{"content":{"parts":[{"text":"{}"}]},"finishReason":"MAX_TOKENS"}]}`},
		{"gemini", `{"candidates":[{"content":{"parts":[{"text":"not json"}]},"finishReason":"STOP"}]}`},
	} {
		t.Run(tc.provider+tc.body, func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, tc.body)
			}
			var p Provider
			if tc.provider == "anthropic" {
				p = contractAnthropic(t, handler)
			} else {
				p = contractGemini(t, handler)
			}
			if _, err := p.Complete(context.Background(), []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{JSONSchema: json.RawMessage(adapterContractSchema)}); err == nil {
				t.Fatal("accepted incomplete structured output")
			}
		})
	}
}

type contractRoundTripper func(*http.Request) (*http.Response, error)

func (f contractRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type contractCancelBody struct {
	cancel context.CancelFunc
	closed bool
}

func (b *contractCancelBody) Read([]byte) (int, error) { b.cancel(); return 0, io.ErrUnexpectedEOF }
func (b *contractCancelBody) Close() error             { b.closed = true; return nil }

func TestAdapterContract_GeminiCancelDuringBody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &contractCancelBody{cancel: cancel}
	transport := geminiUsageTransport{base: contractRoundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: body, Header: make(http.Header)}, nil
	})}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://synthetic.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(request); err != context.Canceled {
		t.Fatalf("error=%v", err)
	}
	if !body.closed {
		t.Fatal("body not closed")
	}
}
