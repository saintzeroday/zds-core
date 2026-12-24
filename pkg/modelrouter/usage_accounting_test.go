package modelrouter

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAIUsagePresenceAndSubsets(t *testing.T) {
	for _, test := range []struct {
		name, usage string
		known, fail bool
	}{
		{"absent", "", false, false}, {"zero", `,"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}`, true, false},
		{"partial", `,"usage":{"prompt_tokens":5}`, false, false},
		{"cached_reasoning", `,"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14,"prompt_tokens_details":{"cached_tokens":6},"completion_tokens_details":{"reasoning_tokens":3}}`, true, false},
		{"negative", `,"usage":{"prompt_tokens":-1,"completion_tokens":1,"total_tokens":0}`, false, true},
		{"inconsistent", `,"usage":{"prompt_tokens":5,"completion_tokens":1,"total_tokens":5}`, false, true},
		{"cache_exceeds_input", `,"usage":{"prompt_tokens":5,"completion_tokens":1,"total_tokens":6,"prompt_tokens_details":{"cached_tokens":7}}`, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var raw openAIChatCompletion
			if err := json.Unmarshal([]byte(`{"choices":[{"message":{"role":"assistant","content":"synthetic"},"finish_reason":"stop"}]`+test.usage+`}`), &raw); err != nil {
				t.Fatal(err)
			}
			got, err := parseResponse(&raw, "synthetic")
			if (err != nil) != test.fail {
				t.Fatalf("error=%v", err)
			}
			if err == nil && got.Usage.Reported != test.known {
				t.Fatalf("usage=%+v", got.Usage)
			}
			if test.name == "cached_reasoning" && (*got.Usage.CachedInputTokens != 6 || *got.Usage.ReasoningTokens != 3 || got.Usage.TotalTokens != 14) {
				t.Fatal("subsets double counted or lost")
			}
		})
	}
}

func TestInferenceCostRatesAreBoundedVersionedAndCopied(t *testing.T) {
	rate := RateCard{Provider: "synthetic", Model: "model", Revision: "v1", Source: "https://example.com/pricing", EffectiveDate: "2026-01-01", InputMicrosPerMillion: 1_000_000, OutputMicrosPerMillion: 2_000_000}
	input, creation, reasoning := 6, 2, 1
	readPrice, writePrice := int64(500_000), int64(1_500_000)
	usage := Usage{Reported: true, PromptTokens: 10, CompletionTokens: 2, TotalTokens: 12, CachedInputTokens: &input, CacheCreationInputTokens: &creation, ReasoningTokens: &reasoning}
	if estimateCost(usage, rate) != nil {
		t.Fatal("missing cache price invented")
	}
	rate.CacheReadMicrosPerMillion = &readPrice
	rate.CacheCreationMicrosPerMillion = &writePrice
	if cost := estimateCost(usage, rate); cost == nil || *cost != 12 {
		t.Fatalf("cost=%v want12", cost)
	}
	router := NewRouter(nil)
	if err := router.SetRateCards([]RateCard{rate}); err != nil {
		t.Fatal(err)
	}
	readPrice = 99
	if *router.rates[rateKey{"synthetic", "model"}].CacheReadMicrosPerMillion != 500_000 {
		t.Fatal("caller mutated rate snapshot")
	}
	for _, bad := range []RateCard{
		{Provider: "bad\n", Model: "m", Revision: "v", Source: "https://example.com", EffectiveDate: "2026-01-01"},
		{Provider: "p", Model: "m", Revision: "v", Source: "https://user:password@example.com", EffectiveDate: "2026-01-01"},
		{Provider: "p", Model: "m", Revision: "v", Source: "https://example.com?key=secret", EffectiveDate: "2026-01-01"},
		{Provider: "p", Model: "m", Revision: "v", Source: "https://example.com", EffectiveDate: "9999-01-01"},
	} {
		if err := router.SetRateCards([]RateCard{bad}); err == nil {
			t.Fatal("invalid rate accepted")
		}
	}
	if estimateCost(Usage{}, rate) != nil {
		t.Fatal("unknown usage became free")
	}
	overflow := RateCard{InputMicrosPerMillion: math.MaxInt64, OutputMicrosPerMillion: math.MaxInt64}
	if estimateCost(Usage{Reported: true, PromptTokens: math.MaxInt, TotalTokens: math.MaxInt}, overflow) != nil {
		t.Fatal("cost overflow accepted")
	}
}

func TestInferenceRateKeysDoNotCollide(t *testing.T) {
	router := NewRouter(nil)
	first := RateCard{Provider: "a/b", Model: "c", Revision: "first", Source: "https://example.com/pricing", EffectiveDate: "2026-01-01"}
	second := first
	second.Provider = "a"
	second.Model = "b/c"
	second.Revision = "second"
	if err := router.SetRateCards([]RateCard{first, second}); err != nil {
		t.Fatal(err)
	}
	if len(router.rates) != 2 || router.rates[rateKey{"a/b", "c"}].Revision != "first" || router.rates[rateKey{"a", "b/c"}].Revision != "second" {
		t.Fatal("rate keys collided")
	}
}

func TestOpenAIMalformedAndStructuredReplies(t *testing.T) {
	for _, raw := range []string{`{"choices":[{}]}`, `{"choices":[]}`} {
		var response openAIChatCompletion
		if err := json.Unmarshal([]byte(raw), &response); err != nil {
			t.Fatal(err)
		}
		if _, err := parseResponse(&response, "synthetic"); err == nil {
			t.Fatal("empty reply succeeded")
		}
	}
	if _, err := parseResponse(nil, "synthetic"); err == nil {
		t.Fatal("nil reply succeeded")
	}
	for _, scenario := range []struct {
		name, body string
		status     int
	}{
		{"malformed", `{"choices":[{"message":{"role":"assistant","content":"not json"},"finish_reason":"stop"}]}`, 200},
		{"truncated", `{"choices":[{"message":{"role":"assistant","content":"{}"},"finish_reason":"length"}]}`, 200},
		{"error_redacted", `{"error":{"message":"synthetic-private-provider-body","type":"bad_request"}}`, 400},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(scenario.status)
				fmt.Fprint(w, scenario.body)
			}))
			defer server.Close()
			provider := NewOpenAIProvider("synthetic-key")
			provider.baseURL = server.URL
			_, err := provider.Complete(context.Background(), []Message{{Role: "user", Content: "synthetic"}}, CompletionOptions{JSONSchema: json.RawMessage(`{"type":"object","additionalProperties":false}`)})
			if err == nil || strings.Contains(err.Error(), "synthetic-private-provider-body") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}
