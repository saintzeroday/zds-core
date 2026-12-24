package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type ollamaSafetyReadFunc func([]byte) (int, error)

func (f ollamaSafetyReadFunc) Read(p []byte) (int, error) { return f(p) }

func TestOllamaSafety_CancelDuringBodyRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readStarted := false
	body := &ollamaSafetyBody{source: ollamaSafetyReadFunc(func([]byte) (int, error) {
		readStarted = true
		cancel()
		return 0, errors.New("synthetic private response read error")
	})}
	p := ollamaSafetyProvider(t, http.StatusOK, body)
	response, err := p.Complete(ctx, nil, CompletionOptions{})
	if !readStarted || !body.closed {
		t.Fatalf("body read started=%v closed=%v, want both true", readStarted, body.closed)
	}
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Complete() = %+v, %v, want cancellation", response, err)
	}
	if strings.Contains(err.Error(), "synthetic private") {
		t.Error("underlying response-read error leaked into cancellation")
	}
}

const ollamaSafetySuccess = `{"model":"fixture:latest","message":{"role":"assistant","content":"synthetic answer"},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":4}`

func TestOllamaSafety_RefusesPromptRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var targetRequests atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetRequests.Add(1)
				io.WriteString(w, ollamaSafetySuccess)
			}))
			defer target.Close()
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request ollamaChatRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || len(request.Messages) != 1 || request.Messages[0].Content != "synthetic scoped prompt" {
					t.Error("origin did not receive fixture request")
				}
				http.Redirect(w, r, target.URL+"/api/chat?token=synthetic-marker", status)
			}))
			defer origin.Close()
			p := NewOllamaProvider(origin.URL, nil)
			response, err := p.Complete(context.Background(), []Message{{Role: "user", Content: "synthetic scoped prompt"}}, CompletionOptions{})
			if err == nil || response != nil {
				t.Errorf("redirect completed: %+v, %v", response, err)
			}
			if targetRequests.Load() != 0 {
				t.Errorf("redirect target received %d requests", targetRequests.Load())
			}
			if err != nil && strings.Contains(err.Error(), "synthetic-marker") {
				t.Error("redirect location leaked into error")
			}
		})
	}
}

type ollamaSafetyTransport func(*http.Request) (*http.Response, error)

func (f ollamaSafetyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func ollamaSafetyProvider(t *testing.T, status int, body io.ReadCloser) *OllamaProvider {
	t.Helper()
	p := NewOllamaProvider("http://ollama.invalid", nil)
	p.httpClient.Transport = ollamaSafetyTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: body, Request: r}, nil
	})
	return p
}

func TestOllamaSafety_ResponseValidation(t *testing.T) {
	tests := []struct {
		name, body string
		wantError  string
	}{
		{"success", ollamaSafetySuccess, ""},
		{"optional usage omitted", `{"model":"fixture","message":{"role":"assistant","content":"answer"},"done":true}`, ""},
		{"empty object", `{}`, "completed assistant"},
		{"null", `null`, "completed assistant"},
		{"missing message", `{"model":"fixture","done":true}`, "completed assistant"},
		{"unfinished", `{"model":"fixture","message":{"role":"assistant","content":"partial"},"done":false}`, "completed assistant"},
		{"wrong role", `{"model":"fixture","message":{"role":"user","content":"answer"},"done":true}`, "completed assistant"},
		{"missing model", `{"message":{"role":"assistant","content":"answer"},"done":true}`, "completed assistant"},
		{"error envelope", `{"error":"synthetic-private-body"}`, "completed assistant"},
		{"error plus content", `{"model":"fixture","message":{"role":"assistant","content":"answer"},"done":true,"error":"synthetic-private-body"}`, "completed assistant"},
		{"unsupported tool-only", `{"model":"fixture","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"lookup","arguments":{}}}]},"done":true}`, "no supported text"},
		{"unsupported thinking-only", `{"model":"fixture","message":{"role":"assistant","thinking":"synthetic internal reasoning"},"done":true}`, "no supported text"},
		{"whitespace text", `{"model":"fixture","message":{"role":"assistant","content":"  "},"done":true}`, "no supported text"},
		{"negative usage", `{"model":"fixture","message":{"role":"assistant","content":"answer"},"done":true,"eval_count":-1}`, "invalid token usage"},
		{"overflow usage", fmt.Sprintf(`{"model":"fixture","message":{"role":"assistant","content":"answer"},"done":true,"eval_count":1,"prompt_eval_count":%d}`, math.MaxInt), "invalid token usage"},
		{"malformed json", `{"synthetic-private-body":`, "invalid ollama response json"},
		{"multiple documents", ollamaSafetySuccess + ` {"error":"synthetic-private-body"}`, "invalid ollama response json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := ollamaSafetyProvider(t, http.StatusOK, io.NopCloser(strings.NewReader(tt.body)))
			response, err := p.Complete(context.Background(), nil, CompletionOptions{})
			if tt.wantError != "" {
				if err == nil || response != nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("Complete() = %+v, %v, want %q error", response, err, tt.wantError)
				}
				if strings.Contains(err.Error(), "synthetic-private-body") {
					t.Error("response contents leaked into error")
				}
				return
			}
			if err != nil || response == nil {
				t.Fatalf("valid completion = %+v, %v", response, err)
			}
			if tt.name == "success" && (response.Model != "fixture:latest" || response.Usage.TotalTokens != 7 || response.StopReason != "end_turn") {
				t.Errorf("completion metadata = %+v", response)
			}
			if tt.name == "optional usage omitted" && response.Usage.TotalTokens != 0 {
				t.Error("missing usage was fabricated")
			}
		})
	}
}

type ollamaSafetyBody struct {
	source io.Reader
	read   int
	closed bool
}

func (b *ollamaSafetyBody) Read(p []byte) (int, error) {
	n, err := b.source.Read(p)
	b.read += n
	return n, err
}
func (b *ollamaSafetyBody) Close() error { b.closed = true; return nil }

func TestOllamaSafety_BodyBudgets(t *testing.T) {
	for _, tt := range []struct {
		name      string
		status    int
		size      int
		wantError bool
		wantRead  int
	}{
		{"at success cap", 200, maxOllamaResponseBytes, false, maxOllamaResponseBytes},
		{"over success cap", 200, maxOllamaResponseBytes + 2, true, maxOllamaResponseBytes + 1},
		{"error body never read", 500, maxOllamaResponseBytes + 2, true, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := append([]byte(ollamaSafetySuccess), bytes.Repeat([]byte{' '}, tt.size-len(ollamaSafetySuccess))...)
			body := &ollamaSafetyBody{source: bytes.NewReader(payload)}
			p := ollamaSafetyProvider(t, tt.status, body)
			response, err := p.Complete(context.Background(), nil, CompletionOptions{})
			if (err != nil) != tt.wantError {
				t.Fatalf("completion error = %v, want error %v", err, tt.wantError)
			}
			if tt.wantError && response != nil {
				t.Error("failed response returned success payload")
			}
			if body.read != tt.wantRead || !body.closed {
				t.Errorf("body read=%d closed=%v, want %d and closed", body.read, body.closed, tt.wantRead)
			}
		})
	}
}

func TestOllamaSafety_RequestAndStopReason(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/gateway/api/chat" || r.Method != http.MethodPost {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		var request ollamaChatRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if request.Stream || request.Model != "fixture" {
			t.Errorf("request = %+v, want nonstreaming fixture", request)
		}
		io.WriteString(w, `{"model":"fixture","message":{"role":"assistant","content":"partial answer"},"done":true,"done_reason":"length"}`)
	}))
	defer origin.Close()
	p := NewOllamaProvider(origin.URL+"/gateway/", []string{"fixture"})
	response, err := p.Complete(context.Background(), nil, CompletionOptions{})
	if err != nil || response == nil {
		t.Fatalf("completion = %+v, %v", response, err)
	}
	if response.StopReason != "length" {
		t.Errorf("stop reason = %q, want length", response.StopReason)
	}
}
