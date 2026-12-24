package modelrouter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

type xaiRoundTripper func(*http.Request) (*http.Response, error)

func (f xaiRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type xaiRecorder struct {
	mu      sync.Mutex
	events  []model.InferenceEvent
	fail    string
	onStart func()
}

func (r *xaiRecorder) RecordInference(_ context.Context, e model.InferenceEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	if e.Kind == "attempt_started" && r.onStart != nil {
		r.onStart()
	}
	if e.Kind == r.fail {
		return errors.New("synthetic-sensitive-accounting-error")
	}
	return nil
}
func xaiFixture(t *testing.T) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/xai/native-search.json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func xaiTestConfig() XAIConfig {
	return XAIConfig{Enabled: true, Model: "grok-4.6", Endpoint: XAIResponsesEndpoint, APIKeyEnv: "ZDS_SYNTHETIC_XAI_UNUSED", SearchTools: []string{"web_search", "x_search"}}
}
func xaiTestContext(t *testing.T, class Classification) context.Context {
	t.Helper()
	ctx := WithInferenceMetadata(context.Background(), InferenceMetadata{TaskID: "fixture-task", TraceID: "fixture-trace", TenantID: "fixture-tenant", StartedAt: time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC)})
	ctx, _ = WithClassification(ctx, class, ClassificationPolicy{class: {"xai", "other"}})
	ctx, _ = WithTaskContext(ctx, TaskContextManifest{Version: 1, TaskID: "fixture-task", TenantID: "fixture-tenant", Classification: class, MaxRequestBytes: 256 << 10, MaxOutputTokens: 8192})
	return ctx
}
func xaiMessages() []Message        { return []Message{{Role: "user", Content: "synthetic-public-query"}} }
func xaiOptions() CompletionOptions { return CompletionOptions{Model: "grok-4.6", MaxTokens: 1000} }
func xaiHTTP(status int, b []byte) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b))}
}
func xaiTestRouter(t *testing.T, transport xaiRoundTripper) (*Router, *XAIProvider, *xaiRecorder, *int) {
	t.Helper()
	p, e := NewXAIProvider(xaiTestConfig())
	if e != nil {
		t.Fatal(e)
	}
	reads := new(int)
	p.credential = func(name string) string {
		*reads++
		if name != "ZDS_SYNTHETIC_XAI_UNUSED" {
			t.Error("unexpected credential reference")
		}
		return "synthetic-test-key"
	}
	p.transport = transport
	p.origin = "fixture"
	p.now = func() time.Time { return time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC) }
	recorder := &xaiRecorder{}
	r := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.RegisterProvider(p)
	r.SetInferenceRecorder(recorder)
	return r, p, recorder, reads
}
func xaiChanged(t *testing.T, change func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if e := json.Unmarshal(xaiFixture(t), &m); e != nil {
		t.Fatal(e)
	}
	change(m)
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func xaiText(m map[string]any) map[string]any {
	return m["output"].([]any)[3].(map[string]any)["content"].([]any)[0].(map[string]any)
}

func TestXAIResearchNativeContract(t *testing.T) {
	data := xaiFixture(t)
	calls := 0
	r, _, recorder, reads := xaiTestRouter(t, func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != "POST" || req.URL.String() != XAIResponsesEndpoint || req.Header.Get("Authorization") != "Bearer synthetic-test-key" {
			t.Error("wrong native endpoint/auth")
		}
		deadline, ok := req.Context().Deadline()
		if !ok || time.Until(deadline) > 30*time.Second {
			t.Error("unbounded request")
		}
		b, _ := io.ReadAll(req.Body)
		var got map[string]any
		if e := json.Unmarshal(b, &got); e != nil {
			t.Fatal(e)
		}
		if len(got) != 6 || got["model"] != "grok-4.6" || got["store"] != false || got["stream"] != false || got["max_output_tokens"] != float64(1000) {
			t.Fatalf("wrong bounded request: %v", got)
		}
		tools := got["tools"].([]any)
		if len(tools) != 2 || tools[0].(map[string]any)["type"] != "web_search" || tools[1].(map[string]any)["type"] != "x_search" {
			t.Fatal("native tools absent")
		}
		for _, s := range []string{"fixture-task", "fixture-trace", "fixture-tenant", "evidence", "classification", "previous_response_id"} {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("Core scope leaked: %s", s)
			}
		}
		return xaiHTTP(200, data), nil
	})
	// Even configured token rates cannot make native research's total cost known.
	if e := r.SetRateCards([]RateCard{{Provider: "xai", Model: "grok-4.6", Revision: "fixture-v1", EffectiveDate: "2026-01-01", Source: "https://example.com/pricing", InputMicrosPerMillion: 100, OutputMicrosPerMillion: 200}}); e != nil {
		t.Fatal(e)
	}
	ctx := xaiTestContext(t, ClassificationPublic)
	resp, err := r.CompleteResearch(ctx, xaiMessages(), xaiOptions())
	if err != nil {
		t.Fatal(err)
	}
	e := resp.Research
	if calls != 1 || *reads != 1 || resp.Model != "grok-4.6-fixture-resolution" || resp.Provider != "xai" || resp.TaskID != "fixture-task" || resp.TraceID != "fixture-trace" || resp.InferenceID == "" {
		t.Fatalf("wrong attribution/calls: %+v %d %d", resp, calls, *reads)
	}
	hash := sha256.Sum256(data)
	if e.ResponseSHA256 != hex.EncodeToString(hash[:]) || e.AcquisitionKind != "fixture" || e.Provenance != "untrusted_research" || e.ContentLabel != "MODEL_SYNTHESIS" || e.Verification != "unverified" || e.TotalCost != "unknown" || len(e.Assertions) != 0 || len(e.Sources) != 2 {
		t.Fatalf("wrong evidence: %+v", e)
	}
	if e.ProviderCreatedAt.Value == nil || e.ProviderCreatedAt.Precision != "unix_second" || e.ProviderCreatedAt.Field != "response.created_at" || *e.ProviderCreatedAt.Value != "1789430400" {
		t.Fatalf("provider date: %+v", e.ProviderCreatedAt)
	}
	for _, s := range e.Sources {
		if s.PublishedAt.Value != nil || s.PublishedAt.MissingReason == "" || s.ObservedAt.Value != nil || s.UpdatedAt.Value != nil || s.ProviderRetrievedAt.Value != nil || !s.AcquiredAt.Equal(e.AcquiredAt) || s.OriginalContentSHA256 != nil || s.CitationOrigin != "native_provider_annotation" {
			t.Fatalf("invented source date/custody: %+v", s)
		}
	}
	u := resp.Usage
	if !u.Reported || u.PromptTokens != 10 || u.CompletionTokens != 5 || u.TotalTokens != 15 || *u.CachedInputTokens != 4 || *u.ReasoningTokens != 2 || u.CacheCreationInputTokens != nil || *e.ToolUsage.ServerSideToolsUsed != 2 || *e.ToolUsage.CostInUSDTicks != 123 {
		t.Fatalf("usage: %+v", u)
	}
	if len(recorder.events) != 3 || recorder.events[0].Kind != "attempt_started" || recorder.events[1].Kind != "attempt_finished" || recorder.events[2].Status != "needs_review" || recorder.events[1].EstimatedUSDMicros != nil || recorder.events[1].ContextSHA256 == "" {
		t.Fatalf("accounting: %+v", recorder.events)
	}
	encoded, _ := json.Marshal(resp)
	if bytes.Contains(encoded, []byte("synthetic-internal-thought")) {
		t.Fatal("internal reasoning retained")
	}
	// Optional explicit test artifact, containing only this synthetic fixture.
	if dest := os.Getenv("ZDS_RESEARCH_FIXTURE_OUTPUT"); dest != "" {
		b, _ := json.MarshalIndent(resp, "", "  ")
		if err := os.WriteFile(dest, append(b, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		manifest, digest, ok := TaskContextFromContext(ctx)
		if !ok || digest != recorder.events[1].ContextSHA256 {
			t.Fatal("fixture manifest differs from recorded call")
		}
		contextBytes, _ := json.MarshalIndent(struct {
			Manifest TaskContextManifest `json:"manifest"`
			SHA256   string              `json:"manifest_sha256"`
			Origin   string              `json:"origin"`
		}{manifest, digest, "hand_authored_synthetic_fixture"}, "", "  ")
		if err := os.WriteFile(dest+".context.json", append(contextBytes, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		auditBytes, _ := json.MarshalIndent(recorder.events, "", "  ")
		if err := os.WriteFile(dest+".audit.json", append(auditBytes, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestXAIResearchPolicyZeroActivity(t *testing.T) {
	for _, class := range []Classification{ClassificationPublic, ClassificationInternal, ClassificationConfidential, ClassificationCustomer, ClassificationRestricted, ClassificationOfflineOnly} {
		t.Run(string(class), func(t *testing.T) {
			r, p, _, reads := xaiTestRouter(t, func(*http.Request) (*http.Response, error) { t.Fatal("denied request reached HTTP"); return nil, nil })
			ctx := xaiTestContext(t, class)
			if class == ClassificationPublic {
				ctx = WithProviderAllowlist(ctx, nil)
				ctx = WithProviderAllowlist(ctx, []string{"xai"})
			}
			if _, e := r.CompleteResearch(ctx, xaiMessages(), xaiOptions()); e == nil {
				t.Fatal("denied research accepted")
			}
			if _, e := r.Complete(ctx, xaiMessages(), xaiOptions()); e == nil {
				t.Fatal("direct router bypass")
			}
			if _, e := r.complete(ctx, "xai", xaiMessages(), xaiOptions()); e == nil {
				t.Fatal("comparison bypass")
			}
			r.SetFallbackChain("test", []string{"xai"})
			if _, e := r.CompleteWithFallback(ctx, "test", xaiMessages(), xaiOptions()); e == nil {
				t.Fatal("fallback bypass")
			}
			if _, e := p.Complete(ctx, xaiMessages(), xaiOptions()); e == nil {
				t.Fatal("provider bypass")
			}
			if *reads != 0 {
				t.Fatal("denied request read credentials")
			}
		})
	}
	for _, name := range []string{"unscoped", "no_manifest", "no_tenant", "no_trace", "invalid_manifest", "changed_scope", "nested_classification", "canceled", "no_recorder"} {
		t.Run(name, func(t *testing.T) {
			r, _, _, reads := xaiTestRouter(t, func(*http.Request) (*http.Response, error) { t.Fatal("invalid context reached HTTP"); return nil, nil })
			ctx := xaiTestContext(t, ClassificationPublic)
			switch name {
			case "unscoped":
				ctx = context.Background()
			case "no_manifest":
				ctx, _ = WithClassification(WithInferenceMetadata(context.Background(), InferenceMetadata{TaskID: "task", TraceID: "trace", TenantID: "tenant"}), ClassificationPublic, ClassificationPolicy{ClassificationPublic: {"xai"}})
			case "no_tenant":
				ctx = WithInferenceMetadata(ctx, InferenceMetadata{TaskID: "fixture-task", TraceID: "fixture-trace"})
			case "no_trace":
				ctx = WithInferenceMetadata(ctx, InferenceMetadata{TaskID: "fixture-task", TenantID: "fixture-tenant"})
			case "invalid_manifest":
				ctx, _ = WithTaskContext(ctx, TaskContextManifest{})
			case "changed_scope":
				ctx = WithInferenceMetadata(ctx, InferenceMetadata{TaskID: "other", TraceID: "trace", TenantID: "fixture-tenant"})
			case "nested_classification":
				ctx, _ = WithClassification(ctx, ClassificationCustomer, ClassificationPolicy{ClassificationCustomer: {"xai"}})
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "no_recorder":
				r.SetInferenceRecorder(nil)
			}
			if _, e := r.CompleteResearch(ctx, xaiMessages(), xaiOptions()); e == nil {
				t.Fatal("bad scope accepted")
			}
			if *reads != 0 {
				t.Fatal("bad scope resolved credentials")
			}
		})
	}
}

func TestXAIResearchOptionalAndConfiguration(t *testing.T) {
	cfg := DefaultConfig()
	if _, ok := cfg.Providers["xai"]; ok {
		t.Fatal("xai added to defaults")
	}
	for _, chain := range cfg.Fallbacks {
		for _, p := range chain {
			if p == "xai" {
				t.Fatal("default xai fallback")
			}
		}
	}
	for _, names := range cfg.ClassificationPolicy {
		for _, p := range names {
			if p == "xai" {
				t.Fatal("default classification approval")
			}
		}
	}
	p, e := NewXAIProvider(XAIConfig{})
	if e != nil {
		t.Fatal(e)
	}
	p.credential = func(string) string { t.Fatal("disabled credential access"); return "" }
	if _, e = p.Complete(context.Background(), nil, CompletionOptions{}); !errors.Is(e, ErrXAIDisabled) {
		t.Fatal(e)
	}
	p.model = "grok-4.6"
	r := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.RegisterProvider(p)
	r.SetInferenceRecorder(&xaiRecorder{})
	if _, e = r.CompleteResearch(xaiTestContext(t, ClassificationPublic), xaiMessages(), xaiOptions()); !errors.Is(e, ErrXAIDisabled) {
		t.Fatal(e)
	}
	other := &mockProvider{name: "other", models: []string{"other-model"}, response: &CompletionResponse{Content: "other still works"}}
	r.RegisterProvider(other)
	resp, e := r.Complete(context.Background(), xaiMessages(), CompletionOptions{Model: "other-model"})
	if e != nil || resp.Content != "other still works" {
		t.Fatalf("other provider broken: %v", e)
	}
	b, _ := json.Marshal(resp)
	if bytes.Contains(b, []byte(`"research"`)) {
		t.Fatal("legacy serialization changed")
	}
	for _, change := range []func(*XAIConfig){func(c *XAIConfig) { c.Endpoint = "https://example.com/v1/responses" }, func(c *XAIConfig) { c.Model = "unverified-model" }, func(c *XAIConfig) { c.APIKeyEnv = "invalid env" }, func(c *XAIConfig) { c.SearchTools = nil }, func(c *XAIConfig) { c.SearchTools = []string{"web_search", "web_search"} }, func(c *XAIConfig) { c.SearchTools = []string{"code_execution"} }, func(c *XAIConfig) { c.Timeout = 61 * time.Second }} {
		c := xaiTestConfig()
		change(&c)
		if _, e := NewXAIProvider(c); e == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	c := xaiTestConfig()
	p, e = NewXAIProvider(c)
	if e != nil {
		t.Fatal(e)
	}
	c.SearchTools[0] = "code_execution"
	if p.tools[0] != "web_search" {
		t.Fatal("config not snapshotted")
	}
	tr := p.transport.(*http.Transport)
	if tr.Proxy != nil || !tr.DisableKeepAlives || !tr.DisableCompression {
		t.Fatal("ambient transport configuration enabled")
	}
}

func TestXAIResearchHTTPFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		want   error
	}{{"rate_limit", 429, ErrXAIRateLimited}, {"auth", 401, ErrXAIHTTP}, {"server", 500, ErrXAIHTTP}, {"redirect", 302, ErrXAIHTTP}} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			r, _, rec, _ := xaiTestRouter(t, func(*http.Request) (*http.Response, error) {
				calls++
				resp := xaiHTTP(tc.status, []byte(`{"error":"synthetic-sensitive-provider-error"}`))
				resp.Header.Set("Retry-After", "9999999")
				resp.Header.Set("Location", "https://example.com/secret")
				return resp, nil
			})
			_, e := r.CompleteResearch(xaiTestContext(t, ClassificationPublic), xaiMessages(), xaiOptions())
			if !errors.Is(e, tc.want) || calls != 1 || strings.Contains(e.Error(), "synthetic-sensitive") {
				t.Fatalf("error=%v calls=%d", e, calls)
			}
			if rec.events[1].Usage != nil || rec.events[1].EstimatedUSDMicros != nil || rec.events[2].Status != "failed" {
				t.Fatal("failure billed as known success")
			}
		})
	}
	for _, name := range []string{"timeout", "cancel", "transport", "oversize", "declared_oversize", "media", "encoding", "body_error", "missing_key"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			ctx := xaiTestContext(t, ClassificationPublic)
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			r, p, _, _ := xaiTestRouter(t, func(req *http.Request) (*http.Response, error) {
				calls++
				switch name {
				case "timeout":
					<-req.Context().Done()
					return nil, req.Context().Err()
				case "cancel":
					cancel()
					return nil, req.Context().Err()
				case "transport":
					return nil, errors.New("synthetic-sensitive-transport")
				case "oversize":
					return xaiHTTP(200, bytes.Repeat([]byte("x"), xaiResponseLimit+1)), nil
				}
				resp := xaiHTTP(200, xaiFixture(t))
				switch name {
				case "declared_oversize":
					resp.ContentLength = xaiResponseLimit + 1
				case "media":
					resp.Header.Set("Content-Type", "text/html")
				case "encoding":
					resp.Header.Set("Content-Encoding", "gzip")
				case "body_error":
					resp.Body = xaiErrorBody{}
				}
				return resp, nil
			})
			if name == "timeout" {
				p.timeout = time.Millisecond
			}
			if name == "missing_key" {
				p.credential = func(string) string { return "" }
			}
			_, e := r.CompleteResearch(ctx, xaiMessages(), xaiOptions())
			if e == nil || strings.Contains(e.Error(), "synthetic-sensitive") {
				t.Fatalf("unsafe success/error: %v", e)
			}
			if name == "timeout" && !errors.Is(e, context.DeadlineExceeded) {
				t.Fatal(e)
			}
			if name == "cancel" && !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
			if name == "missing_key" && (calls != 0 || !errors.Is(e, ErrXAICredentials)) {
				t.Fatal(e)
			}
			if calls > 1 {
				t.Fatal("hidden retry")
			}
		})
	}
}

type xaiErrorBody struct{}

func (xaiErrorBody) Read([]byte) (int, error) { return 0, errors.New("synthetic-sensitive-read-error") }
func (xaiErrorBody) Close() error             { return nil }

func TestXAIResearchAccountingSnapshotAndFailures(t *testing.T) {
	for _, fail := range []string{"attempt_started", "attempt_finished", "task_finished", ""} {
		t.Run(fail, func(t *testing.T) {
			calls := 0
			r, _, rec, reads := xaiTestRouter(t, func(*http.Request) (*http.Response, error) { calls++; return xaiHTTP(200, xaiFixture(t)), nil })
			rec.fail = fail
			replacement := &xaiRecorder{}
			rec.onStart = func() { r.SetInferenceRecorder(replacement) }
			_, e := r.CompleteResearch(xaiTestContext(t, ClassificationPublic), xaiMessages(), xaiOptions())
			if (fail != "") != errors.Is(e, ErrInferenceLedger) {
				t.Fatalf("error=%v", e)
			}
			if len(replacement.events) != 0 {
				t.Fatal("recorder rotated mid-call")
			}
			if fail == "attempt_started" && (calls != 0 || *reads != 0) {
				t.Fatal("failed start dispatched")
			}
			if fail != "attempt_started" && calls != 1 {
				t.Fatal("unexpected calls")
			}
		})
	}
}

func TestXAIResearchFallbackKeepsClassification(t *testing.T) {
	r, _, _, reads := xaiTestRouter(t, func(*http.Request) (*http.Response, error) { t.Fatal("generic fallback reached xai"); return nil, nil })
	other := &functionProvider{name: "other", complete: func(ctx context.Context, _ []Message, _ CompletionOptions) (*CompletionResponse, error) {
		class, _ := ClassificationFromContext(ctx)
		if class != ClassificationCustomer {
			t.Fatal("fallback changed classification")
		}
		if _, _, ok := TaskContextFromContext(ctx); !ok {
			t.Fatal("fallback dropped manifest")
		}
		return &CompletionResponse{Content: "local synthetic fallback"}, nil
	}}
	r.RegisterProvider(other)
	r.SetFallbackChain("test", []string{"xai", "other"})
	resp, e := r.CompleteWithFallback(xaiTestContext(t, ClassificationCustomer), "test", xaiMessages(), xaiOptions())
	if e != nil || resp.Content != "local synthetic fallback" || *reads != 0 {
		t.Fatalf("fallback: %v", e)
	}
}
