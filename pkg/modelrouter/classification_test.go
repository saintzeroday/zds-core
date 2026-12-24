package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	promptguard "github.com/saintzeroday/zds-core/internal/promptguard"
)

func TestClassificationEligibility(t *testing.T) {
	for _, tt := range []struct {
		name           string
		classification Classification
		policy         ClassificationPolicy
		wantError      bool
		wantAllowed    bool
	}{
		{name: "public approval", classification: ClassificationPublic, policy: ClassificationPolicy{ClassificationPublic: {"approved"}}, wantAllowed: true},
		{name: "internal approval", classification: ClassificationInternal, policy: ClassificationPolicy{ClassificationInternal: {"approved"}}, wantAllowed: true},
		{name: "confidential approval", classification: ClassificationConfidential, policy: ClassificationPolicy{ClassificationConfidential: {"approved"}}, wantAllowed: true},
		{name: "customer approval", classification: ClassificationCustomer, policy: ClassificationPolicy{ClassificationCustomer: {"approved"}}, wantAllowed: true},
		{name: "missing classification", policy: ClassificationPolicy{"": {"approved"}}, wantError: true},
		{name: "unknown classification", classification: "synthetic-untrusted-label", policy: ClassificationPolicy{"synthetic-untrusted-label": {"approved"}}, wantError: true},
		{name: "missing policy", classification: ClassificationInternal, wantError: true},
		{name: "public approval does not cover customer", classification: ClassificationCustomer, policy: ClassificationPolicy{ClassificationPublic: {"approved"}}, wantError: true},
		{name: "explicit empty denies all", classification: ClassificationPublic, policy: ClassificationPolicy{ClassificationPublic: {}}},
		{name: "restricted is unsupported", classification: ClassificationRestricted, policy: ClassificationPolicy{ClassificationRestricted: {"approved"}}, wantError: true},
		{name: "offline is unsupported", classification: ClassificationOfflineOnly, policy: ClassificationPolicy{ClassificationOfflineOnly: {"approved"}}, wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, err := WithClassification(context.Background(), tt.classification, tt.policy)
			if (err != nil) != tt.wantError {
				t.Fatalf("WithClassification() error = %v, want error %v", err, tt.wantError)
			}
			if ctx == nil {
				t.Fatal("WithClassification() returned nil context; expected usable deny context on errors")
			}
			if (ValidateClassification(ctx) != nil) != tt.wantError {
				t.Error("classification validation lost setup error")
			}
			if got := ProviderAllowed(ctx, "approved"); got != tt.wantAllowed {
				t.Errorf("ProviderAllowed(approved) = %v, want %v", got, tt.wantAllowed)
			}
			if ProviderAllowed(ctx, "other") {
				t.Error("classification allowed an unapproved provider")
			}
			classification, scoped := ClassificationFromContext(ctx)
			if !scoped {
				t.Error("explicit classification lost scope identity")
			}
			if classification == "synthetic-untrusted-label" {
				t.Error("untrusted classification retained for telemetry")
			}
		})
	}
}

func TestClassificationFreezesPolicyAndIntersectsScopes(t *testing.T) {
	policy := ClassificationPolicy{ClassificationCustomer: {"approved", "other"}}
	parent := WithProviderAllowlist(context.Background(), []string{"approved"})
	ctx, err := WithClassification(parent, ClassificationCustomer, policy)
	if err != nil {
		t.Fatal(err)
	}
	policy[ClassificationCustomer][0] = "new"
	policy[ClassificationCustomer] = []string{"other", "new"}
	delete(policy, ClassificationCustomer)
	if !ProviderAllowed(ctx, "approved") || ProviderAllowed(ctx, "other") || ProviderAllowed(ctx, "new") {
		t.Fatal("classification policy changed after configuration mutation or widened parent")
	}
	ctx, err = WithClassification(ctx, ClassificationCustomer, ClassificationPolicy{ClassificationCustomer: {"approved", "other"}})
	if err != nil || !ProviderAllowed(ctx, "approved") || ProviderAllowed(ctx, "other") {
		t.Fatalf("nested classification widened eligibility: error = %v", err)
	}
	ctx = WithProviderAllowlist(ctx, []string{"approved", "other"})
	if ProviderAllowed(ctx, "other") {
		t.Fatal("nested provider allowlist widened classification eligibility")
	}
	ctx, err = WithClassification(ctx, ClassificationCustomer, ClassificationPolicy{ClassificationCustomer: {}})
	if err != nil || ProviderAllowed(ctx, "approved") {
		t.Fatalf("empty nested policy failed to narrow eligibility: error = %v", err)
	}
}

func TestClassificationCannotBeReclassifiedOrRepairDeniedScope(t *testing.T) {
	policy := ClassificationPolicy{
		ClassificationConfidential: {"approved"},
		ClassificationPublic:       {"approved", "cloud"},
	}
	parent, err := WithClassification(context.Background(), ClassificationConfidential, policy)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := WithClassification(parent, ClassificationPublic, policy)
	if err == nil {
		t.Fatal("nested reclassification succeeded")
	}
	if classification, scoped := ClassificationFromContext(denied); !scoped || classification != ClassificationConfidential {
		t.Fatal("nested reclassification lost the original classification")
	}
	for _, ctx := range []context.Context{
		denied,
		WithProviderAllowlist(denied, []string{"approved", "cloud"}),
	} {
		ctx, err = WithClassification(ctx, ClassificationConfidential, policy)
		if err == nil || ValidateClassification(ctx) == nil || ProviderAllowed(ctx, "approved") || ProviderAllowed(ctx, "cloud") {
			t.Error("child scope repaired a classification denial")
		}
	}
}

func TestClassificationUnscopedCompatibilityAndMetadata(t *testing.T) {
	ctx := context.Background()
	if classification, scoped := ClassificationFromContext(ctx); scoped || classification != "" {
		t.Error("legacy context was classified")
	}
	if ValidateClassification(ctx) != nil || !ProviderAllowed(ctx, "legacy") {
		t.Error("legacy unscoped behavior changed")
	}
	ctx, err := WithClassification(ctx, ClassificationInternal, ClassificationPolicy{ClassificationInternal: {"approved"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx = inferenceContext(WithInferenceMetadata(ctx, InferenceMetadata{TaskID: "task-test"}))
	if classification, scoped := ClassificationFromContext(ctx); !scoped || classification != ClassificationInternal {
		t.Error("inference metadata wrapping lost classification")
	}
	if ProviderAllowed(ctx, "cloud") {
		t.Error("inference metadata wrapping lost eligibility")
	}
}

func TestClassificationCoversDispatchPaths(t *testing.T) {
	for _, path := range []string{"direct", "fallback", "compare", "intent"} {
		t.Run(path, func(t *testing.T) {
			router := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
			denied := &mockProvider{name: "cloud", models: []string{"cloud-model"}, response: &CompletionResponse{Content: "unexpected"}}
			approved := &mockProvider{name: "approved", models: []string{"approved-model"}, response: &CompletionResponse{Content: "ok"}}
			router.RegisterProvider(denied)
			router.RegisterProvider(approved)
			router.SetFallbackChain("default", []string{"cloud", "approved"})
			ctx, err := WithClassification(context.Background(), ClassificationCustomer, ClassificationPolicy{ClassificationCustomer: {"approved"}})
			if err != nil {
				t.Fatal(err)
			}
			controller := NewController(router, DefaultConfig(), "cloud-model")
			switch path {
			case "direct":
				if _, err := router.Complete(ctx, nil, CompletionOptions{Model: "cloud-model"}); err == nil {
					t.Error("direct dispatch accepted denied provider")
				}
			case "fallback":
				if _, err := router.CompleteWithFallback(ctx, "default", nil, CompletionOptions{}); err != nil {
					t.Fatal(err)
				}
			case "compare":
				if _, err := controller.handleCompare(ctx, map[string]string{"prompt": "synthetic request"}); err != nil {
					t.Fatal(err)
				}
			case "intent":
				if _, err := controller.Handle(ctx, "synthetic request"); err == nil {
					t.Error("intent dispatch accepted denied provider")
				}
			}
			if denied.callCount != 0 {
				t.Error("classification-denied provider was invoked")
			}
			if (path == "fallback" || path == "compare") && approved.callCount != 1 {
				t.Error("classification-approved provider was not invoked")
			}
		})
	}
}

func TestClassificationUnsupportedCannotDispatchAfterIgnoredError(t *testing.T) {
	for _, classification := range []Classification{"", "unknown", ClassificationRestricted, ClassificationOfflineOnly} {
		ctx, err := WithClassification(context.Background(), classification, ClassificationPolicy{classification: {"ollama"}})
		if err == nil {
			t.Fatalf("WithClassification(%q) accepted unsupported classification", classification)
		}
		router := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
		scanner := &classificationCountingScanner{}
		router.WithPromptGuard(promptguard.NewPipeline(promptguard.WithInputScanner(scanner)))
		provider := &mockProvider{name: "ollama", models: []string{"local-model"}, response: &CompletionResponse{}}
		router.RegisterProvider(provider)
		router.SetFallbackChain("default", []string{"ollama"})
		messages := []Message{{Role: "user", Content: "synthetic request"}}
		if _, err := router.Complete(ctx, messages, CompletionOptions{Model: "local-model"}); err == nil {
			t.Errorf("Complete(%q) dispatched after ignored classification error", classification)
		}
		if _, err := router.CompleteWithFallback(ctx, "default", messages, CompletionOptions{}); err == nil {
			t.Errorf("CompleteWithFallback(%q) dispatched after ignored classification error", classification)
		}
		if provider.callCount != 0 {
			t.Errorf("unsupported classification %q made %d provider calls", classification, provider.callCount)
		}
		if scanner.calls != 0 {
			t.Errorf("unsupported classification %q reached prompt scanner %d times", classification, scanner.calls)
		}
	}
}

type classificationCountingScanner struct {
	calls int
}

func (*classificationCountingScanner) Name() string { return "classification-test-scanner" }

func (s *classificationCountingScanner) ScanInput(context.Context, string) promptguard.ScanResult {
	s.calls++
	return promptguard.ScanResult{}
}

func TestClassificationConfigAndTelemetry(t *testing.T) {
	defaults := DefaultConfig()
	if len(defaults.ClassificationPolicy) != 1 || len(defaults.ClassificationPolicy[ClassificationPublic]) == 0 {
		t.Fatal("default configuration must approve only public data")
	}
	var cfg Config
	if err := json.Unmarshal([]byte(`{"classification_policy":{"CUSTOMER":["approved"]}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	ctx, err := WithClassification(context.Background(), ClassificationCustomer, cfg.ClassificationPolicy)
	if err != nil {
		t.Fatal(err)
	}
	var records bytes.Buffer
	router := NewRouter(slog.New(slog.NewJSONHandler(&records, nil)))
	router.RegisterProvider(&mockProvider{name: "approved", models: []string{"test-model"}, response: &CompletionResponse{}})
	if _, err := router.Complete(ctx, nil, CompletionOptions{Model: "test-model"}); err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	if err := json.NewDecoder(&records).Decode(&row); err != nil {
		t.Fatal(err)
	}
	if row["classification"] != "CUSTOMER" {
		t.Errorf("telemetry classification = %v, want CUSTOMER", row["classification"])
	}
}

func TestClassificationDenyAllSkipsFallbackScanners(t *testing.T) {
	router := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	scanner := &classificationCountingScanner{}
	router.WithPromptGuard(promptguard.NewPipeline(promptguard.WithInputScanner(scanner)))
	provider := &mockProvider{name: "cloud", models: []string{"cloud-model"}, response: &CompletionResponse{}}
	router.RegisterProvider(provider)
	router.SetFallbackChain("default", []string{"cloud"})
	ctx, err := WithClassification(context.Background(), ClassificationCustomer, ClassificationPolicy{ClassificationCustomer: {}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := router.CompleteWithFallback(ctx, "default", []Message{{Role: "user", Content: "synthetic sensitive input"}}, CompletionOptions{}); err == nil {
		t.Fatal("deny-all fallback accepted")
	}
	if scanner.calls != 0 || provider.callCount != 0 {
		t.Fatalf("denied scope reached scanner=%d provider=%d", scanner.calls, provider.callCount)
	}
}
