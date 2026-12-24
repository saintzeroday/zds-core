package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func TestBootstrapOllamaConfiguredEndpoint(t *testing.T) {
	var requests atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/custom/api/chat" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		io.WriteString(w, `{"model":"llama3","message":{"role":"assistant","content":"synthetic configured endpoint"},"done":true}`)
	}))
	defer endpoint.Close()
	cfg := modelrouter.DefaultConfig()
	pc := cfg.Providers["ollama"]
	pc.BaseURL = endpoint.URL + "/custom/"
	cfg.Providers["ollama"] = pc
	ctx, err := providerContext(context.Background(), cfg, []string{"ollama"})
	if err != nil {
		t.Fatal(err)
	}
	router := modelrouter.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
	model := bootstrap(ctx, router, cfg)
	response, err := router.Complete(ctx, []modelrouter.Message{{Role: "user", Content: "synthetic fixture"}}, modelrouter.CompletionOptions{Model: model})
	if err != nil || response == nil {
		t.Fatalf("configured completion = %+v, %v", response, err)
	}
	if requests.Load() != 1 || response.Content != "synthetic configured endpoint" {
		t.Errorf("configured endpoint requests=%d, response=%+v", requests.Load(), response)
	}
}

func TestProviderContext(t *testing.T) {
	for _, tt := range []struct {
		name       string
		providers  []string
		wantOllama bool
		wantOpenAI bool
		wantError  bool
	}{
		{name: "omitted retains configuration", wantOllama: true, wantOpenAI: true},
		{name: "explicit empty denies all", providers: []string{}},
		{name: "local only", providers: []string{"ollama"}, wantOllama: true},
		{name: "multiple with whitespace", providers: []string{" ollama ", "openai"}, wantOllama: true, wantOpenAI: true},
		{name: "unknown rejects entire policy", providers: []string{"ollama", "typo"}, wantError: true},
		{name: "empty entry rejected", providers: []string{"ollama", " "}, wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, err := providerContext(context.Background(), modelrouter.DefaultConfig(), tt.providers)
			if (err != nil) != tt.wantError {
				t.Fatalf("providerContext(%v) error = %v, want error %v", tt.providers, err, tt.wantError)
			}
			if tt.wantError {
				if ctx != nil {
					t.Error("providerContext(invalid) returned a usable context")
				}
				return
			}
			for provider, want := range map[string]bool{"ollama": tt.wantOllama, "openai": tt.wantOpenAI} {
				if got := modelrouter.ProviderAllowed(ctx, provider); got != want {
					t.Errorf("ProviderAllowed(%s) = %v, want %v", provider, got, want)
				}
			}
		})
	}
}

func TestProviderContextPreservesParentRestriction(t *testing.T) {
	parent := modelrouter.WithProviderAllowlist(context.Background(), []string{"ollama"})
	for _, names := range [][]string{nil, {"ollama", "openai"}} {
		ctx, err := providerContext(parent, modelrouter.DefaultConfig(), names)
		if err != nil {
			t.Fatalf("providerContext(%v) error = %v, want nil", names, err)
		}
		if modelrouter.ProviderAllowed(ctx, "openai") {
			t.Errorf("providerContext(%v) widened parent policy", names)
		}
	}
}

func TestBootstrapProviderPolicy(t *testing.T) {
	for _, tt := range []struct {
		name          string
		providers     []string
		key           string
		disableOllama bool
		wantModel     string
	}{
		{name: "denied clouds with keys are not registered", providers: []string{"ollama"}, key: "synthetic-test-key", wantModel: "llama3"},
		{name: "explicit empty denies even configured keys", providers: []string{}, key: "synthetic-test-key"},
		{name: "omitted policy preserves keyless local bootstrap", wantModel: "llama3"},
		{name: "allowlist does not enable disabled provider", providers: []string{"ollama"}, key: "synthetic-test-key", disableOllama: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Every configured key lookup uses this isolated synthetic variable.
			// Cloud constructors are denied, and Ollama construction does no I/O.
			t.Setenv("ZDS_AGENT_CHAT_TEST_KEY", tt.key)
			cfg := modelrouter.DefaultConfig()
			for name, pc := range cfg.Providers {
				pc.APIKeyEnv = "ZDS_AGENT_CHAT_TEST_KEY"
				if name == "ollama" && tt.disableOllama {
					pc.Enabled = false
				}
				cfg.Providers[name] = pc
			}
			ctx, err := providerContext(context.Background(), cfg, tt.providers)
			if err != nil {
				t.Fatalf("providerContext(%v) error = %v, want nil", tt.providers, err)
			}
			router := modelrouter.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
			if got := bootstrap(ctx, router, cfg); got != tt.wantModel {
				t.Errorf("bootstrap() = %q, want %q", got, tt.wantModel)
			}
			names := router.ProviderNames()
			if tt.wantModel == "" {
				if len(names) != 0 {
					t.Errorf("ProviderNames() = %v, want empty", names)
				}
			} else if len(names) != 1 || names[0] != "ollama" {
				t.Errorf("ProviderNames() = %v, want [ollama]", names)
			}
		})
	}
}

func TestClassificationContext(t *testing.T) {
	public, empty, unknown := "PUBLIC", "", "unknown"
	internal, customer, restricted, offline := "INTERNAL", "CUSTOMER", "RESTRICTED", "OFFLINE_ONLY"
	for _, tt := range []struct {
		name      string
		requested *string
		policy    modelrouter.ClassificationPolicy
		wantError bool
		wantScope bool
	}{
		{name: "omitted is legacy"},
		{name: "public default", requested: &public, wantScope: true},
		{name: "explicit empty rejected", requested: &empty, wantError: true},
		{name: "unknown rejected", requested: &unknown, wantError: true},
		{name: "internal needs approval", requested: &internal, wantError: true},
		{name: "customer explicit approval", requested: &customer, policy: modelrouter.ClassificationPolicy{modelrouter.ClassificationCustomer: {"ollama"}}, wantScope: true},
		{name: "restricted rejected", requested: &restricted, wantError: true},
		{name: "offline rejected", requested: &offline, wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := modelrouter.DefaultConfig()
			if tt.policy != nil {
				cfg.ClassificationPolicy = tt.policy
			}
			parent := modelrouter.WithProviderAllowlist(context.Background(), []string{"ollama"})
			ctx, err := classificationContext(parent, cfg, tt.requested)
			if (err != nil) != tt.wantError {
				t.Fatalf("classificationContext() error = %v, want error %v", err, tt.wantError)
			}
			if modelrouter.ProviderAllowed(ctx, "openai") {
				t.Error("classification widened explicit provider allowlist")
			}
			if tt.wantError {
				if modelrouter.ProviderAllowed(ctx, "ollama") {
					t.Error("classification error returned permissive context")
				}
				return
			}
			if _, scoped := modelrouter.ClassificationFromContext(ctx); scoped != tt.wantScope {
				t.Errorf("classification scoped = %v, want %v", scoped, tt.wantScope)
			}
			if !modelrouter.ProviderAllowed(ctx, "ollama") {
				t.Error("eligible provider denied")
			}
		})
	}
}

func TestBootstrapClassificationBeforeProviderConstruction(t *testing.T) {
	t.Setenv("ZDS_AGENT_CHAT_CLASSIFICATION_TEST_KEY", "synthetic-key")
	for _, requested := range []string{"CUSTOMER", "RESTRICTED", "OFFLINE_ONLY", ""} {
		cfg := modelrouter.DefaultConfig()
		for name, pc := range cfg.Providers {
			pc.APIKeyEnv = "ZDS_AGENT_CHAT_CLASSIFICATION_TEST_KEY"
			cfg.Providers[name] = pc
		}
		cfg.ClassificationPolicy[modelrouter.ClassificationCustomer] = []string{"ollama"}
		ctx, err := classificationContext(context.Background(), cfg, &requested)
		if requested == "CUSTOMER" && err != nil {
			t.Fatal(err)
		}
		router := modelrouter.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)))
		model := bootstrap(ctx, router, cfg)
		names := router.ProviderNames()
		if requested == "CUSTOMER" {
			if model != "llama3" || len(names) != 1 || names[0] != "ollama" {
				t.Errorf("approved classification bootstrap = %q, %v; want llama3, [ollama]", model, names)
			}
		} else if err == nil || model != "" || len(names) != 0 {
			t.Errorf("invalid classification %q constructed providers: %v", requested, names)
		}
	}
}
