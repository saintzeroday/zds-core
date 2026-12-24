// Command agent-chat provides a conversational interface to the ZDS model
// router. Talk to it like a person, with optional operator routing restrictions.
//
// Usage:
//
//	go run ./cmd/agent-chat/
//	go run ./cmd/agent-chat/ -config configs/models.json
//	go run ./cmd/agent-chat/ -providers ollama
//	go run ./cmd/agent-chat/ -classification PUBLIC -providers ollama
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/saintzeroday/zds-core/cmd/internal/inferenceaudit"
	"github.com/saintzeroday/zds-core/cmd/internal/inferenceisolation"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func main() { os.Exit(run()) }

func run() int {
	auditPath := flag.String("audit-db", "", "optional existing Core SQLite audit database (omitted: ephemeral)")
	auditTenant := flag.String("tenant", "default", "tenant slug for inference accounting")
	configPath := flag.String("config", "", "path to models.json (uses defaults if omitted)")
	var classification *string
	flag.Func("classification", "trusted classification; RESTRICTED/OFFLINE_ONLY require configured isolated_process runtime", func(value string) error {
		classification = &value
		return nil
	})
	var providers []string
	flag.Func("providers", "comma-separated trusted provider allowlist (empty denies all; omitted uses configured providers)", func(value string) error {
		providers = []string{}
		if strings.TrimSpace(value) != "" {
			providers = strings.Split(value, ",")
		}
		return nil
	})
	flag.Parse()

	var cfg *modelrouter.Config
	if *configPath != "" {
		var err error
		cfg, err = modelrouter.LoadConfig(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loading config: %v\n", err)
			return 1
		}
	} else {
		cfg = modelrouter.DefaultConfig()
	}

	// Validate operator policy before reading keys or constructing providers.
	// The same context scopes bootstrap, initial intent parsing, and task work.
	ctx, err := providerContext(context.Background(), cfg, providers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "provider allowlist: %v\n", err)
		return 1
	}
	ctx, isolated, err := inferenceisolation.Prepare(ctx, cfg, classification)
	if err != nil {
		fmt.Fprintf(os.Stderr, "classification policy: %v\n", err)
		return 1
	}
	if isolated != nil {
		defer isolated.Close()
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	router := modelrouter.NewRouter(logger)
	if err := router.SetRateCards(cfg.Rates); err != nil {
		fmt.Fprintln(os.Stderr, "invalid inference rate configuration")
		return 1
	}
	ctx, recorder, closeAudit, err := inferenceaudit.Open(ctx, *auditPath, *auditTenant)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer closeAudit()
	router.SetInferenceRecorder(recorder)

	// Find the first available model to power the controller.
	intentModel := bootstrap(ctx, router, cfg, isolated)
	if intentModel == "" {
		fmt.Fprintln(os.Stderr, "No AI providers available under the current configuration and provider allowlist. For an allowed provider, set its API key:")
		fmt.Fprintln(os.Stderr, "  export ANTHROPIC_API_KEY=sk-...")
		fmt.Fprintln(os.Stderr, "  export OPENAI_API_KEY=sk-...")
		fmt.Fprintln(os.Stderr, "  export GEMINI_API_KEY=...")
		fmt.Fprintln(os.Stderr, "  (or start Ollama: ollama serve)")
		return 1
	}

	controller := modelrouter.NewController(router, cfg, intentModel)

	fmt.Println("ZDS Agent Controller")
	fmt.Printf("Brain: %s\n", intentModel)
	fmt.Printf("Providers: %s\n", strings.Join(router.ProviderNames(), ", "))
	fmt.Println("Talk to me. Type 'quit' to exit.")
	fmt.Println()

	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("> ")
		if !scanner.Scan() {
			break
		}

		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			continue
		}
		if input == "quit" || input == "exit" || input == "q" {
			fmt.Println("Later.")
			break
		}
		if input == "clear" {
			controller.ClearHistory()
			fmt.Println("Context cleared.")
			continue
		}

		response, err := controller.Handle(ctx, input)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			continue
		}

		fmt.Println()
		fmt.Println(response)
		fmt.Println()
	}
	return 0
}

// providerContext distinguishes omitted policy (nil) from explicit deny-all
// policy (an empty list). Unknown names are errors, never a permissive fallback.
func providerContext(ctx context.Context, cfg *modelrouter.Config, names []string) (context.Context, error) {
	if names == nil {
		return ctx, nil
	}
	allowed := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("provider name must not be empty")
		}
		if _, ok := cfg.Providers[name]; !ok {
			return nil, fmt.Errorf("unknown provider %q", name)
		}
		allowed = append(allowed, name)
	}
	return modelrouter.WithProviderAllowlist(ctx, allowed), nil
}

// Omission preserves legacy behavior; an explicitly empty value must fail
// closed. Classification applies to the whole session, including its history.
func classificationContext(ctx context.Context, cfg *modelrouter.Config, requested *string) (context.Context, error) {
	if requested == nil {
		return ctx, modelrouter.ValidateClassification(ctx)
	}
	return modelrouter.WithClassification(ctx, modelrouter.Classification(*requested), cfg.ClassificationPolicy)
}

func bootstrap(ctx context.Context, router *modelrouter.Router, cfg *modelrouter.Config, isolated ...*modelrouter.IsolatedProcessProvider) string {
	if modelrouter.ValidateClassification(ctx) != nil {
		return ""
	}
	if len(isolated) > 0 && isolated[0] != nil {
		provider := isolated[0]
		if !modelrouter.ProviderAllowed(ctx, provider.Name()) {
			return ""
		}
		router.RegisterProvider(provider)
		for name, chain := range cfg.Fallbacks {
			router.SetFallbackChain(name, chain)
		}
		return provider.Models()[0]
	}
	if classification, _ := modelrouter.ClassificationFromContext(ctx); classification == modelrouter.ClassificationRestricted || classification == modelrouter.ClassificationOfflineOnly {
		return ""
	}
	// Try providers in preference order.
	order := []struct {
		name    string
		setup   func(string) modelrouter.Provider
		needKey bool
	}{
		{"anthropic", func(key string) modelrouter.Provider { return modelrouter.NewAnthropicProvider(key) }, true},
		{"openai", func(key string) modelrouter.Provider { return modelrouter.NewOpenAIProvider(key) }, true},
		{"gemini", func(key string) modelrouter.Provider {
			p, err := modelrouter.NewGeminiProvider(ctx, key)
			if err != nil {
				return nil
			}
			return p
		}, true},
		{"ollama", func(_ string) modelrouter.Provider {
			return modelrouter.NewOllamaProvider(cfg.Providers["ollama"].BaseURL, nil)
		}, false},
	}

	var firstModel string
	for _, o := range order {
		if !modelrouter.ProviderAllowed(ctx, o.name) {
			continue
		}
		pc, ok := cfg.Providers[o.name]
		if !ok || !pc.Enabled {
			continue
		}

		if o.needKey {
			key := pc.APIKey()
			if key == "" {
				continue
			}
			p := o.setup(key)
			if p == nil {
				continue
			}
			router.RegisterProvider(p)
		} else {
			p := o.setup("")
			router.RegisterProvider(p)
		}

		if firstModel == "" {
			firstModel = pc.DefaultModel
		}
	}

	// Set up fallback chains from config.
	for name, chain := range cfg.Fallbacks {
		router.SetFallbackChain(name, chain)
	}

	return firstModel
}
