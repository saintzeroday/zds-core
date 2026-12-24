// Command model-test sends the same prompt to multiple model providers and
// prints side-by-side results for comparison.
//
// Usage:
//
//	go run ./cmd/model-test/ -prompt "Classify this IP: 185.220.101.1"
//	go run ./cmd/model-test/ -prompt "Explain SQL injection" -config configs/models.json
//	go run ./cmd/model-test/ -prompt "Hello" -providers anthropic,openai
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/saintzeroday/zds-core/cmd/internal/inferenceaudit"
	"github.com/saintzeroday/zds-core/cmd/internal/inferenceisolation"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func main() { os.Exit(run()) }

func run() int {
	auditPath := flag.String("audit-db", "", "optional existing Core SQLite audit database (omitted: ephemeral)")
	auditTenant := flag.String("tenant", "default", "tenant slug for inference accounting")
	prompt := flag.String("prompt", "", "prompt to send to all providers")
	configPath := flag.String("config", "", "path to models.json config (uses defaults if omitted)")
	var providerFilter *string
	flag.Func("providers", "comma-separated providers to test (omitted: all enabled; empty is rejected)", func(value string) error {
		providerFilter = &value
		return nil
	})
	system := flag.String("system", "You are a helpful assistant.", "system prompt")
	var classification *string
	flag.Func("classification", "trusted classification; RESTRICTED/OFFLINE_ONLY require configured isolated_process runtime", func(value string) error {
		classification = &value
		return nil
	})
	flag.Parse()

	if *prompt == "" {
		fmt.Fprintln(os.Stderr, "usage: model-test -prompt \"your prompt here\"")
		return 1
	}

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

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	router := modelrouter.NewRouter(logger)

	// Register providers that have API keys set.
	ctx := modelrouter.WithInferenceMetadata(context.Background(), modelrouter.InferenceMetadata{
		TaskID: uuid.NewString(), TraceID: uuid.NewString(),
	})
	// Validate explicit selection before any provider or runtime initialization.
	if providerFilter != nil {
		var allowed []string
		for _, value := range strings.Split(*providerFilter, ",") {
			name := strings.TrimSpace(value)
			if _, ok := cfg.Providers[name]; name == "" || !ok {
				fmt.Fprintln(os.Stderr, "invalid provider selection")
				return 1
			}
			allowed = append(allowed, name)
		}
		ctx = modelrouter.WithProviderAllowlist(ctx, allowed)
	}
	ctx, isolated, err := inferenceisolation.Prepare(ctx, cfg, classification)
	if err != nil {
		fmt.Fprintf(os.Stderr, "classification policy: %v\n", err)
		return 1
	}
	if isolated != nil {
		defer isolated.Close()
	}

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
	registered := registerProviders(ctx, router, cfg, isolated)

	if len(registered) == 0 {
		fmt.Fprintln(os.Stderr, "no providers available — set API keys (ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY) or start Ollama")
		return 1
	}

	targets, err := selectTargets(registered, providerFilter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "provider selection: %v\n", err)
		return 1
	}

	messages := []modelrouter.Message{
		{Role: "system", Content: *system},
		{Role: "user", Content: *prompt},
	}

	fmt.Printf("Prompt: %s\n", *prompt)
	fmt.Printf("Providers: %s\n", strings.Join(targets, ", "))
	fmt.Println(strings.Repeat("=", 80))

	// Send to all providers in parallel.
	type result struct {
		name  string
		model string
		resp  *modelrouter.CompletionResponse
		err   error
	}

	var wg sync.WaitGroup
	results := make([]result, len(targets))

	for i, name := range targets {
		wg.Add(1)
		go func(idx int, provName string) {
			defer wg.Done()

			var model string
			for _, r := range registered {
				if r.name == provName {
					model = r.defaultModel
					break
				}
			}

			opts := modelrouter.CompletionOptions{
				Model:     model,
				MaxTokens: 1024,
			}

			// Prevent a comparison from dispatching to a different provider.
			// Ambiguous model mappings fail closed under this narrower policy.
			providerCtx := modelrouter.WithProviderAllowlist(ctx, []string{provName})
			resp, err := router.Complete(providerCtx, messages, opts)
			results[idx] = result{name: provName, model: model, resp: resp, err: err}
		}(i, name)
	}

	wg.Wait()

	// Print results, and preserve failures in the process exit status.
	failed := false
	for _, r := range results {
		fmt.Printf("\n--- %s (%s) ---\n", strings.ToUpper(r.name), r.model)
		if r.err != nil {
			failed = true
			fmt.Printf("ERROR: %v\n", r.err)
			continue
		}
		fmt.Printf("Latency: %s\n", r.resp.Latency.Truncate(time.Millisecond))
		if r.resp.Usage.Reported {
			fmt.Printf("Tokens: %d prompt + %d completion = %d total\n", r.resp.Usage.PromptTokens, r.resp.Usage.CompletionTokens, r.resp.Usage.TotalTokens)
		} else {
			fmt.Println("Tokens: not reported")
		}
		fmt.Printf("Stop: %s\n", r.resp.StopReason)
		fmt.Println()

		content := r.resp.Content
		if len(content) > 2000 {
			content = content[:2000] + "\n... (truncated)"
		}
		fmt.Println(content)
		fmt.Println(strings.Repeat("-", 80))
	}
	outcome := "executed"
	if failed {
		outcome = "failed"
	}
	if err := router.RecordTaskOutcome(ctx, outcome, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		failed = true
	}
	if failed {
		return 1
	}
	return 0
}

type provInfo struct {
	name         string
	defaultModel string
}

// selectTargets validates the complete selection before any prompt is sent.
// Duplicates produce one call; an unavailable name invalidates the whole run.
func selectTargets(registered []provInfo, filter *string) ([]string, error) {
	available := make(map[string]bool, len(registered))
	var names []string
	for _, provider := range registered {
		available[provider.name] = true
		names = append(names, provider.name)
	}
	if filter != nil {
		names = strings.Split(*filter, ",")
	}
	var targets []string
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("provider name must not be empty")
		}
		if !available[name] {
			return nil, fmt.Errorf("provider %q is unknown or unavailable under the current policy and configuration", name)
		}
		if !seen[name] {
			targets = append(targets, name)
			seen[name] = true
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no providers selected")
	}
	return targets, nil
}

func registerProviders(ctx context.Context, router *modelrouter.Router, cfg *modelrouter.Config, isolated ...*modelrouter.IsolatedProcessProvider) []provInfo {
	var registered []provInfo
	if modelrouter.ValidateClassification(ctx) != nil {
		return registered
	}

	if len(isolated) > 0 && isolated[0] != nil {
		provider := isolated[0]
		if !modelrouter.ProviderAllowed(ctx, provider.Name()) {
			return nil
		}
		router.RegisterProvider(provider)
		return []provInfo{{provider.Name(), provider.Models()[0]}}
	}
	if classification, _ := modelrouter.ClassificationFromContext(ctx); classification == modelrouter.ClassificationRestricted || classification == modelrouter.ClassificationOfflineOnly {
		return nil
	}

	if pc, ok := cfg.Providers["anthropic"]; ok && pc.Enabled && modelrouter.ProviderAllowed(ctx, "anthropic") {
		if key := pc.APIKey(); key != "" {
			p := modelrouter.NewAnthropicProvider(key)
			router.RegisterProvider(p)
			registered = append(registered, provInfo{"anthropic", pc.DefaultModel})
		}
	}

	if pc, ok := cfg.Providers["openai"]; ok && pc.Enabled && modelrouter.ProviderAllowed(ctx, "openai") {
		if key := pc.APIKey(); key != "" {
			p := modelrouter.NewOpenAIProvider(key)
			router.RegisterProvider(p)
			registered = append(registered, provInfo{"openai", pc.DefaultModel})
		}
	}

	if pc, ok := cfg.Providers["gemini"]; ok && pc.Enabled && modelrouter.ProviderAllowed(ctx, "gemini") {
		if key := pc.APIKey(); key != "" {
			p, err := modelrouter.NewGeminiProvider(ctx, key)
			if err == nil {
				router.RegisterProvider(p)
				registered = append(registered, provInfo{"gemini", pc.DefaultModel})
			}
		}
	}

	if pc, ok := cfg.Providers["ollama"]; ok && pc.Enabled && modelrouter.ProviderAllowed(ctx, "ollama") {
		p := modelrouter.NewOllamaProvider(pc.BaseURL, nil)
		router.RegisterProvider(p)
		registered = append(registered, provInfo{"ollama", pc.DefaultModel})
	}

	return registered
}
