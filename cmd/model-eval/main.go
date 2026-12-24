// Command model-eval runs bounded synthetic Core tasks through the policy router.
// The default scripted provider tests the harness; only -live invokes a model.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/cmd/internal/inferenceaudit"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, diagnostics io.Writer) int {
	flags := flag.NewFlagSet("model-eval", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	rank := flags.Bool("rank", false, "rank trusted local reports for the exact Core suite; no provider calls")
	var reportPaths []string
	flags.Func("report", "local model-eval report for -rank (repeatable, maximum 32)", func(path string) error {
		if path == "" || len(reportPaths) >= 32 {
			return fmt.Errorf("invalid report selection")
		}
		reportPaths = append(reportPaths, path)
		return nil
	})
	minReps := flags.Int("min-repetitions", 2, "minimum complete repetitions for ranking (1-10)")
	minPass := flags.Int("min-pass-percent", 100, "minimum measured pass percentage for ranking (1-100)")
	maxAge := flags.Duration("max-evidence-age", 30*24*time.Hour, "maximum age of ranking evidence (1h-2160h)")
	auditPath := flags.String("audit-db", "", "optional Core SQLite audit database")
	auditTenant := flags.String("tenant", "default", "inference audit tenant slug")
	live := flags.Bool("live", false, "invoke a real provider; default is a scripted harness check")
	providerName := flags.String("provider", "", "one live provider: anthropic, openai, gemini, ollama")
	model := flags.String("model", "", "model served by the selected provider (default: configured model)")
	configPath := flags.String("config", "", "trusted model configuration for live mode")
	classification := flags.String("classification", "PUBLIC", "trusted request classification; fixtures contain synthetic public data")
	repetitions := flags.Int("repeat", 1, "repetitions per task (1-10, sequential)")
	timeout := flags.Duration("timeout", 30*time.Second, "timeout per task (positive, at most 2m)")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(diagnostics, "unexpected positional arguments")
		return 2
	}
	if *repetitions < 1 || *repetitions > 10 || *timeout <= 0 || *timeout > 2*time.Minute {
		fmt.Fprintln(diagnostics, "invalid repeat or timeout bound")
		return 2
	}
	if *rank {
		if *live || *providerName != "" || *model != "" || *auditPath != "" {
			fmt.Fprintln(diagnostics, "ranking cannot be combined with inference or audit options")
			return 2
		}
		return rankLocalReports(reportPaths, *configPath, *classification, *minReps, *minPass, *maxAge, out, diagnostics)
	}
	if len(reportPaths) != 0 {
		fmt.Fprintln(diagnostics, "report files require explicit -rank")
		return 2
	}
	ctx := context.Background()
	var provider modelrouter.Provider
	var rates []modelrouter.RateCard
	var err error
	if !*live {
		if *providerName != "" || *configPath != "" {
			fmt.Fprintln(diagnostics, "provider/config require explicit -live")
			return 2
		}
		provider = modelrouter.NewSyntheticEvaluationProvider()
		if *model == "" {
			*model = "scripted-v1"
		}
		ctx, err = modelrouter.WithClassification(ctx, modelrouter.Classification(*classification), modelrouter.ClassificationPolicy{modelrouter.ClassificationPublic: {"synthetic"}})
	} else {
		switch *providerName {
		case "anthropic", "openai", "gemini", "ollama":
		default:
			fmt.Fprintln(diagnostics, "live mode requires one supported -provider")
			return 2
		}
		cfg := modelrouter.DefaultConfig()
		if *configPath != "" {
			cfg, err = modelrouter.LoadConfig(*configPath)
			if err != nil {
				fmt.Fprintln(diagnostics, "cannot load model configuration")
				return 2
			}
		}
		rates = cfg.Rates
		ctx, err = modelrouter.WithClassification(ctx, modelrouter.Classification(*classification), cfg.ClassificationPolicy)
		if err == nil && !modelrouter.ProviderAllowed(ctx, *providerName) {
			err = fmt.Errorf("provider denied by classification policy")
		}
		if err == nil {
			pc, ok := cfg.Providers[*providerName]
			if !ok || !pc.Enabled {
				fmt.Fprintln(diagnostics, "selected provider is not enabled")
				return 2
			}
			if *model == "" {
				*model = pc.DefaultModel
			}
			provider, err = newEvaluationProvider(ctx, *providerName, pc, *model)
		}
	}
	if err != nil {
		fmt.Fprintln(diagnostics, "evaluation policy or provider configuration rejected")
		return 2
	}
	ctx, recorder, closeAudit, err := inferenceaudit.Open(ctx, *auditPath, *auditTenant)
	if err != nil {
		fmt.Fprintln(diagnostics, "inference audit configuration rejected")
		return 2
	}
	defer closeAudit()
	report, err := modelrouter.RunEvaluation(ctx, provider, modelrouter.EvaluationOptions{Model: *model, Repetitions: *repetitions, CaseTimeout: *timeout, Recorder: recorder, RateCards: rates})
	if err != nil {
		fmt.Fprintln(diagnostics, "evaluation setup rejected")
		return 2
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintln(diagnostics, "cannot write evaluation report")
		return 2
	}
	if report.Failed+report.Errors+report.NotRun > 0 {
		return 1
	}
	return 0
}

func newEvaluationProvider(ctx context.Context, name string, pc modelrouter.ProviderConfig, model string) (modelrouter.Provider, error) {
	// Policy checks precede this function, including all environment key reads.
	if name == "ollama" {
		if model == "" {
			return nil, fmt.Errorf("model required")
		}
		return modelrouter.NewOllamaProvider(pc.BaseURL, []string{model}), nil
	}
	key := pc.APIKey()
	if key == "" {
		return nil, fmt.Errorf("selected provider credential unavailable")
	}
	switch name {
	case "anthropic":
		return modelrouter.NewAnthropicProvider(key), nil
	case "openai":
		return modelrouter.NewOpenAIProvider(key), nil
	case "gemini":
		return modelrouter.NewGeminiProvider(ctx, key)
	default:
		return nil, fmt.Errorf("unsupported provider")
	}
}
