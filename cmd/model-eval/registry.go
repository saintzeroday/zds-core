package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

// Ranking reads local observations and trusted configuration only. It does not
// initialize adapters, read keys, contact endpoints, or modify configuration.
func rankLocalReports(paths []string, configPath, classification string, minReps, minPass int, maxAge time.Duration, out, diagnostics io.Writer) int {
	if len(paths) == 0 || len(paths) > 32 {
		fmt.Fprintln(diagnostics, "ranking requires 1-32 report files")
		return 2
	}
	cfg := modelrouter.DefaultConfig()
	if configPath != "" {
		var err error
		cfg, err = modelrouter.LoadConfig(configPath)
		if err != nil {
			fmt.Fprintln(diagnostics, "cannot load ranking configuration")
			return 2
		}
	}
	ctx, err := modelrouter.WithClassification(context.Background(), modelrouter.Classification(classification), cfg.ClassificationPolicy)
	if err != nil {
		fmt.Fprintln(diagnostics, "ranking classification rejected")
		return 2
	}
	models := map[string][]string{}
	for name, pc := range cfg.Providers {
		if pc.Enabled && pc.DefaultModel != "" && modelrouter.ProviderAllowed(ctx, name) {
			models[name] = []string{pc.DefaultModel}
		}
	}
	var reports []modelrouter.EvaluationEvidence
	for _, path := range paths {
		// Reject directories, links and special files before reading. Selected
		// operator-owned report paths must remain stable during import.
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<10 {
			fmt.Fprintln(diagnostics, "ranking report must be a bounded regular file")
			return 2
		}
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(diagnostics, "cannot open ranking report")
			return 2
		}
		current, statErr := f.Stat()
		if statErr != nil || !os.SameFile(info, current) {
			f.Close()
			fmt.Fprintln(diagnostics, "ranking report changed during import")
			return 2
		}
		report, readErr := modelrouter.ReadEvaluationEvidence(f)
		closeErr := f.Close()
		if readErr != nil || closeErr != nil {
			fmt.Fprintln(diagnostics, "invalid ranking report")
			return 2
		}
		reports = append(reports, report)
	}
	ranking, err := modelrouter.RankEvaluationEvidence(ctx, reports, modelrouter.EvaluationRegistryOptions{EligibleModels: models, MinRepetitions: minReps, MinPassPercent: minPass, MaxAge: maxAge})
	if err != nil {
		fmt.Fprintln(diagnostics, "ranking policy or evidence bounds rejected")
		return 2
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(ranking); err != nil {
		fmt.Fprintln(diagnostics, "cannot write ranking")
		return 2
	}
	if len(ranking.Recommendations) == 0 {
		return 1
	}
	return 0
}
