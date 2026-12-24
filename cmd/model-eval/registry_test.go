package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func TestRankingCLIRejectsScriptedAndNeverDispatches(t *testing.T) {
	var output, diagnostics bytes.Buffer
	if code := run([]string{"-repeat", "2"}, &output, &diagnostics); code != 0 {
		t.Fatalf("fixture: %d %s", code, &diagnostics)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, output.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	diagnostics.Reset()
	if code := run([]string{"-rank", "-report", path}, &output, &diagnostics); code != 1 {
		t.Fatalf("scripted ranked: %d %s", code, &diagnostics)
	}
	var ranking modelrouter.EvaluationRanking
	if err := json.Unmarshal(output.Bytes(), &ranking); err != nil {
		t.Fatal(err)
	}
	if len(ranking.Recommendations) != 0 || len(ranking.Excluded) != 1 || ranking.Excluded[0].Reason != "not_model_evidence" {
		t.Fatalf("wrong exclusion: %+v", ranking)
	}
	for _, args := range [][]string{{"-rank"}, {"-report", path}, {"-rank", "-report", path, "-live"}, {"-rank", "-report", path, "-classification", "OFFLINE_ONLY"}, {"-rank", "-report", path, "-min-pass-percent", "0"}, {"-rank", "-report", path, "-audit-db", "must-not-create.db"}, {"-rank", "-report", filepath.Dir(path)}} {
		output.Reset()
		diagnostics.Reset()
		if code := run(args, &output, &diagnostics); code != 2 || output.Len() != 0 {
			t.Fatalf("bad flags accepted: %v %d %s", args, code, &output)
		}
	}
}

func TestRankingCLIUsesOnlyConfiguredModelInventory(t *testing.T) {
	// Deliberately relabel synthetic harness output as validator input. This
	// tests import mechanics; it is not published or treated as model evidence.
	var output, diagnostics bytes.Buffer
	if code := run([]string{"-repeat", "2"}, &output, &diagnostics); code != 0 {
		t.Fatal(code)
	}
	var report modelrouter.EvaluationReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	report.Provider, report.Model, report.ResponseProvenance = "ollama", "fixture-model", "provider_response"
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	config := filepath.Join(dir, "models.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	// An invalid URL and an unset credential variable demonstrate that ranking
	// needs no adapter initialization, authentication, or live availability.
	if err := os.WriteFile(config, []byte(`{"providers":{"ollama":{"enabled":true,"default_model":"fixture-model","base_url":":invalid:","api_key_env":"NO_REGISTRY_CREDENTIAL"}},"classification_policy":{"PUBLIC":["ollama"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	diagnostics.Reset()
	if code := run([]string{"-rank", "-report", path, "-config", config}, &output, &diagnostics); code != 0 {
		t.Fatalf("local selection failed: %d %s", code, &diagnostics)
	}
	var ranking modelrouter.EvaluationRanking
	if err := json.Unmarshal(output.Bytes(), &ranking); err != nil {
		t.Fatal(err)
	}
	if len(ranking.Recommendations) != 1 || ranking.Recommendations[0].Model != "fixture-model" {
		t.Fatalf("wrong model: %+v", ranking)
	}
	output.Reset()
	diagnostics.Reset()
	if code := run([]string{"-rank", "-report", path}, &output, &diagnostics); code != 1 {
		t.Fatal("nonconfigured model eligible")
	}
}
