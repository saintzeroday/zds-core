package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/saintzeroday/zds-core/store"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func TestModelEvalDefaultsToScriptedOffline(t *testing.T) {
	var out, diagnostics bytes.Buffer
	if code := run(nil, &out, &diagnostics); code != 0 {
		t.Fatalf("code=%d %s", code, &diagnostics)
	}
	var report modelrouter.EvaluationReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.ResponseProvenance != "scripted_fixture" || report.Total != 8 || report.Passed != 8 {
		t.Fatalf("wrong report: %+v", report)
	}
}
func TestModelEvalRejectsUnsafeOrAmbiguousSetup(t *testing.T) {
	for _, args := range [][]string{
		{"-provider", "openai"}, {"-config", "must-not-read.json"}, {"-live"}, {"-live", "-provider", "typo"},
		{"-classification", ""}, {"-classification", "OFFLINE_ONLY"}, {"-repeat", "0"}, {"-repeat", "11"}, {"-timeout", "0s"}, {"-timeout", "3m"}, {"unexpected"},
		{"-live", "-provider", "openai", "-classification", "RESTRICTED"},
	} {
		t.Run(args[0]+args[len(args)-1], func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			if code := run(args, &out, &diagnostics); code != 2 || out.Len() != 0 {
				t.Fatalf("accepted setup %v: code=%d output=%s", args, code, &out)
			}
		})
	}
}

func TestModelEvalLiveFixtureFailureAndPolicy(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, `{"error":"synthetic-private-provider-detail"}`)
	}))
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "models.json")
	for _, allowed := range []bool{false, true} {
		approvals := "[]"
		if allowed {
			approvals = `["ollama"]`
		}
		config := fmt.Sprintf(`{"classification_policy":{"PUBLIC":%s},"providers":{"ollama":{"enabled":true,"base_url":%q,"default_model":"synthetic-model"}}}`, approvals, server.URL)
		if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		var out, diagnostics bytes.Buffer
		code := run([]string{"-live", "-provider", "ollama", "-config", configPath}, &out, &diagnostics)
		if !allowed {
			if code != 2 || calls.Load() != 0 {
				t.Fatal("denied scope sent data")
			}
			continue
		}
		if code != 1 || calls.Load() != 8 {
			t.Fatalf("provider errors not reflected: code=%d calls=%d", code, calls.Load())
		}
		var report modelrouter.EvaluationReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.Errors != 8 || report.ResponseProvenance != "provider_response" {
			t.Fatalf("failure provenance lost: %+v", report)
		}
		if strings.Contains(out.String()+diagnostics.String(), "synthetic-private-provider-detail") {
			t.Fatal("provider body leaked")
		}
	}
}

func TestModelEvalPersistsValidatedTasksInCoreSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	var out, diagnostics bytes.Buffer
	if code := run([]string{"-audit-db", path}, &out, &diagnostics); code != 0 {
		t.Fatalf("code=%d diagnostics=%s", code, &diagnostics)
	}
	var report modelrouter.EvaluationReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, result := range report.Results {
		summary, err := db.InferenceTaskSummary(context.Background(), 1, result.TaskID)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Outcome != "validated_pass" || summary.StartedCalls != 1 || summary.FinishedCalls != 1 || summary.UnfinishedCalls != 0 || summary.KnownUsageCalls != 0 {
			t.Fatalf("wrong persisted summary: %+v", summary)
		}
	}
	out.Reset()
	diagnostics.Reset()
	if code := run([]string{"-audit-db", path, "-tenant", "missing"}, &out, &diagnostics); code != 2 || out.Len() != 0 {
		t.Fatal("missing tenant did not stop evaluation")
	}
}
