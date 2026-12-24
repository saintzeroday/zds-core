package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSelectTargets(t *testing.T) {
	registered := []provInfo{{"ollama", "llama3"}, {"openai", "gpt-4o"}}
	for _, tt := range []struct {
		name      string
		filter    string
		omitted   bool
		want      []string
		wantError bool
	}{
		{name: "omitted selects registered order", omitted: true, want: []string{"ollama", "openai"}},
		{name: "explicit order and whitespace", filter: " openai, ollama ", want: []string{"openai", "ollama"}},
		{name: "duplicates call once", filter: "ollama,ollama", want: []string{"ollama"}},
		{name: "unknown invalidates entire selection", filter: "ollama,typo", wantError: true},
		{name: "explicit empty", wantError: true},
		{name: "blank entry", filter: "ollama, ", wantError: true},
		{name: "trailing separator", filter: "ollama,", wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			filter := &tt.filter
			if tt.omitted {
				filter = nil
			}
			got, err := selectTargets(registered, filter)
			if (err != nil) != tt.wantError {
				t.Fatalf("selectTargets() error = %v, want error %v", err, tt.wantError)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("selectTargets() = %v, want %v", got, tt.want)
			}
		})
	}
	if got, err := selectTargets(nil, nil); err == nil || len(got) != 0 {
		t.Fatalf("no registered providers = %v, %v; want error", got, err)
	}
}

// Run the real CLI entry point in a child test process so os.Exit is observable.
func TestModelTestCLIProcess(t *testing.T) {
	if os.Getenv("ZDS_MODEL_TEST_CLI_CHILD") != "1" {
		return
	}
	separator := slices.Index(os.Args, "--")
	if separator < 0 {
		t.Fatal("missing child argument separator")
	}
	os.Args = append([]string{"model-test"}, os.Args[separator+1:]...)
	flag.CommandLine = flag.NewFlagSet("model-test", flag.ExitOnError)
	main()
}

func TestModelTestCLIExitStatus(t *testing.T) {
	for _, tt := range []struct {
		name      string
		selection string
		status    int
		wantCalls int32
		wantError bool
	}{
		{name: "duplicate selection calls once", selection: "ollama,ollama", status: http.StatusOK, wantCalls: 1},
		{name: "provider failure exits nonzero", selection: "ollama", status: http.StatusServiceUnavailable, wantCalls: 1, wantError: true},
		{name: "unknown selection sends nothing", selection: "ollama,missing", status: http.StatusOK, wantError: true},
		{name: "empty selection sends nothing", status: http.StatusOK, wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/api/chat" || r.Method != http.MethodPost {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				if tt.status != http.StatusOK {
					fmt.Fprint(w, `{"error":"synthetic-provider-private-error"}`)
					return
				}
				fmt.Fprint(w, `{"model":"llama3","message":{"role":"assistant","content":"synthetic-response"},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":2}`)
			}))
			defer srv.Close()
			configPath := filepath.Join(t.TempDir(), "models.json")
			config := fmt.Sprintf(`{"providers":{"ollama":{"enabled":true,"base_url":%q,"default_model":"llama3"}}}`, srv.URL)
			if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestModelTestCLIProcess$", "--", "-config", configPath, "-prompt", "synthetic-prompt", "-providers", tt.selection)
			cmd.Env = append(os.Environ(), "ZDS_MODEL_TEST_CLI_CHILD=1")
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("CLI timed out: %s", output)
			}
			if (err != nil) != tt.wantError {
				t.Fatalf("CLI error = %v, want error %v; output: %s", err, tt.wantError, output)
			}
			if got := calls.Load(); got != tt.wantCalls {
				t.Errorf("HTTP calls = %d, want %d", got, tt.wantCalls)
			}
			if strings.Contains(string(output), "synthetic-provider-private-error") {
				t.Error("provider error body leaked to command output")
			}
			if !tt.wantError && !strings.Contains(string(output), "synthetic-response") {
				t.Errorf("successful response missing: %s", output)
			}
		})
	}
}
