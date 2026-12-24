package modelrouter

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const cliFixture = `{"type":"result","subtype":"success","is_error":false,"num_turns":2,"structured_output":{"ok":true},"permission_denials":[],"modelUsage":{"primary":{"inputTokens":10,"outputTokens":8,"cacheReadInputTokens":3,"cacheCreationInputTokens":2,"thinkingTokens":2},"helper":{"inputTokens":2,"outputTokens":1,"cacheReadInputTokens":0,"cacheCreationInputTokens":0,"thinkingTokens":0}}}`

func TestClaudeCLIParseResult(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		bad       bool
	}{
		{"success", cliFixture, false},
		{"provider error", strings.Replace(cliFixture, `"is_error":false`, `"is_error":true`, 1), true},
		{"unfinished", strings.Replace(cliFixture, `"subtype":"success"`, `"subtype":"error_max_turns"`, 1), true},
		{"negative usage", strings.Replace(cliFixture, `"inputTokens":10`, `"inputTokens":-1`, 1), true},
		{"missing usage", strings.Replace(cliFixture, `"inputTokens":10,`, ``, 1), true},
		{"missing result", strings.Replace(cliFixture, `"structured_output":{"ok":true}`, `"structured_output":null`, 1), true},
		{"denied tool", strings.Replace(cliFixture, `"permission_denials":[]`, `"permission_denials":[{}]`, 1), true},
		{"trailing document", cliFixture + `{}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := parseClaudeCLI([]byte(tc.raw), "fixture", 100)
			if (err != nil) != tc.bad {
				t.Fatal(err)
			}
			if err == nil && (r.Usage.PromptTokens != 17 || r.Usage.CompletionTokens != 9 || r.Usage.TotalTokens != 26 || *r.Usage.ReasoningTokens != 2) {
				t.Fatal(r.Usage)
			}
		})
	}
	if _, err := parseClaudeCLI([]byte(cliFixture), "fixture", 8); err == nil {
		t.Fatal("output budget ignored")
	}
}
func cliContext(t *testing.T) context.Context {
	t.Helper()
	ctx, err := WithClassification(context.Background(), ClassificationPublic, ClassificationPolicy{ClassificationPublic: {"claude-cli"}})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}
func cliRequest() ([]Message, CompletionOptions) {
	return []Message{{Role: "system", Content: "trusted fixture system"}, {Role: "user", Content: "synthetic input"}}, CompletionOptions{Model: "fixture", MaxTokens: 100, JSONSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["ok"],"properties":{"ok":{"type":"boolean"}}}`)}
}
func TestClaudeCLIDeniedBeforeProcess(t *testing.T) {
	p, _ := NewClaudeCLIProvider("/must-not-execute", "fixture")
	m, o := cliRequest()
	if _, err := p.Complete(context.Background(), m, o); err == nil {
		t.Fatal("missing classification accepted")
	}
	ctx, _ := WithClassification(context.Background(), ClassificationPublic, ClassificationPolicy{ClassificationPublic: {}})
	if _, err := p.Complete(ctx, m, o); err == nil {
		t.Fatal("empty allowlist accepted")
	}
	ctx, _ = WithClassification(context.Background(), ClassificationInternal, ClassificationPolicy{ClassificationInternal: {"claude-cli"}})
	if _, err := p.Complete(ctx, m, o); err == nil {
		t.Fatal("nonpublic accepted")
	}
	o.Tools = []Tool{{Name: "shell"}}
	if _, err := p.Complete(cliContext(t), m, o); err == nil {
		t.Fatal("tools accepted")
	}
	if _, err := NewClaudeCLIProvider("relative", "fixture"); err == nil {
		t.Fatal("relative executable accepted")
	}
}
func TestClaudeCLIProcess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux process adapter")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"success", "overflow", "failure", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			wrapper := filepath.Join(t.TempDir(), "claude")
			content := "#!/bin/sh\nexec '" + strings.ReplaceAll(binary, "'", "'\\''") + "' -test.run=^TestClaudeCLIHelper$ -- " + mode + " \"$@\"\n"
			if err := os.WriteFile(wrapper, []byte(content), 0700); err != nil {
				t.Fatal(err)
			}
			p, _ := NewClaudeCLIProvider(wrapper, "fixture")
			m, o := cliRequest()
			t.Setenv("ANTHROPIC_BASE_URL", "https://must-not-inherit.invalid")
			ctx := cliContext(t)
			cancel := func() {}
			if mode == "cancel" {
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
			}
			defer cancel()
			r, err := p.Complete(ctx, m, o)
			if mode == "success" {
				if err != nil || r.Content != `{"ok":true}` {
					t.Fatal(r, err)
				}
			} else if err == nil {
				t.Fatal("failure accepted")
			} else if strings.Contains(err.Error(), "SENSITIVE") {
				t.Fatal("diagnostic leaked")
			}
		})
	}
}
func TestClaudeCLIHelper(t *testing.T) {
	sep := -1
	for i, a := range os.Args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		return
	}
	mode := os.Args[sep+1]
	args := os.Args[sep+2:]
	value := func(key string) string {
		for i, a := range args {
			if a == key && i+1 < len(args) {
				return args[i+1]
			}
		}
		return "MISSING"
	}
	if value("--tools") != "" || value("--setting-sources") != "" || value("--mcp-config") != `{"mcpServers":{}}` || value("--max-turns") != "2" || value("--permission-mode") != "dontAsk" || os.Getenv("ANTHROPIC_BASE_URL") != "" {
		os.Exit(10)
	}
	if b, e := os.ReadFile(value("--system-prompt-file")); e != nil || string(b) != "trusted fixture system" {
		os.Exit(11)
	}
	switch mode {
	case "cancel":
		time.Sleep(time.Minute)
	case "overflow":
		_, _ = os.Stdout.WriteString(strings.Repeat("x", 600<<10))
	case "failure":
		_, _ = os.Stderr.WriteString("SENSITIVE")
		os.Exit(12)
	default:
		_, _ = os.Stdout.WriteString(cliFixture)
	}
	os.Exit(0)
}
