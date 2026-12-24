package modelrouter

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const codexFixture = "{\"type\":\"thread.started\"}\n{\"type\":\"turn.started\"}\n{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"{\\\"ok\\\":true}\"}}\n{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":10,\"cached_input_tokens\":2,\"output_tokens\":5,\"reasoning_output_tokens\":1}}\n"

func TestCodexCLIRequiresCompletedTurnAndNoTools(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		bad       bool
	}{
		{"complete", codexFixture, false},
		{"message is not completion", strings.Split(codexFixture, `{"type":"turn.completed"`)[0], true},
		{"turn failed", strings.Replace(codexFixture, `"turn.completed"`, `"turn.failed"`, 1), true},
		{"tool execution", strings.Replace(codexFixture, `"agent_message"`, `"command_execution"`, 1), true},
		{"missing usage", strings.Replace(codexFixture, `"input_tokens":10,`, ``, 1), true},
		{"invalid cached subset", strings.Replace(codexFixture, `"cached_input_tokens":2`, `"cached_input_tokens":20`, 1), true},
		{"data after completion", codexFixture + `{"type":"turn.failed"}`, true},
		{"duplicate turn", strings.Replace(codexFixture, `{"type":"turn.started"}`, "{\"type\":\"turn.started\"}\n{\"type\":\"turn.started\"}", 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := parseCodexCLI([]byte(tc.raw), "fixture", 100)
			if (err != nil) != tc.bad {
				t.Fatal(err)
			}
			if err == nil && (r.Usage.TotalTokens != 15 || r.Content != `{"ok":true}`) {
				t.Fatal(r)
			}
		})
	}
}
func TestCodexCLIDeniedBeforeProcess(t *testing.T) {
	p, _ := NewCodexCLIProvider("/must-not-execute", "fixture")
	m, o := cliRequest()
	if _, err := p.Complete(context.Background(), m, o); err == nil {
		t.Fatal("unclassified request accepted")
	}
	if _, err := p.Complete(cliContext(t), m, o); err == nil {
		t.Fatal("another provider's approval accepted")
	}
}
func TestCodexCLIProcessControls(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux process adapter")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "codex")
	content := "#!/bin/sh\nexec '" + strings.ReplaceAll(binary, "'", "'\\''") + "' -test.run=^TestCodexCLIHelper$ -- \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(content), 0700); err != nil {
		t.Fatal(err)
	}
	p, _ := NewCodexCLIProvider(wrapper, "fixture")
	m, o := cliRequest()
	ctx, _ := WithClassification(context.Background(), ClassificationPublic, ClassificationPolicy{ClassificationPublic: {"codex-cli"}})
	t.Setenv("OPENAI_BASE_URL", "https://must-not-inherit.invalid")
	r, err := p.Complete(ctx, m, o)
	if err != nil || r.Content != `{"ok":true}` {
		t.Fatal(r, err)
	}
}
func TestCodexCLIHelper(t *testing.T) {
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
	args := os.Args[sep+1:]
	joined := strings.Join(args, "\n")
	for _, s := range []string{"--ignore-user-config", "--ignore-rules", "--ephemeral", "--sandbox\nread-only", "approval_policy=\"never\"", "web_search=\"disabled\"", "--disable\nshell_tool", "--disable\nhooks", "--disable\nmulti_agent", "--disable\nplugins"} {
		if !strings.Contains(joined, s) {
			os.Exit(10)
		}
	}
	if os.Getenv("OPENAI_BASE_URL") != "" {
		os.Exit(11)
	}
	_, _ = os.Stdout.WriteString(codexFixture)
	os.Exit(0)
}

func TestCodexCLIOnlyAcceptsKnownPreTurnNotice(t *testing.T) {
	notice, _ := json.Marshal(map[string]any{"type": "item.completed", "item": map[string]string{"type": "error", "message": codexDisabledCodeModeNotice}})
	raw := strings.Replace(codexFixture, "{\"type\":\"turn.started\"}", string(notice)+"\n{\"type\":\"turn.started\"}", 1)
	if _, err := parseCodexCLI([]byte(raw), "fixture", 100); err != nil {
		t.Fatal(err)
	}
	raw = strings.Replace(raw, codexDisabledCodeModeNotice, "authentication failed", 1)
	if _, err := parseCodexCLI([]byte(raw), "fixture", 100); err == nil {
		t.Fatal("unknown startup error accepted")
	}
	raw = strings.Replace(codexFixture, "{\"type\":\"turn.started\"}", "{\"type\":\"turn.started\"}\n"+string(notice), 1)
	if _, err := parseCodexCLI([]byte(raw), "fixture", 100); err == nil {
		t.Fatal("mid-turn error accepted")
	}
}
