//go:build linux

package modelrouter

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func runClaudeCLI(ctx context.Context, p *ClaudeCLIProvider, messages []Message, opts CompletionOptions) ([]byte, error) {
	dir, err := os.MkdirTemp("", "zds-claude-request-")
	if err != nil {
		return nil, fmt.Errorf("claude cli workspace unavailable")
	}
	defer os.RemoveAll(dir)
	system := filepath.Join(dir, "system.txt")
	if err = os.WriteFile(system, []byte(messages[0].Content), 0600); err != nil {
		return nil, fmt.Errorf("claude cli system input unavailable")
	}
	args := []string{"--print", "--safe-mode", "--tools", "", "--disallowedTools", "mcp__*", "--disable-slash-commands", "--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`, "--setting-sources", "", "--settings", `{"disableAllHooks":true}`, "--no-session-persistence", "--no-chrome", "--permission-mode", "dontAsk", "--permission-prompts", "none", "--max-turns", "2", "--max-budget-usd", "2", "--model", p.model, "--output-format", "json", "--json-schema", string(opts.JSONSchema), "--system-prompt-file", system}
	return runTextCLI(ctx, p.executable, args, messages[1].Content, dir, []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "CLAUDE_CODE_MAX_OUTPUT_TOKENS=" + strconv.Itoa(opts.MaxTokens)})
}

func runTextCLI(ctx context.Context, executable string, args []string, input, dir string, extraEnv []string) ([]byte, error) {
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(callCtx, executable, args...)
	// No caller-selected endpoints, proxy helpers, plugins or shell startup files.
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("cli login home unavailable")
	}
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=C"}
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(input)
	out := &isolatedOutput{limit: 512 << 10, cancel: cancel}
	diagnostic := &isolatedOutput{limit: 16 << 10, cancel: cancel, discard: true}
	cmd.Stdout = out
	cmd.Stderr = diagnostic
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if out.overflow || diagnostic.overflow {
		return nil, fmt.Errorf("model cli output exceeded budget")
	}
	if err != nil {
		return nil, fmt.Errorf("model cli invocation failed")
	}
	return out.data.Bytes(), nil
}
