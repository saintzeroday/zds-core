//go:build linux

package modelrouter

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

func runCodexCLI(ctx context.Context, p *CodexCLIProvider, messages []Message, opts CompletionOptions) ([]byte, error) {
	dir, err := os.MkdirTemp("", "zds-codex-request-")
	if err != nil {
		return nil, fmt.Errorf("codex cli workspace unavailable")
	}
	defer os.RemoveAll(dir)
	system, schema := filepath.Join(dir, "system.txt"), filepath.Join(dir, "schema.json")
	if os.WriteFile(system, []byte(messages[0].Content), 0600) != nil || os.WriteFile(schema, opts.JSONSchema, 0600) != nil {
		return nil, fmt.Errorf("codex cli inputs unavailable")
	}
	args := []string{"exec", "--ignore-user-config", "--ignore-rules", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only", "--json", "--color", "never", "--model", p.model, "--output-schema", schema, "--config", "approval_policy=\"never\"", "--config", "model_instructions_file=" + strconv.Quote(system), "--config", "project_doc_max_bytes=0", "--config", "web_search=\"disabled\"", "--config", "mcp_servers={}", "--config", "cli_auth_credentials_store=\"auto\"", "--config", "history.persistence=\"none\"", "--config", "log_dir=" + strconv.Quote(dir), "--config", "sqlite_home=" + strconv.Quote(dir), "--config", "features.skip_host_skill_discovery=true", "--config", "suppress_unstable_features_warning=true"}
	for _, feature := range []string{"shell_tool", "unified_exec", "shell_snapshot", "apps", "plugins", "hooks", "multi_agent", "multi_agent_v2", "code_mode", "code_mode_host", "browser_use", "browser_use_external", "browser_use_full_cdp_access", "computer_use", "image_generation", "view_image", "skill_search", "workspace_dependencies", "memories", "in_app_local_automation", "tool_suggest", "goals", "sleep_tool", "auth_elicitation", "unbounded_connection_retries"} {
		args = append(args, "--disable", feature)
	}
	args = append(args, "-")
	// Keyring access is delegated to Codex. No tokens or alternate API endpoints
	// are copied into the request, candidate runtime, logs or parent process.
	env := []string{}
	for _, key := range []string{"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "CODEX_HOME"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	return runTextCLI(ctx, p.executable, args, messages[1].Content, dir, env)
}
