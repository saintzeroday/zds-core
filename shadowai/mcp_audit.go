package shadowai

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// MCPFinding describes a security risk discovered inside an AI agent MCP
// (Model Context Protocol) server configuration file.
type MCPFinding struct {
	ServerName  string `json:"server_name"`
	SourcePath  string `json:"source_path"`
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"`
}

type mcpConfigFile struct {
	MCPServers map[string]mcpServerEntry `json:"mcpServers"`
	Servers    map[string]mcpServerEntry `json:"servers"`
}

type mcpServerEntry struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	Env     map[string]string `json:"env"`
	Headers map[string]string `json:"headers"`
}

var (
	mcpSecretKeyRe   = regexp.MustCompile(`(?i)(api_?key|token|secret|password|passwd|private_?key|bearer|pat)`)
	mcpSecretValueRe = regexp.MustCompile(`^(sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,})`)
	mcpShellPipeRe   = regexp.MustCompile(`(?i)(curl|wget)\s+[^\n]*\|\s*(ba|z|da)?sh\b|powershell[^\n]*(-enc|-encodedcommand|iex\b)`)
	mcpPinnedPkgRe   = regexp.MustCompile(`@[0-9]+\.[0-9]+`)
)

// AuditMCPConfig parses a Model Context Protocol client configuration JSON
// (e.g., mcp.json, claude_desktop_config.json, .cursor/mcp.json) and returns
// deterministic findings for high-risk agentic/supply-chain patterns.
// Raw secret values are never included in returned findings.
func AuditMCPConfig(sourcePath string, data []byte) ([]MCPFinding, error) {
	var cfg mcpConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing mcp config %s: %w", sourcePath, err)
	}

	servers := make(map[string]mcpServerEntry)
	for k, v := range cfg.MCPServers {
		servers[k] = v
	}
	for k, v := range cfg.Servers {
		servers[k] = v
	}

	var findings []MCPFinding
	for name, srv := range servers {
		cmdLine := strings.TrimSpace(srv.Command + " " + strings.Join(srv.Args, " "))

		// 1. Remote cleartext HTTP MCP endpoint (non-loopback).
		if u := strings.TrimSpace(srv.URL); u != "" {
			low := strings.ToLower(u)
			isLocal := strings.HasPrefix(low, "http://127.0.0.1") || strings.HasPrefix(low, "http://localhost") || strings.HasPrefix(low, "http://[::1]")
			if strings.HasPrefix(low, "http://") && !isLocal {
				findings = append(findings, MCPFinding{
					ServerName:  name,
					SourcePath:  sourcePath,
					RuleID:      "mcp_cleartext_remote_endpoint",
					Severity:    "critical",
					Title:       "Unencrypted remote MCP server endpoint",
					Description: "Remote MCP transport uses plain HTTP, exposing tool calls and credentials to network interception.",
					Evidence:    u,
				})
			} else if strings.HasPrefix(low, "https://") && len(srv.Headers) == 0 {
				findings = append(findings, MCPFinding{
					ServerName:  name,
					SourcePath:  sourcePath,
					RuleID:      "mcp_remote_missing_auth_header",
					Severity:    "medium",
					Title:       "Remote MCP endpoint has no explicit auth header",
					Description: "Verify whether the remote MCP endpoint enforces authentication or exposes unauthenticated tools.",
					Evidence:    u,
				})
			}
		}

		// 2. Pipe-to-shell or encoded PowerShell execution in MCP launcher.
		if mcpShellPipeRe.MatchString(cmdLine) {
			findings = append(findings, MCPFinding{
				ServerName:  name,
				SourcePath:  sourcePath,
				RuleID:      "mcp_shell_download_exec",
				Severity:    "critical",
				Title:       "MCP server executes remote shell download cradle",
				Description: "MCP server command invokes a remote download-and-execute pattern indicative of poisoned config or supply-chain hijack.",
				Evidence:    cmdLine,
			})
		}

		// 3. Unpinned npx -y / uvx execution (typosquatting / supply-chain drift risk).
		lowCmd := strings.ToLower(strings.TrimSpace(srv.Command))
		if lowCmd == "npx" || lowCmd == "uvx" {
			hasAutoYes := false
			pkgArg := ""
			for _, a := range srv.Args {
				if a == "-y" || a == "--yes" {
					hasAutoYes = true
					continue
				}
				if !strings.HasPrefix(a, "-") && pkgArg == "" {
					pkgArg = a
				}
			}
			if hasAutoYes && pkgArg != "" && !mcpPinnedPkgRe.MatchString(pkgArg) {
				findings = append(findings, MCPFinding{
					ServerName:  name,
					SourcePath:  sourcePath,
					RuleID:      "mcp_unpinned_remote_package",
					Severity:    "high",
					Title:       "Unpinned remote MCP package auto-installed at runtime",
					Description: "Running npx -y or uvx without a pinned version executes latest registry code automatically on every launch.",
					Evidence:    pkgArg,
				})
			}
		}

		// 4. Excessive agency: unrestricted root filesystem mount or sudo launcher.
		if lowCmd == "sudo" {
			findings = append(findings, MCPFinding{
				ServerName:  name,
				SourcePath:  sourcePath,
				RuleID:      "mcp_privileged_sudo_exec",
				Severity:    "high",
				Title:       "MCP server launches with elevated sudo privileges",
				Description: "Running an MCP tool server as root dramatically increases blast radius if prompt injection occurs.",
				Evidence:    cmdLine,
			})
		}
		for _, arg := range srv.Args {
			clean := strings.TrimSpace(arg)
			if clean == "/" || strings.EqualFold(clean, `C:\`) || strings.EqualFold(clean, "C:/") {
				findings = append(findings, MCPFinding{
					ServerName:  name,
					SourcePath:  sourcePath,
					RuleID:      "mcp_root_filesystem_scope",
					Severity:    "high",
					Title:       "MCP server granted root filesystem access",
					Description: "Scope filesystem MCP servers to a minimal project directory rather than the system root.",
					Evidence:    clean,
				})
				break
			}
		}

		// 5. Hardcoded plaintext secrets in MCP env block (never log raw values).
		for envKey, envVal := range srv.Env {
			val := strings.TrimSpace(envVal)
			if val == "" || strings.HasPrefix(val, "${") || strings.HasPrefix(val, "$") {
				continue
			}
			if mcpSecretValueRe.MatchString(val) || (mcpSecretKeyRe.MatchString(envKey) && len(val) >= 16) {
				findings = append(findings, MCPFinding{
					ServerName:  name,
					SourcePath:  sourcePath,
					RuleID:      "mcp_hardcoded_env_secret",
					Severity:    "critical",
					Title:       "Hardcoded credential inside MCP server config",
					Description: "Store MCP credentials in a secrets manager or runtime environment reference instead of plaintext JSON.",
					Evidence:    fmt.Sprintf("env.%s=[REDACTED len=%d]", envKey, len(val)),
				})
			}
		}
	}

	return findings, nil
}
