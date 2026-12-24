package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/saintzeroday/zds-core/appsec"
	"github.com/saintzeroday/zds-core/shadowai"
	"github.com/spf13/cobra"
)

var supplychainAuditCmd = &cobra.Command{
	Use:   "supplychain-audit [dir]",
	Short: "Audit GitHub Actions workflows, package.json hooks, and MCP configs for 2026 supply-chain risks",
	Args:  cobra.MaximumNArgs(1),
	RunE:  runSupplyChainAudit,
}

func init() {
	rootCmd.AddCommand(supplychainAuditCmd)
	supplychainAuditCmd.Flags().Bool("json", false, "output findings as JSON")
}

func runSupplyChainAudit(cmd *cobra.Command, args []string) error {
	targetDir := "."
	if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
		targetDir = args[0]
	}
	asJSON, _ := cmd.Flags().GetBool("json")

	type report struct {
		AppSecFindings []appsec.Finding      `json:"appsec_findings"`
		MCPFindings    []shadowai.MCPFinding `json:"mcp_findings"`
	}
	var rep report

	err := filepath.WalkDir(targetDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(targetDir, path)
		if err != nil {
			rel = path
		}
		norm := filepath.ToSlash(rel)
		base := strings.ToLower(d.Name())

		switch {
		case strings.Contains(norm, ".github/workflows/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
			if data, rerr := os.ReadFile(path); rerr == nil {
				rep.AppSecFindings = append(rep.AppSecFindings, appsec.AuditGitHubWorkflow(norm, data)...)
			}
		case base == "package.json":
			if data, rerr := os.ReadFile(path); rerr == nil {
				rep.AppSecFindings = append(rep.AppSecFindings, appsec.AuditPackageJSON(norm, data)...)
			}
		case base == "mcp.json" || base == "claude_desktop_config.json":
			if data, rerr := os.ReadFile(path); rerr == nil {
				if mf, merr := shadowai.AuditMCPConfig(norm, data); merr == nil {
					rep.MCPFindings = append(rep.MCPFindings, mf...)
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("scanning %s: %w", targetDir, err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	total := len(rep.AppSecFindings) + len(rep.MCPFindings)
	fmt.Printf("Supply-chain & MCP audit (%s): %d finding(s)\n", targetDir, total)
	for _, f := range rep.AppSecFindings {
		fmt.Printf("  [%s] %s (%s:%d) — %s\n", strings.ToUpper(f.Severity), f.RuleID, f.FilePath, f.LineNumber, f.Title)
	}
	for _, f := range rep.MCPFindings {
		fmt.Printf("  [%s] %s (%s / %s) — %s\n", strings.ToUpper(f.Severity), f.RuleID, f.SourcePath, f.ServerName, f.Title)
	}
	return nil
}
