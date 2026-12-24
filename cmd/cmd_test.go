package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestRootCommand verifies root command is configured.
func TestRootCommand(t *testing.T) {
	if rootCmd.Use != "zds-core" {
		t.Errorf("rootCmd.Use = %q, want %q", rootCmd.Use, "zds-core")
	}
	if rootCmd.Short == "" {
		t.Error("rootCmd.Short is empty")
	}
}

// TestDBFlag verifies --db flag is registered.
func TestDBFlag(t *testing.T) {
	f := rootCmd.PersistentFlags().Lookup("db")
	if f == nil {
		t.Fatal("--db flag not found on root command")
	}
	// The default is empty; the path is resolved at run time (flag, env,
	// legacy file, platform default — see datadir.go).
	if f.DefValue != "" {
		t.Errorf("--db default = %q, want empty (resolved at run time)", f.DefValue)
	}
	if rootCmd.PersistentFlags().Lookup("data-dir") == nil {
		t.Error("--data-dir persistent flag not registered")
	}
}

// TestSetVersion verifies version can be set.
func TestSetVersion(t *testing.T) {
	SetVersion("v2.0.0-test")
	if rootCmd.Version != "v2.0.0-test" {
		t.Errorf("Version = %q, want %q", rootCmd.Version, "v2.0.0-test")
	}
}

// TestSubcommandRegistration verifies all expected parent commands exist.
func TestSubcommandRegistration(t *testing.T) {
	parentCommands := []string{
		"internal", "external", "vuln", "eol", "report",
		"ad", "pipeline", "verify", "backup", "schedule",
		"edr", "patch", "serve", "export", "ioc",
		"audit", "attackpath", "incident", "workflow",
		"easm", "itdr", "threatintel", "integration",
	}

	commands := rootCmd.Commands()
	registered := make(map[string]bool)
	for _, cmd := range commands {
		registered[cmd.Name()] = true
	}

	for _, name := range parentCommands {
		t.Run(name, func(t *testing.T) {
			if !registered[name] {
				t.Errorf("subcommand %q not registered on root", name)
			}
		})
	}
}

// TestAuditSubcommands verifies audit subcommand tree.
func TestAuditSubcommands(t *testing.T) {
	testSubcommands(t, "audit", []string{"list", "summary"})
}

// TestAttackpathSubcommands verifies attackpath subcommand tree.
func TestAttackpathSubcommands(t *testing.T) {
	testSubcommands(t, "attackpath", []string{"analyze", "list", "tier0"})
}

// TestIncidentSubcommands verifies incident subcommand tree.
func TestIncidentSubcommands(t *testing.T) {
	testSubcommands(t, "incident", []string{"list", "create", "update", "timeline", "playbooks"})
}

// TestWorkflowSubcommands verifies workflow subcommand tree.
func TestWorkflowSubcommands(t *testing.T) {
	testSubcommands(t, "workflow", []string{"list", "create", "enable", "run", "templates", "executions"})
}

// TestEASMSubcommands verifies easm subcommand tree.
func TestEASMSubcommands(t *testing.T) {
	testSubcommands(t, "easm", []string{"assets", "add", "score", "certs", "subdomains", "stats", "discover"})
}

// TestITDRSubcommands verifies itdr subcommand tree.
func TestITDRSubcommands(t *testing.T) {
	testSubcommands(t, "itdr", []string{"alerts", "acknowledge", "events", "baseline"})
}

// TestThreatintelSubcommands verifies threatintel subcommand tree.
func TestThreatintelSubcommands(t *testing.T) {
	testSubcommands(t, "threatintel", []string{"feeds", "add-feed", "iocs", "match", "enrich", "stats", "extract", "poll"})
}

// TestIntegrationSubcommands verifies integration subcommand tree.
func TestIntegrationSubcommands(t *testing.T) {
	testSubcommands(t, "integration", []string{"list", "add", "test", "delete", "send"})
}

// TestEDRSubcommands verifies edr subcommand tree.
func TestEDRSubcommands(t *testing.T) {
	testSubcommands(t, "edr", []string{"status", "agents", "alerts", "sync"})
}

// TestPatchSubcommands verifies patch subcommand tree.
func TestPatchSubcommands(t *testing.T) {
	testSubcommands(t, "patch", []string{"list", "approve", "deploy", "status", "policies", "create-policy"})
}

// TestReportSubcommands verifies report subcommand tree.
func TestReportSubcommands(t *testing.T) {
	testSubcommands(t, "report", []string{"summary", "assets", "findings", "compliance", "breaches", "pdf"})
}

// TestExportSubcommands verifies export subcommand tree.
func TestExportSubcommands(t *testing.T) {
	testSubcommands(t, "export", []string{"sbom", "csaf", "oscal"})
}

// TestVulnSubcommands verifies vuln subcommand tree.
func TestVulnSubcommands(t *testing.T) {
	testSubcommands(t, "vuln", []string{"sync-kev", "sync-epss", "sync-nvd", "sync-osv", "sync-vulnrichment", "correlate"})
}

// TestScheduleSubcommands verifies schedule subcommand tree.
func TestScheduleSubcommands(t *testing.T) {
	testSubcommands(t, "schedule", []string{"run", "delete", "enable"})
}

// TestBackupSubcommands verifies backup subcommand tree.
func TestBackupSubcommands(t *testing.T) {
	testSubcommands(t, "backup", []string{"create"})
}

// TestCommandHelpText verifies critical commands have help text.
func TestCommandHelpText(t *testing.T) {
	commands := rootCmd.Commands()
	for _, cmd := range commands {
		t.Run(cmd.Name(), func(t *testing.T) {
			if cmd.Short == "" {
				t.Errorf("command %q has empty Short description", cmd.Name())
			}
		})
	}
}

// TestIncidentCreateFlags verifies incident create has required flags.
func TestIncidentCreateFlags(t *testing.T) {
	cmd := findSubcommand(t, "incident", "create")
	if cmd == nil {
		return
	}
	for _, flag := range []string{"title", "severity", "category"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("incident create missing --%s flag", flag)
		}
	}
}

// TestWorkflowCreateFlags verifies workflow create has required flags.
func TestWorkflowCreateFlags(t *testing.T) {
	cmd := findSubcommand(t, "workflow", "create")
	if cmd == nil {
		return
	}
	for _, flag := range []string{"name", "trigger"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("workflow create missing --%s flag", flag)
		}
	}
}

// TestEASMAddFlags verifies easm add has required flags.
func TestEASMAddFlags(t *testing.T) {
	cmd := findSubcommand(t, "easm", "add")
	if cmd == nil {
		return
	}
	for _, flag := range []string{"type", "value"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("easm add missing --%s flag", flag)
		}
	}
}

// TestEASMDiscoverFlags verifies easm discover has required flags.
func TestEASMDiscoverFlags(t *testing.T) {
	cmd := findSubcommand(t, "easm", "discover")
	if cmd == nil {
		return
	}
	for _, flag := range []string{"domain", "tenant", "json"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("easm discover missing --%s flag", flag)
		}
	}
}

// TestServeFlags verifies serve command has port and api-key flags.
func TestServeFlags(t *testing.T) {
	cmd := findCommand(t, "serve")
	if cmd == nil {
		return
	}
	for _, flag := range []string{"port", "api-key"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("serve missing --%s flag", flag)
		}
	}
}

// --- helpers ---

func testSubcommands(t *testing.T, parent string, expected []string) {
	t.Helper()
	var parentCmd *cobra.Command
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == parent {
			parentCmd = cmd
			break
		}
	}
	if parentCmd == nil {
		t.Fatalf("parent command %q not found", parent)
	}

	registered := make(map[string]bool)
	for _, cmd := range parentCmd.Commands() {
		registered[cmd.Name()] = true
	}

	for _, name := range expected {
		if !registered[name] {
			t.Errorf("%s subcommand %q not registered", parent, name)
		}
	}
}

func findCommand(t *testing.T, name string) *cobra.Command {
	t.Helper()
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == name {
			return cmd
		}
	}
	t.Errorf("command %q not found", name)
	return nil
}

func findSubcommand(t *testing.T, parent, sub string) *cobra.Command {
	t.Helper()
	parentCmd := findCommand(t, parent)
	if parentCmd == nil {
		return nil
	}
	for _, cmd := range parentCmd.Commands() {
		if cmd.Name() == sub {
			return cmd
		}
	}
	t.Errorf("%s subcommand %q not found", parent, sub)
	return nil
}

// TestRootUsageContainsAllCommands verifies the root usage string mentions key commands.
func TestRootUsageContainsAllCommands(t *testing.T) {
	usage := rootCmd.UsageString()
	for _, keyword := range []string{"audit", "incident", "workflow", "easm", "itdr", "threatintel", "integration"} {
		if !strings.Contains(usage, keyword) {
			t.Errorf("root usage missing %q", keyword)
		}
	}
}
