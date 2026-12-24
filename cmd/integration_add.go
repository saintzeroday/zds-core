package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var integrationAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add an integration",
	Long: `Add an external integration (Jira, Slack).

Examples:
  zds-core integration add --name "Jira SEC" --provider jira --config url=https://jira.example.com --config project=SEC --config token=xxx
  zds-core integration add --name "Slack Alerts" --provider slack --config webhook_url=https://hooks.slack.com/...`,
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		provider, _ := cmd.Flags().GetString("provider")
		configPairs, _ := cmd.Flags().GetStringArray("config")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if name == "" {
			fmt.Fprintln(os.Stderr, "error: --name is required")
			os.Exit(1)
		}
		if provider == "" {
			fmt.Fprintln(os.Stderr, "error: --provider is required (jira, slack)")
			os.Exit(1)
		}

		config := make(map[string]string)
		for _, pair := range configPairs {
			parts := strings.SplitN(pair, "=", 2)
			if len(parts) != 2 {
				fmt.Fprintf(os.Stderr, "error: invalid config pair %q (expected KEY=VALUE)\n", pair)
				os.Exit(1)
			}
			config[parts[0]] = parts[1]
		}

		configJSON, err := json.Marshal(config)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error marshaling config: %v\n", err)
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		id, err := db.InsertIntegration(tid, name, provider, string(configJSON))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error adding integration: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Added %s integration %q (id=%d)\n", provider, name, id)
	},
}

func init() {
	integrationAddCmd.Flags().String("name", "", "integration name (required)")
	integrationAddCmd.Flags().String("provider", "", "provider type: jira, slack (required)")
	integrationAddCmd.Flags().StringArray("config", nil, "config key=value pairs (repeatable)")
	integrationAddCmd.Flags().String("tenant", "default", "tenant slug")
	integrationCmd.AddCommand(integrationAddCmd)
}
