package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/integration"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var integrationTestCmd = &cobra.Command{
	Use:   "test",
	Short: "Test connection to an integration",
	Run: func(cmd *cobra.Command, args []string) {
		id, _ := cmd.Flags().GetInt64("id")

		if id == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		row, err := db.GetIntegration(id, 1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting integration: %v\n", err)
			os.Exit(1)
		}
		if row == nil {
			fmt.Fprintf(os.Stderr, "error: integration %d not found\n", id)
			os.Exit(1)
		}

		intg := rowToIntegration(row)

		fmt.Fprintf(os.Stderr, "[*] testing connection to %s (%s)...\n", intg.Name, intg.Provider)

		switch intg.Provider {
		case integration.ProviderJira:
			client := integration.NewJiraClient()
			if err := client.TestConnection(intg); err != nil {
				fmt.Fprintf(os.Stderr, "[!] connection test failed: %v\n", err)
				os.Exit(1)
			}
		case integration.ProviderSlack:
			client := integration.NewSlackClient()
			if err := client.TestConnection(intg); err != nil {
				fmt.Fprintf(os.Stderr, "[!] connection test failed: %v\n", err)
				os.Exit(1)
			}
		case integration.ProviderWebhook:
			client := integration.NewWebhookClient()
			if err := client.TestConnection(intg); err != nil {
				fmt.Fprintf(os.Stderr, "[!] connection test failed: %v\n", err)
				os.Exit(1)
			}
		default:
			fmt.Fprintf(os.Stderr, "error: unsupported provider %q\n", intg.Provider)
			os.Exit(1)
		}

		fmt.Printf("[+] connection test successful for %q\n", intg.Name)
	},
}

func rowToIntegration(row *store.IntegrationRow) *integration.Integration {
	config := make(map[string]string)
	json.Unmarshal([]byte(row.Config), &config)
	return &integration.Integration{
		ID:         row.ID,
		TenantID:   row.TenantID,
		Name:       row.Name,
		Provider:   row.Provider,
		Enabled:    row.Enabled,
		Config:     config,
		LastSyncAt: row.LastSyncAt,
		LastError:  row.LastError,
		CreatedAt:  row.CreatedAt,
	}
}

func init() {
	integrationTestCmd.Flags().Int64("id", 0, "integration ID (required)")
	integrationCmd.AddCommand(integrationTestCmd)
}
