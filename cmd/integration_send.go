package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/saintzeroday/zds-core/integration"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var integrationSendCmd = &cobra.Command{
	Use:   "send",
	Short: "Send a test alert or ticket via an integration",
	Run: func(cmd *cobra.Command, args []string) {
		id, _ := cmd.Flags().GetInt64("id")
		title, _ := cmd.Flags().GetString("title")
		severity, _ := cmd.Flags().GetString("severity")
		details, _ := cmd.Flags().GetString("details")

		if id == 0 {
			fmt.Fprintln(os.Stderr, "error: --id is required")
			os.Exit(1)
		}
		if title == "" {
			fmt.Fprintln(os.Stderr, "error: --title is required")
			os.Exit(1)
		}
		if severity == "" {
			severity = "medium"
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

		fmt.Fprintf(os.Stderr, "[*] sending via %s (%s)...\n", intg.Name, intg.Provider)

		var result *integration.SyncResult
		switch intg.Provider {
		case integration.ProviderJira:
			client := integration.NewJiraClient()
			result, err = client.CreateTicket(intg, title, details, severity)
		case integration.ProviderSlack:
			client := integration.NewSlackClient()
			msg := integration.AlertMessage{
				Title:    title,
				Severity: severity,
				Details:  details,
			}
			result, err = client.SendAlert(intg, msg)
		case integration.ProviderWebhook:
			client := integration.NewWebhookClient()
			msg := integration.AlertMessage{
				Title:    title,
				Severity: severity,
				Details:  details,
			}
			result, err = client.SendAlert(intg, msg)
		default:
			fmt.Fprintf(os.Stderr, "error: unsupported provider %q\n", intg.Provider)
			os.Exit(1)
		}

		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] send failed: %v\n", err)
			db.SetIntegrationLastSync(id, time.Now(), err.Error())
			os.Exit(1)
		}

		// Record sync result.
		errMsg := ""
		if result.Error != "" {
			errMsg = result.Error
		}
		db.InsertSyncResult(id, result.Action, result.ExternalID, result.Success, errMsg)
		db.SetIntegrationLastSync(id, time.Now(), errMsg)

		if result.Success {
			fmt.Printf("[+] sent successfully")
			if result.ExternalID != "" {
				fmt.Printf(" (external ID: %s)", result.ExternalID)
			}
			fmt.Println()
		} else {
			fmt.Fprintf(os.Stderr, "[!] send returned failure: %s\n", result.Error)
			os.Exit(1)
		}
	},
}

func init() {
	integrationSendCmd.Flags().Int64("id", 0, "integration ID (required)")
	integrationSendCmd.Flags().String("title", "", "alert/ticket title (required)")
	integrationSendCmd.Flags().String("severity", "medium", "severity: critical, high, medium, low")
	integrationSendCmd.Flags().String("details", "", "alert/ticket details")
	integrationCmd.AddCommand(integrationSendCmd)
}
