package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/edr/wazuh"
	"github.com/spf13/cobra"
)

var edrAlertsCmd = &cobra.Command{
	Use:   "alerts",
	Short: "List recent alerts from Wazuh",
	RunE:  runEDRAlerts,
}

func init() {
	edrCmd.AddCommand(edrAlertsCmd)
	edrAlertsCmd.Flags().String("url", "", "Wazuh Manager API URL")
	edrAlertsCmd.Flags().String("user", "admin", "Wazuh API user")
	edrAlertsCmd.Flags().String("password", "", "Wazuh API password")
	edrAlertsCmd.Flags().Bool("insecure", false, "skip TLS verification for Wazuh API")
	edrAlertsCmd.Flags().Int("limit", 50, "max alerts to return")
	edrAlertsCmd.Flags().Bool("json", false, "output results as JSON")
	_ = edrAlertsCmd.MarkFlagRequired("url")
	_ = edrAlertsCmd.MarkFlagRequired("password")
}

func runEDRAlerts(cmd *cobra.Command, _ []string) error {
	url, _ := cmd.Flags().GetString("url")
	user, _ := cmd.Flags().GetString("user")
	password, _ := cmd.Flags().GetString("password")
	insecure, _ := cmd.Flags().GetBool("insecure")
	limit, _ := cmd.Flags().GetInt("limit")
	asJSON, _ := cmd.Flags().GetBool("json")

	client := wazuh.NewClient(url, user, password, insecure)

	fmt.Fprintf(os.Stderr, "[*] connecting to %s...\n", url)
	if err := client.Authenticate(); err != nil {
		return fmt.Errorf("wazuh authentication failed: %w", err)
	}

	alerts, _, err := client.ListAlerts(limit, 0)
	if err != nil {
		return fmt.Errorf("fetching alerts: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(alerts)
	}

	fmt.Printf("\n%-5s %-8s %-20s %-20s %s\n",
		"Level", "Rule", "Agent", "Timestamp", "Description")
	fmt.Println("----- -------- -------------------- -------------------- ----------------------------------------")
	for _, a := range alerts {
		desc := a.Rule.Description
		if len(desc) > 40 {
			desc = desc[:37] + "..."
		}
		fmt.Printf("%-5d %-8s %-20s %-20s %s\n",
			a.Rule.Level, a.Rule.ID, truncate(a.Agent.Name, 20), a.Timestamp, desc)
	}
	fmt.Printf("\nTotal: %d alerts\n", len(alerts))

	return nil
}
