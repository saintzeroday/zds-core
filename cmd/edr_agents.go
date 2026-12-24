package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/edr/wazuh"
	"github.com/spf13/cobra"
)

var edrAgentsCmd = &cobra.Command{
	Use:   "agents",
	Short: "List Wazuh agents with status, OS, IP, and last keepalive",
	RunE:  runEDRAgents,
}

func init() {
	edrCmd.AddCommand(edrAgentsCmd)
	edrAgentsCmd.Flags().String("url", "", "Wazuh Manager API URL")
	edrAgentsCmd.Flags().String("user", "admin", "Wazuh API user")
	edrAgentsCmd.Flags().String("password", "", "Wazuh API password")
	edrAgentsCmd.Flags().Bool("insecure", false, "skip TLS verification for Wazuh API")
	edrAgentsCmd.Flags().Bool("json", false, "output results as JSON")
	_ = edrAgentsCmd.MarkFlagRequired("url")
	_ = edrAgentsCmd.MarkFlagRequired("password")
}

func runEDRAgents(cmd *cobra.Command, _ []string) error {
	url, _ := cmd.Flags().GetString("url")
	user, _ := cmd.Flags().GetString("user")
	password, _ := cmd.Flags().GetString("password")
	insecure, _ := cmd.Flags().GetBool("insecure")
	asJSON, _ := cmd.Flags().GetBool("json")

	client := wazuh.NewClient(url, user, password, insecure)

	fmt.Fprintf(os.Stderr, "[*] connecting to %s...\n", url)
	if err := client.Authenticate(); err != nil {
		return fmt.Errorf("wazuh authentication failed: %w", err)
	}

	agents, _, err := client.ListAgents(500, 0)
	if err != nil {
		return fmt.Errorf("listing agents: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(agents)
	}

	fmt.Printf("\n%-6s %-20s %-16s %-12s %-25s %s\n",
		"ID", "Name", "IP", "Status", "OS", "Last Keepalive")
	fmt.Println("------ -------------------- ---------------- ------------ ------------------------- --------------------")
	for _, a := range agents {
		osStr := a.OS.Name
		if a.OS.Version != "" {
			osStr += " " + a.OS.Version
		}
		if len(osStr) > 25 {
			osStr = osStr[:22] + "..."
		}
		fmt.Printf("%-6s %-20s %-16s %-12s %-25s %s\n",
			a.ID, truncate(a.Name, 20), truncate(a.IP, 16), a.Status, osStr, a.LastKeepAlive)
	}
	fmt.Printf("\nTotal: %d agents\n", len(agents))

	return nil
}
