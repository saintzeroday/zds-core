package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var integrationListCmd = &cobra.Command{
	Use:   "list",
	Short: "List configured integrations",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		integrations, err := db.ListIntegrations(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing integrations: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(integrations)
			return
		}

		if len(integrations) == 0 {
			fmt.Println("No integrations configured.")
			return
		}

		fmt.Printf("%-4s %-25s %-10s %-8s %-20s %-30s\n",
			"ID", "NAME", "PROVIDER", "ENABLED", "LAST SYNC", "LAST ERROR")
		fmt.Printf("%-4s %-25s %-10s %-8s %-20s %-30s\n",
			"--", "----", "--------", "-------", "---------", "----------")
		for _, intg := range integrations {
			name := intg.Name
			if len(name) > 25 {
				name = name[:22] + "..."
			}
			enabled := "no"
			if intg.Enabled {
				enabled = "yes"
			}
			lastSync := "never"
			if intg.LastSyncAt != nil {
				lastSync = intg.LastSyncAt.Format("2006-01-02 15:04")
			}
			lastErr := intg.LastError
			if len(lastErr) > 30 {
				lastErr = lastErr[:27] + "..."
			}
			fmt.Printf("%-4d %-25s %-10s %-8s %-20s %-30s\n",
				intg.ID, name, intg.Provider, enabled, lastSync, lastErr)
		}
	},
}

func init() {
	integrationListCmd.Flags().Bool("json", false, "output as JSON")
	integrationListCmd.Flags().String("tenant", "default", "tenant slug")
	integrationCmd.AddCommand(integrationListCmd)
}
