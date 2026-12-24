package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var reportBreachesCmd = &cobra.Command{
	Use:   "breaches",
	Short: "List findings that have exceeded their SLA window",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)

		breaches, err := db.ListSLABreaches(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing sla breaches: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(breaches)
			return
		}

		if len(breaches) == 0 {
			fmt.Println("[+] No SLA breaches found")
			return
		}

		fmt.Printf("[+] %d SLA breaches\n\n", len(breaches))
		fmt.Printf("  %-8s %-8s %-35s %6s %6s %8s\n",
			"ID", "SEV", "TITLE", "OPEN", "SLA", "OVERDUE")
		fmt.Printf("  %-8s %-8s %-35s %6s %6s %8s\n",
			"--", "---", "-----", "----", "---", "-------")
		for _, b := range breaches {
			title := b.Title
			if len(title) > 35 {
				title = title[:32] + "..."
			}
			fmt.Printf("  %-8d %-8s %-35s %6d %6d %8d\n",
				b.FindingID, b.Severity, title, b.DaysOpen, b.SLADays, b.OverdueBy)
		}
	},
}

func init() {
	reportBreachesCmd.Flags().Bool("json", false, "output as JSON")
	reportBreachesCmd.Flags().String("tenant", "default", "tenant slug")
	reportCmd.AddCommand(reportBreachesCmd)
}
