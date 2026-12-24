package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var incidentListCmd = &cobra.Command{
	Use:   "list",
	Short: "List incidents",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")
		status, _ := cmd.Flags().GetString("status")
		severity, _ := cmd.Flags().GetString("severity")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		var incidents []store.IncidentRow
		if status != "" {
			incidents, err = db.ListIncidentsByStatus(tid, status)
		} else {
			incidents, err = db.ListIncidents(tid)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing incidents: %v\n", err)
			os.Exit(1)
		}

		// Filter by severity if specified.
		if severity != "" {
			var filtered []store.IncidentRow
			for _, inc := range incidents {
				if inc.Severity == severity {
					filtered = append(filtered, inc)
				}
			}
			incidents = filtered
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(incidents)
			return
		}

		if len(incidents) == 0 {
			fmt.Println("No incidents found.")
			return
		}

		fmt.Printf("%-4s %-30s %-10s %-14s %-18s %-20s\n",
			"ID", "TITLE", "SEVERITY", "STATUS", "CATEGORY", "CREATED")
		fmt.Printf("%-4s %-30s %-10s %-14s %-18s %-20s\n",
			"--", "-----", "--------", "------", "--------", "-------")
		for _, inc := range incidents {
			title := inc.Title
			if len(title) > 30 {
				title = title[:27] + "..."
			}
			fmt.Printf("%-4d %-30s %-10s %-14s %-18s %-20s\n",
				inc.ID, title, inc.Severity, inc.Status, inc.Category,
				inc.CreatedAt.Format("2006-01-02 15:04"))
		}
	},
}

func init() {
	incidentListCmd.Flags().Bool("json", false, "output as JSON")
	incidentListCmd.Flags().String("tenant", "default", "tenant slug")
	incidentListCmd.Flags().String("status", "", "filter by status: open, investigating, containing, eradicating, recovering, resolved, closed")
	incidentListCmd.Flags().String("severity", "", "filter by severity: critical, high, medium, low, info")
	incidentCmd.AddCommand(incidentListCmd)
}
