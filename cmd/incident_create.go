package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/incident"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var incidentCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new incident",
	Run: func(cmd *cobra.Command, args []string) {
		tenantSlug, _ := cmd.Flags().GetString("tenant")
		title, _ := cmd.Flags().GetString("title")
		severity, _ := cmd.Flags().GetString("severity")
		category, _ := cmd.Flags().GetString("category")
		description, _ := cmd.Flags().GetString("description")

		if title == "" {
			fmt.Fprintln(os.Stderr, "error: --title is required")
			os.Exit(1)
		}
		if severity == "" {
			fmt.Fprintln(os.Stderr, "error: --severity is required")
			os.Exit(1)
		}
		if category == "" {
			fmt.Fprintln(os.Stderr, "error: --category is required")
			os.Exit(1)
		}

		if !incident.ValidCategory(category) {
			fmt.Fprintf(os.Stderr, "error: invalid category %q\n", category)
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		id, err := db.InsertIncident(tid, title, description, severity, category)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating incident: %v\n", err)
			os.Exit(1)
		}

		// Record creation in timeline.
		if _, err := db.InsertTimelineEntry(id, "cli", "created", fmt.Sprintf("incident created: %s", title)); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to create timeline entry: %v\n", err)
		}

		fmt.Printf("Created incident %d: %s\n", id, title)
	},
}

func init() {
	incidentCreateCmd.Flags().String("tenant", "default", "tenant slug")
	incidentCreateCmd.Flags().String("title", "", "incident title (required)")
	incidentCreateCmd.Flags().String("severity", "", "severity: critical, high, medium, low, info (required)")
	incidentCreateCmd.Flags().String("category", "", "category: malware, ransomware, data_breach, insider_threat, ddos, unauthorized_access, phishing, other (required)")
	incidentCreateCmd.Flags().String("description", "", "incident description")
	incidentCmd.AddCommand(incidentCreateCmd)
}
