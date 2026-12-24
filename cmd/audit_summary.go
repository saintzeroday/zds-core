package cmd

import (
	"fmt"
	"sort"

	"github.com/saintzeroday/zds-core/auditlog"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var auditSummaryCmd = &cobra.Command{
	Use:   "summary",
	Short: "Show aggregate audit event statistics",
	RunE:  runAuditSummary,
}

func init() {
	auditCmd.AddCommand(auditSummaryCmd)
	auditSummaryCmd.Flags().String("tenant", "default", "tenant slug")
}

func runAuditSummary(cmd *cobra.Command, _ []string) error {
	tenantSlug, _ := cmd.Flags().GetString("tenant")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	tenant, err := db.GetTenantBySlug(tenantSlug)
	if err != nil {
		return fmt.Errorf("tenant %q not found: %w", tenantSlug, err)
	}

	logger := auditlog.NewLogger(db)
	summary, err := logger.Summary(tenant.ID)
	if err != nil {
		return fmt.Errorf("getting audit summary: %w", err)
	}

	fmt.Println("\n=== Audit Log Summary ===")
	fmt.Printf("  Total Events:   %d\n", summary.TotalEvents)
	fmt.Printf("  Unique Users:   %d\n", summary.UniqueUsers)
	fmt.Printf("  Failed Events:  %d\n", summary.FailedEvents)

	if len(summary.ByAction) > 0 {
		fmt.Println("\n  Events by Action:")

		// sort actions for consistent output
		actions := make([]string, 0, len(summary.ByAction))
		for a := range summary.ByAction {
			actions = append(actions, a)
		}
		sort.Strings(actions)

		for _, a := range actions {
			fmt.Printf("    %-30s %d\n", a, summary.ByAction[a])
		}
	}

	fmt.Println()
	return nil
}
