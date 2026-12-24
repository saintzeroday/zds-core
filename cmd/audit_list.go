package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var auditListCmd = &cobra.Command{
	Use:   "list",
	Short: "List recent audit events",
	RunE:  runAuditList,
}

func init() {
	auditCmd.AddCommand(auditListCmd)
	auditListCmd.Flags().String("user", "", "filter by user ID")
	auditListCmd.Flags().String("action", "", "filter by action type")
	auditListCmd.Flags().Int("limit", 50, "max events to display")
	auditListCmd.Flags().String("tenant", "default", "tenant slug")
}

func runAuditList(cmd *cobra.Command, _ []string) error {
	user, _ := cmd.Flags().GetString("user")
	action, _ := cmd.Flags().GetString("action")
	limit, _ := cmd.Flags().GetInt("limit")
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

	var events []store.AuditEventRow

	switch {
	case user != "":
		events, err = db.ListAuditEventsByUser(tenant.ID, user, limit)
	case action != "":
		events, err = db.ListAuditEventsByAction(tenant.ID, action, limit)
	default:
		events, err = db.ListAuditEvents(tenant.ID, limit)
	}
	if err != nil {
		return fmt.Errorf("listing audit events: %w", err)
	}

	if len(events) == 0 {
		fmt.Fprintln(os.Stderr, "no audit events found")
		return nil
	}

	fmt.Printf("%-5s  %-20s  %-15s  %-25s  %-7s  %s\n",
		"ID", "TIMESTAMP", "USER", "ACTION", "SUCCESS", "DETAIL")
	fmt.Println("-----  --------------------  ---------------  -------------------------  -------  ------")

	for _, e := range events {
		success := "yes"
		if !e.Success {
			success = "FAIL"
		}
		detail := e.Detail
		if len(detail) > 60 {
			detail = detail[:57] + "..."
		}
		fmt.Printf("%-5d  %-20s  %-15s  %-25s  %-7s  %s\n",
			e.ID,
			e.Timestamp.Format("2006-01-02 15:04:05"),
			truncStr(e.Username, 15),
			truncStr(e.Action, 25),
			success,
			detail,
		)
	}

	fmt.Printf("\n%d event(s)\n", len(events))
	return nil
}

func truncStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
