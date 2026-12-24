package cmd

import (
	"fmt"
	"strings"

	"github.com/saintzeroday/zds-core/casemgmt"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var caseCmd = &cobra.Command{
	Use:   "case",
	Short: "Case management — group incidents/findings/evidence into investigations",
}

var caseCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new investigative case",
	RunE: func(cmd *cobra.Command, args []string) error {
		title, _ := cmd.Flags().GetString("title")
		severity, _ := cmd.Flags().GetString("severity")
		category, _ := cmd.Flags().GetString("category")
		priority, _ := cmd.Flags().GetInt("priority")
		assigned, _ := cmd.Flags().GetString("assigned-to")

		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		c := &casemgmt.Case{
			Title:      title,
			Severity:   severity,
			Category:   category,
			Priority:   priority,
			AssignedTo: assigned,
			Status:     "open",
		}
		id, err := db.InsertCase(c)
		if err != nil {
			return fmt.Errorf("creating case: %w", err)
		}
		fmt.Printf("Created case %d: %s\n", id, title)
		return nil
	},
}

var caseListCmd = &cobra.Command{
	Use:   "list",
	Short: "List investigative cases",
	RunE: func(cmd *cobra.Command, args []string) error {
		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		cases, err := db.ListCases(1)
		if err != nil {
			return err
		}
		if len(cases) == 0 {
			fmt.Println("No cases found.")
			return nil
		}
		fmt.Printf("%-4s %-30s %-8s %-14s %-9s %s\n", "ID", "TITLE", "SEVERITY", "STATUS", "PRIORITY", "SLA")
		for _, c := range cases {
			sla := "ok"
			if casemgmt.IsSLABreached(c) {
				sla = "BREACHED"
			}
			fmt.Printf("%-4d %-30s %-8s %-14s %-9d %s\n",
				c.ID, truncate(c.Title, 30), c.Severity, c.Status, c.Priority, sla)
		}
		return nil
	},
}

var caseTransitionCmd = &cobra.Command{
	Use:   "transition",
	Short: "Move a case to a new status (validated against the state machine)",
	RunE: func(cmd *cobra.Command, args []string) error {
		id, _ := cmd.Flags().GetInt64("id")
		to, _ := cmd.Flags().GetString("status")

		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		c, err := db.GetCase(id, 1)
		if err != nil {
			return err
		}
		if c == nil {
			return fmt.Errorf("case %d not found", id)
		}
		if !casemgmt.ValidTransition(c.Status, to) {
			return fmt.Errorf("invalid transition %s -> %s (valid statuses: %s)",
				c.Status, to, strings.Join(casemgmt.ValidStatuses(), ", "))
		}
		if err := db.UpdateCaseStatus(id, 1, to); err != nil {
			return err
		}
		fmt.Printf("Case %d: %s -> %s\n", id, c.Status, to)
		return nil
	},
}

var caseMetricsCmd = &cobra.Command{
	Use:   "metrics",
	Short: "Show aggregate case metrics (volume, resolution time, SLA breaches)",
	RunE: func(cmd *cobra.Command, args []string) error {
		db, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		defer db.Close()

		cases, err := db.ListCases(1)
		if err != nil {
			return err
		}
		m := casemgmt.CalculateMetrics(cases)
		fmt.Printf("Total cases:        %d\n", m.TotalCases)
		fmt.Printf("Open cases:         %d\n", m.OpenCases)
		fmt.Printf("Avg resolution:     %.1f days\n", m.AvgResolutionDays)
		fmt.Printf("SLA breaches:       %d\n", m.SLABreaches)
		fmt.Printf("By status:          %v\n", m.ByStatus)
		fmt.Printf("By severity:        %v\n", m.BySeverity)
		return nil
	},
}

func init() {
	caseCreateCmd.Flags().String("title", "", "case title (required)")
	caseCreateCmd.Flags().String("severity", "medium", "severity: critical, high, medium, low, info")
	caseCreateCmd.Flags().String("category", "", "case category")
	caseCreateCmd.Flags().Int("priority", 3, "priority 1 (highest) - 5 (lowest)")
	caseCreateCmd.Flags().String("assigned-to", "", "analyst the case is assigned to")
	_ = caseCreateCmd.MarkFlagRequired("title")

	caseTransitionCmd.Flags().Int64("id", 0, "case ID (required)")
	caseTransitionCmd.Flags().String("status", "", "new status (required)")
	_ = caseTransitionCmd.MarkFlagRequired("id")
	_ = caseTransitionCmd.MarkFlagRequired("status")

	caseCmd.AddCommand(caseCreateCmd, caseListCmd, caseTransitionCmd, caseMetricsCmd)
	rootCmd.AddCommand(caseCmd)
}
