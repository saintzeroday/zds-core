package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var patchCreatePolicyCmd = &cobra.Command{
	Use:   "create-policy",
	Short: "Create a patch policy",
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		osFilter, _ := cmd.Flags().GetString("os")
		category, _ := cmd.Flags().GetString("category")
		severity, _ := cmd.Flags().GetString("severity")
		autoApprove, _ := cmd.Flags().GetBool("auto-approve")
		delayDays, _ := cmd.Flags().GetInt("delay-days")
		maintenanceWindow, _ := cmd.Flags().GetString("maintenance-window")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if name == "" {
			fmt.Fprintln(os.Stderr, "error: --name is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		p := &model.PatchPolicy{
			TenantID:          tid,
			Name:              name,
			OSFilter:          osFilter,
			CategoryFilter:    category,
			SeverityFilter:    severity,
			AutoApprove:       autoApprove,
			ApprovalDelayDays: delayDays,
			MaintenanceWindow: maintenanceWindow,
			Enabled:           true,
		}

		id, err := db.InsertPatchPolicy(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating policy: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Created patch policy %q (id=%d)\n", name, id)
	},
}

func init() {
	patchCreatePolicyCmd.Flags().String("name", "", "policy name (required)")
	patchCreatePolicyCmd.Flags().String("os", "all", "OS filter: all, windows, linux, darwin")
	patchCreatePolicyCmd.Flags().String("category", "all", "category filter: all, os, third_party")
	patchCreatePolicyCmd.Flags().String("severity", "all", "severity filter: all, critical, high")
	patchCreatePolicyCmd.Flags().Bool("auto-approve", false, "auto-approve matching patches")
	patchCreatePolicyCmd.Flags().Int("delay-days", 0, "days to wait before auto-approve")
	patchCreatePolicyCmd.Flags().String("maintenance-window", "", "cron expression for maintenance window")
	patchCreatePolicyCmd.Flags().String("tenant", "default", "tenant slug")
	patchCmd.AddCommand(patchCreatePolicyCmd)
}
