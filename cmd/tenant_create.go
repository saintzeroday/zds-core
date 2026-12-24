package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var tenantCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new tenant",
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		slug, _ := cmd.Flags().GetString("slug")
		frameworks, _ := cmd.Flags().GetString("frameworks")
		criticalSLA, _ := cmd.Flags().GetInt("critical-sla")
		highSLA, _ := cmd.Flags().GetInt("high-sla")
		mediumSLA, _ := cmd.Flags().GetInt("medium-sla")
		lowSLA, _ := cmd.Flags().GetInt("low-sla")

		if name == "" {
			fmt.Fprintln(os.Stderr, "error: --name is required")
			os.Exit(1)
		}
		if slug == "" {
			fmt.Fprintln(os.Stderr, "error: --slug is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenant := &model.Tenant{
			Name:            name,
			Slug:            slug,
			Frameworks:      frameworks,
			CriticalSLADays: criticalSLA,
			HighSLADays:     highSLA,
			MediumSLADays:   mediumSLA,
			LowSLADays:      lowSLA,
		}

		id, err := db.InsertTenant(tenant)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating tenant: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[+] Tenant created: %s (id=%d, slug=%s)\n", name, id, slug)
		if frameworks != "" {
			fmt.Printf("[+] Frameworks: %s\n", frameworks)
		}
		fmt.Printf("[+] SLA days: critical=%d, high=%d, medium=%d, low=%d\n",
			criticalSLA, highSLA, mediumSLA, lowSLA)
	},
}

func init() {
	tenantCreateCmd.Flags().String("name", "", "tenant name")
	tenantCreateCmd.Flags().String("slug", "", "tenant slug (unique identifier)")
	tenantCreateCmd.Flags().String("frameworks", "", "comma-separated frameworks (e.g. cmmc,nist-171)")
	tenantCreateCmd.Flags().Int("critical-sla", 15, "SLA days for critical findings")
	tenantCreateCmd.Flags().Int("high-sla", 30, "SLA days for high findings")
	tenantCreateCmd.Flags().Int("medium-sla", 90, "SLA days for medium findings")
	tenantCreateCmd.Flags().Int("low-sla", 180, "SLA days for low findings")
	tenantCmd.AddCommand(tenantCreateCmd)
}
