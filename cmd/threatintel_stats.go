package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var threatintelStatsCmd = &cobra.Command{
	Use:   "stats",
	Short: "IOC database statistics",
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

		total, active, byType, err := db.ThreatIOCStats(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting stats: %v\n", err)
			os.Exit(1)
		}

		stats := map[string]interface{}{
			"total":   total,
			"active":  active,
			"by_type": byType,
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(stats)
			return
		}

		fmt.Printf("IOC Database Statistics\n")
		fmt.Printf("  Total IOCs:  %d\n", total)
		fmt.Printf("  Active IOCs: %d\n", active)
		fmt.Printf("  By type:\n")
		for t, c := range byType {
			fmt.Printf("    %-15s %d\n", t, c)
		}
	},
}

func init() {
	threatintelStatsCmd.Flags().Bool("json", false, "output as JSON")
	threatintelStatsCmd.Flags().String("tenant", "default", "tenant slug")
	threatintelCmd.AddCommand(threatintelStatsCmd)
}
