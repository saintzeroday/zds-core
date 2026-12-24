package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var edrShieldHealthCmd = &cobra.Command{
	Use:   "health",
	Short: "Show EDR Shield fleet health",
	RunE: func(_ *cobra.Command, _ []string) error {
		db, err := store.Open(dbPath)
		if err != nil {
			return err
		}
		defer db.Close()

		total, critical, unacked, err := db.ShieldAlertCounts(1)
		if err != nil {
			return err
		}

		driverCount, err := db.CountLOLDrivers()
		if err != nil {
			return err
		}

		baselines, err := db.ListAgentBaselines(1)
		if err != nil {
			return err
		}

		fmt.Println("EDR Shield Status")
		fmt.Println("=================")
		fmt.Printf("  Total Alerts:     %d\n", total)
		fmt.Printf("  Critical Alerts:  %d\n", critical)
		fmt.Printf("  Unacknowledged:   %d\n", unacked)
		fmt.Printf("  LOLDrivers:       %d\n", driverCount)
		fmt.Printf("  Agents Baselined: %d\n", len(baselines))

		if len(baselines) > 0 {
			fmt.Println("\nAgent Baselines:")
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "  ASSET\tPROVIDER\tVERSION\tEVENT RATE\tLAST SEEN")
			for _, bl := range baselines {
				fmt.Fprintf(w, "  %s\t%s\t%s\t%.1f/min\t%s\n",
					bl.AssetID, bl.Provider, bl.AgentVersion,
					bl.AvgEventRate, bl.LastSeen.Format("2006-01-02 15:04"))
			}
			w.Flush()
		}

		return nil
	},
}

func init() {
	edrShieldCmd.AddCommand(edrShieldHealthCmd)
}
