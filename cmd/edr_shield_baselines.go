package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var edrShieldBaselinesCmd = &cobra.Command{
	Use:   "baselines",
	Short: "List EDR Shield agent baselines",
	RunE: func(cmd *cobra.Command, _ []string) error {
		db, err := store.Open(dbPath)
		if err != nil {
			return err
		}
		defer db.Close()

		assetID, _ := cmd.Flags().GetString("asset-id")

		if assetID != "" {
			bl, err := db.GetAgentBaseline(1, assetID)
			if err != nil {
				return err
			}
			if bl == nil {
				fmt.Printf("No baseline found for asset %s\n", assetID)
				return nil
			}
			fmt.Printf("Asset:      %s\n", bl.AssetID)
			fmt.Printf("Provider:   %s\n", bl.Provider)
			fmt.Printf("Version:    %s\n", bl.AgentVersion)
			fmt.Printf("Event Rate: %.1f/min\n", bl.AvgEventRate)
			fmt.Printf("Events:     %d\n", bl.EventCount)
			fmt.Printf("Last Seen:  %s\n", bl.LastSeen.Format("2006-01-02 15:04:05"))
			return nil
		}

		baselines, err := db.ListAgentBaselines(1)
		if err != nil {
			return err
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ASSET\tPROVIDER\tVERSION\tEVENT RATE\tEVENTS\tLAST SEEN")
		for _, bl := range baselines {
			fmt.Fprintf(w, "%s\t%s\t%s\t%.1f/min\t%d\t%s\n",
				bl.AssetID, bl.Provider, bl.AgentVersion,
				bl.AvgEventRate, bl.EventCount,
				bl.LastSeen.Format("2006-01-02 15:04"))
		}
		w.Flush()

		fmt.Printf("\nTotal: %d baselines\n", len(baselines))
		return nil
	},
}

func init() {
	edrShieldCmd.AddCommand(edrShieldBaselinesCmd)
	edrShieldBaselinesCmd.Flags().String("asset-id", "", "show baseline for specific asset")
}
