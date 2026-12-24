package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var edrShieldEventsCmd = &cobra.Command{
	Use:   "events",
	Short: "List EDR Shield events",
	RunE: func(cmd *cobra.Command, _ []string) error {
		db, err := store.Open(dbPath)
		if err != nil {
			return err
		}
		defer db.Close()

		limit, _ := cmd.Flags().GetInt("limit")
		if limit == 0 {
			limit = 50
		}

		events, err := db.ListShieldEvents(1, limit)
		if err != nil {
			return err
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tCATEGORY\tHOSTNAME\tPROVIDER\tDRIVER\tTIME")
		for _, e := range events {
			driver := e.DriverHash
			if len(driver) > 16 {
				driver = driver[:16]
			}
			if driver == "" {
				driver = "-"
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n",
				e.ID, e.Category, e.Hostname, e.Provider,
				driver, e.Timestamp.Format("2006-01-02 15:04"))
		}
		w.Flush()

		fmt.Printf("\nTotal: %d events\n", len(events))
		return nil
	},
}

func init() {
	edrShieldCmd.AddCommand(edrShieldEventsCmd)
	edrShieldEventsCmd.Flags().Int("limit", 50, "max events to show")
}
