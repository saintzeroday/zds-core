package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var iocListCmd = &cobra.Command{
	Use:   "list",
	Short: "List stored IOCs with optional filters",
	Run: func(cmd *cobra.Command, args []string) {
		iocType, _ := cmd.Flags().GetString("type")
		source, _ := cmd.Flags().GetString("source")
		query, _ := cmd.Flags().GetString("search")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		var iocs []model.IOC
		switch {
		case query != "":
			iocs, err = db.SearchIOCs(query)
		case iocType != "":
			iocs, err = db.ListIOCsByType(iocType)
		case source != "":
			iocs, err = db.ListIOCsBySource(source)
		default:
			iocs, err = db.SearchIOCs("")
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing iocs: %v\n", err)
			os.Exit(1)
		}

		if len(iocs) == 0 {
			fmt.Println("[+] No IOCs found")
			return
		}

		fmt.Printf("[+] Found %d IOCs\n\n", len(iocs))
		fmt.Printf("%-6s %-8s %-50s %-15s %-10s %s\n",
			"ID", "TYPE", "VALUE", "SOURCE", "SEVERITY", "LAST SEEN")
		fmt.Println("------ -------- -------------------------------------------------- --------------- ---------- -------------------")
		for _, ioc := range iocs {
			val := ioc.Value
			if len(val) > 50 {
				val = val[:47] + "..."
			}
			fmt.Printf("%-6d %-8s %-50s %-15s %-10s %s\n",
				ioc.ID, ioc.Type, val, ioc.Source, ioc.Severity,
				ioc.LastSeen.Format("2006-01-02 15:04"))
		}
	},
}

func init() {
	iocListCmd.Flags().String("type", "", "filter by IOC type (ip, domain, hash, url)")
	iocListCmd.Flags().String("source", "", "filter by source (unit42, mandiant, talos, etc)")
	iocListCmd.Flags().String("search", "", "search IOC values by substring")
	iocCmd.AddCommand(iocListCmd)
}
