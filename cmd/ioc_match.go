package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var iocMatchCmd = &cobra.Command{
	Use:   "match",
	Short: "Correlate findings against IOC database and tag matches",
	Run: func(cmd *cobra.Command, args []string) {
		tenantSlug, _ := cmd.Flags().GetString("tenant")
		asJSON, _ := cmd.Flags().GetBool("json")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)

		matches, err := db.MatchFindingsAgainstIOCs(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error matching findings against iocs: %v\n", err)
			os.Exit(1)
		}

		// Tag matched findings
		for _, m := range matches {
			if err := db.TagFindingIOCMatch(m.FindingID, m.IOC.Source); err != nil {
				fmt.Fprintf(os.Stderr, "error tagging finding %d: %v\n", m.FindingID, err)
			}
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(matches)
			return
		}

		if len(matches) == 0 {
			fmt.Println("[+] No IOC matches found")
			return
		}

		fmt.Printf("[+] %d IOC matches found\n\n", len(matches))
		fmt.Printf("%-10s %-16s %-10s %-8s %-40s %-12s\n",
			"FINDING_ID", "ASSET_IP", "MATCH_TYPE", "IOC_TYPE", "IOC_VALUE", "SOURCE")
		fmt.Printf("%-10s %-16s %-10s %-8s %-40s %-12s\n",
			"----------", "--------", "----------", "--------", "---------", "------")
		for _, m := range matches {
			val := m.IOC.Value
			if len(val) > 40 {
				val = val[:37] + "..."
			}
			fmt.Printf("%-10d %-16s %-10s %-8s %-40s %-12s\n",
				m.FindingID, m.AssetIP, m.MatchType, m.IOC.Type, val, m.IOC.Source)
		}
	},
}

func init() {
	iocMatchCmd.Flags().String("tenant", "default", "tenant slug")
	iocMatchCmd.Flags().Bool("json", false, "output as JSON")
	iocCmd.AddCommand(iocMatchCmd)
}
