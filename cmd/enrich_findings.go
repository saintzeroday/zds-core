package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var enrichFindingsCmd = &cobra.Command{
	Use:   "findings",
	Short: "Match scan findings against IOC database",
	Run: func(cmd *cobra.Command, args []string) {
		tenantID, _ := cmd.Flags().GetInt64("tenant-id")
		asJSON, _ := cmd.Flags().GetBool("json")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		matches, err := db.MatchFindingsAgainstIOCs(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error matching findings against iocs: %v\n", err)
			os.Exit(1)
		}

		// Tag matched findings with IOC source info
		for _, m := range matches {
			if err := db.TagFindingIOCMatch(m.FindingID, m.IOC.Source); err != nil {
				fmt.Fprintf(os.Stderr, "error tagging finding %d: %v\n", m.FindingID, err)
			}
		}

		// Count unique findings and assets
		findingSet := make(map[int64]bool)
		assetSet := make(map[int64]bool)
		iocSet := make(map[int64]bool)
		for _, m := range matches {
			findingSet[m.FindingID] = true
			assetSet[m.AssetID] = true
			iocSet[m.IOC.ID] = true
		}

		if asJSON {
			out := struct {
				TotalMatches   int               `json:"total_matches"`
				UniqueFindings int               `json:"unique_findings"`
				UniqueAssets   int               `json:"unique_assets"`
				UniqueIOCs     int               `json:"unique_iocs"`
				Matches        []enrichMatchJSON `json:"matches"`
			}{
				TotalMatches:   len(matches),
				UniqueFindings: len(findingSet),
				UniqueAssets:   len(assetSet),
				UniqueIOCs:     len(iocSet),
			}
			for _, m := range matches {
				out.Matches = append(out.Matches, enrichMatchJSON{
					FindingID: m.FindingID,
					AssetID:   m.AssetID,
					AssetIP:   m.AssetIP,
					IOCValue:  m.IOC.Value,
					IOCType:   m.IOC.Type,
					IOCSource: m.IOC.Source,
					MatchType: m.MatchType,
				})
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(out)
			return
		}

		fmt.Printf("[+] %d findings on %d assets matched %d IOCs\n",
			len(findingSet), len(assetSet), len(iocSet))

		if len(matches) > 0 {
			fmt.Println()
			fmt.Printf("%-8s %-16s %-10s %-40s %-12s\n",
				"FIND_ID", "ASSET_IP", "MATCH", "IOC_VALUE", "SOURCE")
			fmt.Printf("%-8s %-16s %-10s %-40s %-12s\n",
				"-------", "--------", "-----", "---------", "------")
			for _, m := range matches {
				val := m.IOC.Value
				if len(val) > 40 {
					val = val[:37] + "..."
				}
				fmt.Printf("%-8d %-16s %-10s %-40s %-12s\n",
					m.FindingID, m.AssetIP, m.MatchType, val, m.IOC.Source)
			}
		}
	},
}

type enrichMatchJSON struct {
	FindingID int64  `json:"finding_id"`
	AssetID   int64  `json:"asset_id"`
	AssetIP   string `json:"asset_ip"`
	IOCValue  string `json:"ioc_value"`
	IOCType   string `json:"ioc_type"`
	IOCSource string `json:"ioc_source"`
	MatchType string `json:"match_type"`
}

func init() {
	enrichFindingsCmd.Flags().Int64("tenant-id", 1, "tenant ID to check")
	enrichFindingsCmd.Flags().Bool("json", false, "output as JSON")
	enrichCmd.AddCommand(enrichFindingsCmd)
}
