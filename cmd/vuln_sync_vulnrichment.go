package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var vulnSyncVulnrichmentCmd = &cobra.Command{
	Use:   "sync-vulnrichment",
	Short: "Sync CISA Vulnrichment enrichment data",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")
		dirPath, _ := cmd.Flags().GetString("dir")

		fmt.Println("[*] Syncing Vulnrichment data...")
		vulns, source, err := feed.FetchVulnrichment(filePath, dirPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Loaded %d CVEs from %s\n", len(vulns), source)

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		var merged, skipped, errCount int
		for _, v := range vulns {
			ok, err := db.MergeVulnrichment(&v)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  error merging %s: %v\n", v.CVEID, err)
				errCount++
				continue
			}
			if ok {
				merged++
			} else {
				skipped++
			}
		}

		fmt.Printf("[+] Vulnrichment sync complete: %d merged, %d skipped (not in DB)", merged, skipped)
		if errCount > 0 {
			fmt.Printf(", %d errors", errCount)
		}
		fmt.Println()
	},
}

func init() {
	vulnSyncVulnrichmentCmd.Flags().String("file", "", "path to single Vulnrichment CVE JSON")
	vulnSyncVulnrichmentCmd.Flags().String("dir", "", "path to directory of Vulnrichment CVE files")
	vulnCmd.AddCommand(vulnSyncVulnrichmentCmd)
}
