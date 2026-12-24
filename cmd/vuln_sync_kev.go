package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var vulnSyncKEVCmd = &cobra.Command{
	Use:   "sync-kev",
	Short: "Sync CISA Known Exploited Vulnerabilities catalog",
	Run: func(cmd *cobra.Command, args []string) {
		filePath, _ := cmd.Flags().GetString("file")

		fmt.Println("[*] Syncing CISA KEV catalog...")
		vulns, source, err := feed.FetchKEV(filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Loaded %d KEV entries from %s\n", len(vulns), source)

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		var updated, created, errCount int
		for _, v := range vulns {
			existing, _ := db.GetVulnerabilityByCVE(v.CVEID)
			if err := db.UpdateKEVFields(v.CVEID, v.KEVDateAdded, v.KEVDueDate); err != nil {
				fmt.Fprintf(os.Stderr, "  error updating %s: %v\n", v.CVEID, err)
				errCount++
				continue
			}
			if existing != nil {
				updated++
			} else {
				created++
			}
		}

		fmt.Printf("[+] KEV sync complete: %d updated, %d created", updated, created)
		if errCount > 0 {
			fmt.Printf(", %d errors", errCount)
		}
		fmt.Println()

		// Auto-trigger NVD lookups for stub CVE records
		fmt.Println("\n[*] Checking for stub CVE records that need NVD data...")
		var stubs int
		for _, v := range vulns {
			existing, _ := db.GetVulnerabilityByCVE(v.CVEID)
			if existing != nil && existing.Title == "" && existing.Description == "" {
				stubs++
			}
		}
		if stubs > 0 {
			fmt.Printf("[+] Found %d stub records — run 'zds-core vuln sync-nvd' to populate\n", stubs)
		} else {
			fmt.Println("[+] All KEV records have NVD data")
		}
	},
}

func init() {
	vulnSyncKEVCmd.Flags().String("file", "", "path to local KEV catalog JSON (offline mode)")
	vulnCmd.AddCommand(vulnSyncKEVCmd)
}
