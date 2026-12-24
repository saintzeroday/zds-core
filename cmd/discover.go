package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func runDiscover(context string) func(cmd *cobra.Command, args []string) {
	return func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if target == "" {
			fmt.Fprintln(os.Stderr, "error: --target is required")
			os.Exit(1)
		}
		noPing, _ := cmd.Flags().GetBool("no-ping")

		fmt.Printf("[*] Running %s discovery scan against %s\n", context, target)

		sr, assets, err := scanner.RunDiscoveryContext(cmd.Context(), target, context, noPing)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[+] Scan completed in %.1fs — %d hosts discovered\n",
			sr.EndTime.Sub(sr.StartTime).Seconds(), len(assets))
		fmt.Printf("[+] Artifact saved: %s\n", sr.ArtifactPaths)

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		srID, err := db.InsertScanRun(sr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error saving scan run: %v\n", err)
			os.Exit(1)
		}
		sr.ID = srID

		ips := make([]string, 0, len(assets))
		for _, asset := range assets {
			ips = append(ips, asset.IPAddress)
		}
		assetIDs, err := db.GetAssetIDsByIP(context, ips, 1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error checking discovered assets: %v\n", err)
			os.Exit(1)
		}
		var newCount, updatedCount int
		for _, a := range assets {
			if assetIDs[a.IPAddress] != 0 {
				if err := db.UpdateLastSeen(context, a.IPAddress, a.LastSeen); err != nil {
					fmt.Fprintf(os.Stderr, "error updating asset %s: %v\n", a.IPAddress, err)
				}
				updatedCount++
			} else {
				a.TenantID = 1
				id, err := db.InsertAsset(&a)
				if err != nil {
					fmt.Fprintf(os.Stderr, "error inserting asset %s: %v\n", a.IPAddress, err)
					continue
				}
				assetIDs[a.IPAddress] = id
				newCount++
			}
		}

		fmt.Printf("[+] Database: %d new assets, %d updated\n", newCount, updatedCount)
		fmt.Println()

		fmt.Printf("%-16s  %s\n", "IP ADDRESS", "HOSTNAME")
		fmt.Printf("%-16s  %s\n", "----------", "--------")
		for _, a := range assets {
			hostname := displayHostname(a.Hostname)
			fmt.Printf("%-16s  %s\n", a.IPAddress, hostname)
		}
	}
}
