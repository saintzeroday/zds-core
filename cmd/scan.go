package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func runScan(context string) func(cmd *cobra.Command, args []string) {
	return func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if target == "" {
			fmt.Fprintln(os.Stderr, "error: --target is required")
			os.Exit(1)
		}

		ports, _ := cmd.Flags().GetString("ports")
		noPing, _ := cmd.Flags().GetBool("no-ping")

		fmt.Printf("[*] Running %s port scan against %s\n", context, target)
		if ports != "" {
			fmt.Printf("[*] Ports: %s\n", ports)
		}

		sr, results, err := scanner.RunPortScanContext(cmd.Context(), target, context, ports, noPing)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		totalFindings := 0
		for _, r := range results {
			totalFindings += len(r.Findings)
		}

		fmt.Printf("[+] Scan completed in %.1fs — %d hosts, %d services found\n",
			sr.EndTime.Sub(sr.StartTime).Seconds(), len(results), totalFindings)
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

		ips := make([]string, 0, len(results))
		for _, result := range results {
			ips = append(ips, result.Asset.IPAddress)
		}
		assetIDs, err := db.GetAssetIDsByIP(context, ips, 1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error checking scanned assets: %v\n", err)
			os.Exit(1)
		}
		var newAssets, updatedAssets, findingsInserted int
		for _, r := range results {
			assetID := assetIDs[r.Asset.IPAddress]
			if assetID != 0 {
				if err := db.UpdateLastSeen(context, r.Asset.IPAddress, r.Asset.LastSeen); err != nil {
					fmt.Fprintf(os.Stderr, "error updating asset %s: %v\n", r.Asset.IPAddress, err)
				}
				updatedAssets++
			} else {
				a := r.Asset
				a.TenantID = 1
				id, err := db.InsertAsset(&a)
				if err != nil {
					fmt.Fprintf(os.Stderr, "error inserting asset %s: %v\n", r.Asset.IPAddress, err)
					continue
				}
				assetID = id
				assetIDs[r.Asset.IPAddress] = id
				newAssets++
			}

			for _, f := range r.Findings {
				f.AssetID = assetID
				location := fmt.Sprintf("%s:%d/%s", r.Asset.IPAddress, f.Port, f.Protocol)
				f.FingerprintHash = model.Fingerprint(f.Scanner, assetID, location, f.Title)
				if _, _, err := db.UpsertFinding(&f); err != nil {
					fmt.Fprintf(os.Stderr, "error upserting finding: %v\n", err)
				} else {
					findingsInserted++
				}
			}
		}

		fmt.Printf("[+] Database: %d new assets, %d updated, %d findings stored\n",
			newAssets, updatedAssets, findingsInserted)
		fmt.Println()

		fmt.Printf("%-18s%-24s%-10s%s\n", "IP ADDRESS", "HOSTNAME", "PORT", "SERVICE")
		fmt.Printf("%-18s%-24s%-10s%s\n", "----------", "--------", "----", "-------")
		for _, r := range results {
			hostname := displayHostname(r.Asset.Hostname)
			for _, f := range r.Findings {
				fmt.Printf("%-18s%-24s%-10s%s\n", r.Asset.IPAddress, hostname, portFromTitle(f.Title), serviceFromTitle(f.Title))
			}
		}
	}
}

// portFromTitle extracts the port/proto portion from a finding title like "22/tcp ssh OpenSSH 8.9".
func portFromTitle(title string) string {
	for i, c := range title {
		if c == ' ' {
			return title[:i]
		}
	}
	return title
}

// serviceFromTitle extracts everything after the port/proto from a finding title.
func serviceFromTitle(title string) string {
	for i, c := range title {
		if c == ' ' {
			return title[i+1:]
		}
	}
	return ""
}
