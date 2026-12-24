package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var reportAssetsCmd = &cobra.Command{
	Use:   "assets",
	Short: "Asset inventory with finding severity breakdown",
	Run: func(cmd *cobra.Command, args []string) {
		context, _ := cmd.Flags().GetString("context")
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)

		rows, err := db.ListAssetSummaries(tenantID, context)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing assets: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(rows)
			return
		}

		if len(rows) == 0 {
			fmt.Println("No assets found.")
			if context != "" {
				fmt.Printf("Run 'zds-core %s discover' to discover assets.\n", context)
			}
			return
		}

		now := time.Now()
		label := "All"
		if context != "" {
			label = context
		}
		fmt.Printf("Asset Report (%s) — %s\n", label, now.Format("2006-01-02"))
		fmt.Println(strings.Repeat("=", 80))
		fmt.Println()
		fmt.Printf("%-16s %-12s %-8s %-8s %-8s %4s %4s %4s %4s %5s\n",
			"IP", "HOSTNAME", "CONTEXT", "TYPE", "STATUS", "CRIT", "HIGH", "MED", "LOW", "TOTAL")
		fmt.Printf("%-16s %-12s %-8s %-8s %-8s %4s %4s %4s %4s %5s\n",
			"--", "--------", "-------", "----", "------", "----", "----", "---", "---", "-----")

		for _, r := range rows {
			hostname := displayHostname(r.Hostname)
			if len(hostname) > 12 {
				hostname = hostname[:9] + "..."
			}
			assetType := r.AssetType
			if assetType == "" {
				assetType = "unknown"
			}
			status := r.LifecycleStatus
			if status == "" {
				status = "active"
			}
			fmt.Printf("%-16s %-12s %-8s %-8s %-8s %4d %4d %4d %4d %5d\n",
				r.IPAddress, hostname, r.Context, assetType, status,
				r.Critical, r.High, r.Medium, r.Low, r.Total)
		}

		fmt.Printf("\nTotal: %d assets\n", len(rows))
	},
}

func init() {
	reportAssetsCmd.Flags().String("context", "", "filter by context (internal/external)")
	reportAssetsCmd.Flags().Bool("json", false, "output as JSON")
	reportAssetsCmd.Flags().String("tenant", "default", "tenant slug")
	reportCmd.AddCommand(reportAssetsCmd)
}
