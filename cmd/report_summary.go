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

type summaryJSON struct {
	GeneratedAt   string                  `json:"generated_at"`
	Assets        summaryAssets           `json:"assets"`
	Findings      *store.SeverityCounts   `json:"findings"`
	TopAssets     []store.AssetSummaryRow `json:"top_assets"`
	KEVFindings   int                     `json:"kev_open_findings"`
	EOLSoftware   int                     `json:"eol_software"`
	TotalSoftware int                     `json:"total_software"`
}

type summaryAssets struct {
	Internal int `json:"internal"`
	External int `json:"external"`
	Total    int `json:"total"`
}

var reportSummaryCmd = &cobra.Command{
	Use:   "summary",
	Short: "Dashboard summary with asset/finding/vuln counts",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)

		sevCounts, err := db.CountFindingsBySeverity(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error counting findings: %v\n", err)
			os.Exit(1)
		}

		intCount, extCount, err := db.CountAssetsByContext(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error counting assets: %v\n", err)
			os.Exit(1)
		}

		topAssets, err := db.TopAssetsByFindings(tenantID, 10)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting top assets: %v\n", err)
			os.Exit(1)
		}

		stats, err := db.GetComplianceStats(tenantID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting stats: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			out := summaryJSON{
				GeneratedAt: time.Now().Format(time.RFC3339),
				Assets: summaryAssets{
					Internal: intCount,
					External: extCount,
					Total:    intCount + extCount,
				},
				Findings:      sevCounts,
				TopAssets:     topAssets,
				KEVFindings:   stats.KEVOpenFindings,
				EOLSoftware:   stats.EOLSoftware,
				TotalSoftware: stats.TotalSoftware,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(out)
			return
		}

		now := time.Now()
		fmt.Printf("ZDS Core — Summary Report — %s\n", now.Format("2006-01-02"))
		fmt.Println(strings.Repeat("=", 60))

		fmt.Println("\nASSETS")
		fmt.Printf("  Internal: %d\n", intCount)
		fmt.Printf("  External: %d\n", extCount)
		fmt.Printf("  Total:    %d\n", intCount+extCount)

		fmt.Println("\nOPEN FINDINGS BY SEVERITY")
		fmt.Printf("  Critical: %d\n", sevCounts.Critical)
		fmt.Printf("  High:     %d\n", sevCounts.High)
		fmt.Printf("  Medium:   %d\n", sevCounts.Medium)
		fmt.Printf("  Low:      %d\n", sevCounts.Low)
		fmt.Printf("  Info:     %d\n", sevCounts.Info)
		fmt.Printf("  Total:    %d\n", sevCounts.Total)

		fmt.Println("\nSOFTWARE INVENTORY")
		fmt.Printf("  Total tracked:    %d\n", stats.TotalSoftware)
		fmt.Printf("  End-of-life:      %d\n", stats.EOLSoftware)

		fmt.Println("\nTHREAT INDICATORS")
		fmt.Printf("  KEV findings:     %d open\n", stats.KEVOpenFindings)
		fmt.Printf("  Ext crit/high:    %d\n", stats.ExternalCriticalHigh)
		fmt.Printf("  Unassigned C/H:   %d\n", stats.UnassignedCritHigh)

		if len(topAssets) > 0 {
			fmt.Println("\nTOP ASSETS BY OPEN FINDINGS")
			fmt.Printf("  %-16s %-12s %4s %4s %4s %4s %5s\n",
				"IP", "HOSTNAME", "CRIT", "HIGH", "MED", "LOW", "TOTAL")
			fmt.Printf("  %-16s %-12s %4s %4s %4s %4s %5s\n",
				"--", "--------", "----", "----", "---", "---", "-----")
			for _, a := range topAssets {
				hostname := displayHostname(a.Hostname)
				if len(hostname) > 12 {
					hostname = hostname[:9] + "..."
				}
				fmt.Printf("  %-16s %-12s %4d %4d %4d %4d %5d\n",
					a.IPAddress, hostname, a.Critical, a.High, a.Medium, a.Low, a.Total)
			}
		}

		fmt.Println()
	},
}

func init() {
	reportSummaryCmd.Flags().Bool("json", false, "output as JSON")
	reportSummaryCmd.Flags().String("tenant", "default", "tenant slug")
	reportCmd.AddCommand(reportSummaryCmd)
}
