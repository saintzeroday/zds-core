package cmd

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/saintzeroday/zds-core/shadowai"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var shadowaiScanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run Shadow AI detection scan against inventory data",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := int64(1)
		detector := shadowai.NewDetector()

		// Seed catalog
		if err := db.SeedShadowAICatalog(shadowai.DefaultCatalog()); err != nil {
			log.Printf("seed catalog: %v", err)
		}

		// Load policies
		policies, err := db.ListShadowAIPolicies(tid)
		if err != nil {
			log.Printf("list policies: %v", err)
		}

		// Load all software for tenant
		software, err := db.ListSoftwareByTenant(tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading software: %v\n", err)
			os.Exit(1)
		}

		fmt.Fprintf(os.Stderr, "[*] scanning %d software entries against %d catalog entries...\n",
			len(software), len(shadowai.DefaultCatalog()))

		// Run software matching
		var allDiscoveries []*shadowai.Discovery
		matches := detector.MatchSoftware(software, 0, "", "")
		allDiscoveries = append(allDiscoveries, matches...)

		// Apply policies
		allDiscoveries = detector.ApplyPolicies(allDiscoveries, policies)

		// Upsert all discoveries
		result := &shadowai.ScanResult{}
		for _, disc := range allDiscoveries {
			disc.TenantID = tid
			_, isNew, err := db.UpsertShadowAIDiscovery(disc)
			if err != nil {
				log.Printf("upsert: %v", err)
				continue
			}
			if isNew {
				result.NewDiscoveries++
			} else {
				result.UpdatedDiscoveries++
			}
			result.TotalMatches++
		}
		result.Discoveries = allDiscoveries

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(result)
			return
		}

		fmt.Printf("\n=== Shadow AI Scan Results ===\n")
		fmt.Printf("  Total matches:   %d\n", result.TotalMatches)
		fmt.Printf("  New discoveries: %d\n", result.NewDiscoveries)
		fmt.Printf("  Updated:         %d\n", result.UpdatedDiscoveries)
		fmt.Println()

		for _, d := range result.Discoveries {
			fmt.Printf("  [%s] %s — %s (risk: %d, source: %s)\n",
				d.Status, d.ToolName, d.Category, d.RiskScore, d.Source)
		}
	},
}

func init() {
	shadowaiScanCmd.Flags().Bool("json", false, "output as JSON")
	shadowaiCmd.AddCommand(shadowaiScanCmd)
}
