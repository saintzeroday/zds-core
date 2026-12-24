package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	xport "github.com/saintzeroday/zds-core/export"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var exportSBOMCmd = &cobra.Command{
	Use:   "sbom",
	Short: "Export CycloneDX 1.4 SBOM (Software Bill of Materials)",
	Run: func(cmd *cobra.Command, args []string) {
		output, _ := cmd.Flags().GetString("output")
		context, _ := cmd.Flags().GetString("context")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		// Get all software
		software, err := db.ListSoftwareByTenant(1)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing software: %v\n", err)
			os.Exit(1)
		}

		if len(software) == 0 {
			fmt.Fprintln(os.Stderr, "No software in database. Run enrichment first.")
			os.Exit(1)
		}

		// Build asset lookup map
		assetMap := make(map[int64]xport.AssetInfo)

		// Load asset summaries
		summaries, err := db.ListAssetSummaries(1, context)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing assets: %v\n", err)
			os.Exit(1)
		}
		for _, s := range summaries {
			assetMap[s.AssetID] = xport.AssetInfo{
				ID:        s.AssetID,
				IPAddress: s.IPAddress,
				Hostname:  s.Hostname,
				Context:   s.Context,
			}
		}

		// Filter software by context if specified
		if context != "" {
			validAssets := make(map[int64]bool)
			for _, s := range summaries {
				validAssets[s.AssetID] = true
			}
			n := 0
			for _, sw := range software {
				if validAssets[sw.AssetID] {
					software[n] = sw
					n++
				}
			}
			software = software[:n]
		}

		bom := xport.GenerateSBOM(software, assetMap)

		data, err := json.MarshalIndent(bom, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error encoding SBOM: %v\n", err)
			os.Exit(1)
		}

		if output != "" {
			if err := os.WriteFile(output, data, 0o600); err != nil {
				fmt.Fprintf(os.Stderr, "error writing file: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("[+] CycloneDX SBOM written to %s (%d components)\n", output, len(bom.Components))
		} else {
			os.Stdout.Write(data)
			fmt.Fprintln(os.Stdout)
		}
	},
}

func init() {
	exportSBOMCmd.Flags().String("output", "", "output file path (default: stdout)")
	exportSBOMCmd.Flags().String("context", "", "filter by context (internal/external)")
	exportCmd.AddCommand(exportSBOMCmd)
}
