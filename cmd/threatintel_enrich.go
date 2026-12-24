package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/diamond"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/threatintel"
	"github.com/spf13/cobra"
)

var threatintelEnrichCmd = &cobra.Command{
	Use:   "enrich",
	Short: "Enrich a finding with threat intelligence",
	Run: func(cmd *cobra.Command, args []string) {
		findingID, _ := cmd.Flags().GetInt64("finding-id")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if findingID == 0 {
			fmt.Fprintln(os.Stderr, "error: --finding-id is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		// Look up the finding to get CVE and asset IP.
		finding, err := db.GetFinding(findingID, tid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error getting finding: %v\n", err)
			os.Exit(1)
		}
		if finding == nil {
			fmt.Fprintf(os.Stderr, "error: finding %d not found\n", findingID)
			os.Exit(1)
		}

		// Get asset IP for enrichment.
		var assetIP string
		asset, err := db.GetAsset(finding.AssetID)
		if err == nil && asset != nil {
			assetIP = asset.IPAddress
		}

		enricher := threatintel.NewEnricher(db)
		result, err := enricher.EnrichFinding(tid, findingID, finding.CVEID, assetIP, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error enriching finding: %v\n", err)
			os.Exit(1)
		}

		// Enrich with MITRE ATT&CK techniques from Diamond Model catalog.
		te := diamond.NewTechniqueEnricher(db)
		if techniques, err := te.EnrichFindingTechniques(tid, findingID, finding.AssetID); err == nil {
			result.Techniques = techniques
		}

		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(result)
	},
}

func init() {
	threatintelEnrichCmd.Flags().Int64("finding-id", 0, "finding ID to enrich (required)")
	threatintelEnrichCmd.Flags().String("tenant", "default", "tenant slug")
	threatintelCmd.AddCommand(threatintelEnrichCmd)
}
