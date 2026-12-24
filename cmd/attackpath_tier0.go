package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/attackpath"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var attackpathTier0Cmd = &cobra.Command{
	Use:   "tier0",
	Short: "Run tier-0 classification and posture scoring",
	RunE:  runAttackpathTier0,
}

func init() {
	attackpathCmd.AddCommand(attackpathTier0Cmd)
	attackpathTier0Cmd.Flags().String("tenant", "default", "tenant slug")
}

func runAttackpathTier0(cmd *cobra.Command, _ []string) error {
	tenantSlug, _ := cmd.Flags().GetString("tenant")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	tenant, err := db.GetTenantBySlug(tenantSlug)
	if err != nil {
		return fmt.Errorf("tenant %q not found: %w", tenantSlug, err)
	}

	fmt.Fprintf(os.Stderr, "[*] loading assets...\n")

	graph, assetCount, err := attackpath.BuildGraph(db, tenant.ID)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "[*] loaded %d assets\n", assetCount)

	if assetCount == 0 {
		fmt.Fprintln(os.Stderr, "[!] no assets found")
		return nil
	}

	// classify tier-0
	attackpath.ClassifyTier0(graph)

	// compute posture
	posture := attackpath.ComputeTier0Posture(graph, tenant.ID)

	fmt.Println()
	fmt.Println("=== Tier-0 Posture Report ===")
	fmt.Printf("  Score:            %d/100\n", posture.Score)
	fmt.Printf("  Tier-0 Assets:    %d\n", posture.AssetCount)
	fmt.Printf("  Internet Exposed: %d\n", posture.ExposedCount)
	fmt.Printf("  Vulnerabilities:  %d\n", posture.VulnCount)
	fmt.Printf("  Weak Auth Paths:  %d\n", posture.WeakAuthCount)

	if len(posture.Recommendations) > 0 {
		fmt.Println("\n  Recommendations:")
		for i, r := range posture.Recommendations {
			fmt.Printf("    %d. %s\n", i+1, r)
		}
	}

	fmt.Println()
	return nil
}
