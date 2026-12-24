package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/saintzeroday/zds-core/attackpath"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var attackpathAnalyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Build attack graph from DB assets/findings and run analysis",
	RunE:  runAttackpathAnalyze,
}

func init() {
	attackpathCmd.AddCommand(attackpathAnalyzeCmd)
	attackpathAnalyzeCmd.Flags().String("tenant", "default", "tenant slug")
}

func runAttackpathAnalyze(cmd *cobra.Command, _ []string) error {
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
		fmt.Fprintln(os.Stderr, "[!] no assets found, nothing to analyze")
		return nil
	}

	fmt.Fprintf(os.Stderr, "[*] graph built: %d nodes\n", graph.NodesCount())

	// classify tier-0 and run analysis
	attackpath.ClassifyTier0(graph)

	analyzer := attackpath.NewAnalyzer(graph)
	fmt.Fprintf(os.Stderr, "[*] running attack path analysis...\n")
	result := analyzer.FindPaths(tenant.ID)

	// save result to store
	pathsJSON, err := json.Marshal(result.Paths)
	if err != nil {
		return fmt.Errorf("marshaling paths: %w", err)
	}
	topEntryJSON, err := json.Marshal(result.TopEntryPoints)
	if err != nil {
		return fmt.Errorf("marshaling entry points: %w", err)
	}

	id, err := db.InsertAnalysisResultWithCoverage(
		tenant.ID,
		string(pathsJSON),
		result.TotalPaths,
		result.CriticalPaths,
		result.AssetsAtRisk,
		string(topEntryJSON),
		result.Duration.Milliseconds(),
		store.AttackPathCoverage{
			Truncated:         result.Truncated,
			TruncationReasons: strings.Join(result.TruncationReasons, ","),
			ReachablePairs:    result.ReachablePairs,
			CoveredPairs:      result.CoveredPairs,
			OmittedPairs:      result.OmittedPairs,
		},
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] failed to store result: %v\n", err)
	} else {
		fmt.Fprintf(os.Stderr, "[*] result stored (id=%d)\n", id)
	}

	// print summary
	fmt.Println()
	fmt.Println("=== Attack Path Analysis ===")
	fmt.Printf("  Shortest Attack Routes: %d (up to %d per entry->target)\n", result.TotalPaths, attackpath.DefaultMaxPathsPerPair)
	fmt.Printf("  High-Risk Routes:       %d\n", result.CriticalPaths)
	fmt.Printf("  Crown Jewels Reachable: %d\n", result.ReachableTargets)
	fmt.Printf("  Entry->Target Pairs:    %d reachable, %d with a route\n", result.ReachablePairs, result.CoveredPairs)
	fmt.Printf("  Assets on Routes:       %d\n", result.AssetsAtRisk)
	fmt.Printf("  Duration:               %s\n", result.Duration)
	if result.Truncated {
		fmt.Printf("  Note: search limited (%s); additional routes may exist\n", strings.Join(result.TruncationReasons, ", "))
	}
	if result.OmittedPairs > 0 {
		fmt.Printf("  Warning: %d entry->target pairs have no stored route (primary route cap)\n", result.OmittedPairs)
	}

	if len(result.TopEntryPoints) > 0 {
		fmt.Println("\n  Top Entry Points:")
		for i, ep := range result.TopEntryPoints {
			fmt.Printf("    %d. %s\n", i+1, ep)
		}
	}

	if result.TotalPaths > 0 {
		fmt.Println("\n  Routes:")
		max := 10
		if len(result.Paths) < max {
			max = len(result.Paths)
		}
		for _, p := range result.Paths[:max] {
			fmt.Printf("    %s: %s -> %s  (%s, %d hops, risk=%.1f, likelihood=%s)\n",
				p.Name, p.EntryPoint, p.Target, p.Kind, len(p.Steps)-1, p.TotalRisk, p.Likelihood)
		}
		if len(result.Paths) > 10 {
			fmt.Printf("    ... and %d more\n", len(result.Paths)-10)
		}
	}

	fmt.Println()
	return nil
}
