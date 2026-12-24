package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/saintzeroday/zds-core/diamond"
	"github.com/spf13/cobra"
)

var diamondCoverageCmd = &cobra.Command{
	Use:   "coverage",
	Short: "Show MITRE ATT&CK detection coverage",
	Run: func(cmd *cobra.Command, args []string) {
		format, _ := cmd.Flags().GetString("format")

		entries := diamond.AllDetectableTechniques()

		// Sort by tactic then technique ID.
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].Tactic != entries[j].Tactic {
				return entries[i].Tactic < entries[j].Tactic
			}
			return entries[i].TechniqueID < entries[j].TechniqueID
		})

		if format == "json" {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(entries)
			return
		}

		// Group by tactic.
		byTactic := make(map[string][]diamond.CoverageEntry)
		for _, e := range entries {
			byTactic[e.Tactic] = append(byTactic[e.Tactic], e)
		}

		var tactics []string
		for t := range byTactic {
			tactics = append(tactics, t)
		}
		sort.Strings(tactics)

		fmt.Printf("MITRE ATT&CK Detection Coverage: %d techniques\n\n", len(entries))

		for _, tactic := range tactics {
			techs := byTactic[tactic]
			fmt.Printf("  %s (%d)\n", tactic, len(techs))
			for _, tech := range techs {
				fmt.Printf("    %-12s %-45s [%s]\n", tech.TechniqueID, tech.Name, tech.Source)
			}
			fmt.Println()
		}
	},
}

func init() {
	diamondCoverageCmd.Flags().String("format", "table", "output format (table, json)")
	diamondCmd.AddCommand(diamondCoverageCmd)
}
