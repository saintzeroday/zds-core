package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var shadowaiListCmd = &cobra.Command{
	Use:   "list",
	Short: "List Shadow AI discoveries",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		status, _ := cmd.Flags().GetString("status")
		category, _ := cmd.Flags().GetString("category")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := int64(1)
		discoveries, err := func() (interface{}, error) {
			if status != "" {
				return db.ListShadowAIDiscoveriesByStatus(tid, status)
			}
			return db.ListShadowAIDiscoveries(tid)
		}()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing discoveries: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(discoveries)
			return
		}

		switch items := discoveries.(type) {
		case []struct{}:
			fmt.Println("No discoveries found.")
		default:
			// Use JSON roundtrip for generic printing
			data, _ := json.Marshal(items)
			var rows []map[string]interface{}
			json.Unmarshal(data, &rows)

			if len(rows) == 0 {
				fmt.Println("No discoveries found.")
				return
			}

			fmt.Printf("%-4s %-20s %-18s %-20s %-16s %-6s\n",
				"ID", "TOOL", "CATEGORY", "HOSTNAME", "STATUS", "RISK")
			fmt.Printf("%-4s %-20s %-18s %-20s %-16s %-6s\n",
				"--", "----", "--------", "--------", "------", "----")

			for _, r := range rows {
				id := fmt.Sprintf("%.0f", r["id"])
				tool := fmt.Sprintf("%v", r["tool_name"])
				cat := fmt.Sprintf("%v", r["category"])
				host := fmt.Sprintf("%v", r["hostname"])
				st := fmt.Sprintf("%v", r["status"])
				risk := fmt.Sprintf("%.0f", r["risk_score"])

				if len(tool) > 20 {
					tool = tool[:17] + "..."
				}
				if len(cat) > 18 {
					cat = cat[:15] + "..."
				}
				_ = category
				fmt.Printf("%-4s %-20s %-18s %-20s %-16s %-6s\n",
					id, tool, cat, host, st, risk)
			}
		}
	},
}

func init() {
	shadowaiListCmd.Flags().Bool("json", false, "output as JSON")
	shadowaiListCmd.Flags().String("status", "", "filter by status: approved, unauthorized, pending_review")
	shadowaiListCmd.Flags().String("category", "", "filter by category")
	shadowaiCmd.AddCommand(shadowaiListCmd)
}
