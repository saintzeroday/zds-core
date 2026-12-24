package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var threatintelIOCsCmd = &cobra.Command{
	Use:   "iocs",
	Short: "Search IOCs in the threat intelligence database",
	Run: func(cmd *cobra.Command, args []string) {
		iocType, _ := cmd.Flags().GetString("type")
		source, _ := cmd.Flags().GetString("source")
		severity, _ := cmd.Flags().GetString("severity")
		limit, _ := cmd.Flags().GetInt("limit")
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		iocs, err := db.SearchThreatIOCs(tid, iocType, source, severity, true, limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error searching iocs: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(iocs)
			return
		}

		if len(iocs) == 0 {
			fmt.Println("No IOCs found.")
			return
		}

		fmt.Printf("%-6s %-12s %-45s %-15s %-8s %-6s\n",
			"ID", "TYPE", "VALUE", "SOURCE", "SEV", "ACTIVE")
		fmt.Printf("%-6s %-12s %-45s %-15s %-8s %-6s\n",
			"--", "----", "-----", "------", "---", "------")
		for _, ioc := range iocs {
			val := ioc.Value
			if len(val) > 45 {
				val = val[:42] + "..."
			}
			src := ioc.Source
			if len(src) > 15 {
				src = src[:12] + "..."
			}
			active := "no"
			if ioc.Active {
				active = "yes"
			}
			fmt.Printf("%-6d %-12s %-45s %-15s %-8s %-6s\n",
				ioc.ID, ioc.IOCType, val, src, ioc.Severity, active)
		}
	},
}

func init() {
	threatintelIOCsCmd.Flags().String("type", "", "filter by IOC type: ip, domain, url, hash_md5, hash_sha1, hash_sha256, cve")
	threatintelIOCsCmd.Flags().String("source", "", "filter by source")
	threatintelIOCsCmd.Flags().String("severity", "", "filter by severity: critical, high, medium, low, info")
	threatintelIOCsCmd.Flags().Int("limit", 100, "max results")
	threatintelIOCsCmd.Flags().Bool("json", false, "output as JSON")
	threatintelIOCsCmd.Flags().String("tenant", "default", "tenant slug")
	threatintelCmd.AddCommand(threatintelIOCsCmd)
}
