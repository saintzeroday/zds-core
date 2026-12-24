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

var reportFindingsCmd = &cobra.Command{
	Use:   "findings",
	Short: "Finding list with filters (severity, asset, context, state)",
	Run: func(cmd *cobra.Command, args []string) {
		context, _ := cmd.Flags().GetString("context")
		severity, _ := cmd.Flags().GetString("severity")
		assetIP, _ := cmd.Flags().GetString("asset-ip")
		state, _ := cmd.Flags().GetString("state")
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tenantID := resolveTenantID(db, tenantSlug)

		rows, err := db.ListFindingsFiltered(tenantID, context, severity, assetIP, state)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing findings: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(rows)
			return
		}

		if len(rows) == 0 {
			fmt.Println("No findings match the specified filters.")
			return
		}

		now := time.Now()
		fmt.Printf("Findings Report — %s\n", now.Format("2006-01-02"))
		fmt.Println(strings.Repeat("=", 100))
		printActiveFilters(context, severity, assetIP, state)
		fmt.Println()

		fmt.Printf("%-16s %-12s %-8s %-35s %5s %-10s %s\n",
			"ASSET", "HOSTNAME", "SEV", "TITLE", "PORT", "CVE", "STATE")
		fmt.Printf("%-16s %-12s %-8s %-35s %5s %-10s %s\n",
			"-----", "--------", "---", "-----", "----", "---", "-----")

		for _, r := range rows {
			hostname := displayHostname(r.AssetHostname)
			if len(hostname) > 12 {
				hostname = hostname[:9] + "..."
			}

			title := r.Finding.Title
			if len(title) > 35 {
				title = title[:32] + "..."
			}

			portStr := ""
			if r.Finding.Port > 0 {
				portStr = fmt.Sprintf("%d", r.Finding.Port)
			}

			cve := r.Finding.CVEID
			if len(cve) > 10 {
				cve = cve[:10]
			}

			indicators := ""
			if r.Finding.InKEV {
				indicators += " [KEV]"
			}
			if r.Finding.ExploitAvail {
				indicators += " [EXP]"
			}

			fmt.Printf("%-16s %-12s %-8s %-35s %5s %-10s %s%s\n",
				r.AssetIP, hostname, r.Finding.Severity, title,
				portStr, cve, r.Finding.State, indicators)
		}

		fmt.Printf("\nTotal: %d findings\n", len(rows))
	},
}

func printActiveFilters(context, severity, assetIP, state string) {
	var filters []string
	if context != "" {
		filters = append(filters, "context="+context)
	}
	if severity != "" {
		filters = append(filters, "severity="+severity)
	}
	if assetIP != "" {
		filters = append(filters, "asset-ip="+assetIP)
	}
	if state != "" {
		filters = append(filters, "state="+state)
	}
	if len(filters) > 0 {
		fmt.Print("Filters: ")
		for i, f := range filters {
			if i > 0 {
				fmt.Print(", ")
			}
			fmt.Print(f)
		}
		fmt.Println()
	}
}

func init() {
	reportFindingsCmd.Flags().String("context", "", "filter by context (internal/external)")
	reportFindingsCmd.Flags().String("severity", "", "filter by severity (critical/high/medium/low/info)")
	reportFindingsCmd.Flags().String("asset-ip", "", "filter by asset IP address")
	reportFindingsCmd.Flags().String("state", "", "filter by state (open/remediated/risk_accepted)")
	reportFindingsCmd.Flags().Bool("json", false, "output as JSON")
	reportFindingsCmd.Flags().String("tenant", "default", "tenant slug")
	reportCmd.AddCommand(reportFindingsCmd)
}
