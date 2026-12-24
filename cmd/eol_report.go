package cmd

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var eolReportCmd = &cobra.Command{
	Use:   "report",
	Short: "Report end-of-life software (use --bod for BOD 26-02 compliance)",
	Run: func(cmd *cobra.Command, args []string) {
		showBOD, _ := cmd.Flags().GetBool("bod")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		rows, err := db.ListEOLSoftwareWithAssets()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing EOL software: %v\n", err)
			os.Exit(1)
		}

		if len(rows) == 0 {
			fmt.Println("No end-of-life software found.")
			fmt.Println("Run 'zds-core eol sync' to check software against endoflife.date.")
			return
		}

		now := time.Now()

		fmt.Printf("EOL Software Report — %s\n", now.Format("2006-01-02"))
		fmt.Println("=" + strings.Repeat("=", 79))
		fmt.Println()
		fmt.Printf("%-16s %-12s %-30s %-12s %s\n",
			"ASSET", "HOSTNAME", "SOFTWARE", "EOL DATE", "DAYS PAST EOL")
		fmt.Printf("%-16s %-12s %-30s %-12s %s\n",
			"-----", "--------", "--------", "--------", "-------------")

		for _, r := range rows {
			hostname := displayHostname(r.AssetHostname)
			name := r.SoftwareName
			if len(name) > 25 {
				name = name[:22] + "..."
			}
			nameVer := fmt.Sprintf("%s %s", name, r.Version)
			if len(nameVer) > 30 {
				nameVer = nameVer[:27] + "..."
			}

			daysPast := daysSinceEOL(r.EOLDate, now)
			daysStr := fmt.Sprintf("%d days", daysPast)
			if r.EOLDate == "1970-01-01" || r.EOLDate == "true" {
				daysStr = "EOL (no date)"
			}

			fmt.Printf("%-16s %-12s %-30s %-12s %s\n",
				r.AssetIP, hostname, nameVer, r.EOLDate, daysStr)
		}

		fmt.Printf("\nTotal: %d EOL software installations\n", len(rows))

		if !showBOD {
			fmt.Println("\nUse --bod for BOD 26-02 compliance analysis.")
			return
		}

		// BOD 26-02 compliance analysis
		fmt.Println()
		fmt.Println("BOD 26-02 Compliance Analysis")
		fmt.Println("=" + strings.Repeat("=", 79))
		fmt.Println()
		fmt.Println("CISA BOD 26-02 requires remediation of EOL software:")
		fmt.Println("  Internet-facing: within 12 months of EOL date")
		fmt.Println("  Internal:        within 18 months of EOL date")
		fmt.Println()

		var compliant, nonCompliant int
		var nonCompliantRows []store.EOLSoftwareRow

		for _, r := range rows {
			dp := daysSinceEOL(r.EOLDate, now)
			if dp <= 0 {
				continue
			}

			var maxDays int
			if r.IsInternetFacing {
				maxDays = 365 // 12 months
			} else {
				maxDays = 548 // 18 months
			}

			if dp > maxDays {
				nonCompliant++
				nonCompliantRows = append(nonCompliantRows, r)
			} else {
				compliant++
			}
		}

		if len(nonCompliantRows) > 0 {
			fmt.Printf("NON-COMPLIANT: %d software installations exceed BOD 26-02 timelines\n\n",
				nonCompliant)

			fmt.Printf("%-16s %-12s %-25s %-12s %-8s %s\n",
				"ASSET", "HOSTNAME", "SOFTWARE", "EOL DATE", "FACING", "OVERDUE BY")
			fmt.Printf("%-16s %-12s %-25s %-12s %-8s %s\n",
				"-----", "--------", "--------", "--------", "------", "----------")

			for _, r := range nonCompliantRows {
				hostname := r.AssetHostname
				if hostname == "" {
					hostname = "(none)"
				}
				nameVer := fmt.Sprintf("%s %s", r.SoftwareName, r.Version)
				if len(nameVer) > 25 {
					nameVer = nameVer[:22] + "..."
				}

				daysPast := daysSinceEOL(r.EOLDate, now)
				var maxDays int
				var facing string
				if r.IsInternetFacing {
					maxDays = 365
					facing = "ext"
				} else {
					maxDays = 548
					facing = "int"
				}
				overdue := daysPast - maxDays

				fmt.Printf("%-16s %-12s %-25s %-12s %-8s %d days\n",
					r.AssetIP, hostname, nameVer, r.EOLDate, facing, overdue)
			}
		} else {
			fmt.Println("All EOL software is within BOD 26-02 remediation timelines.")
		}

		fmt.Printf("\nSummary: %d compliant, %d non-compliant of %d total EOL\n",
			compliant, nonCompliant, len(rows))
	},
}

func daysSinceEOL(eolDate string, now time.Time) int {
	if eolDate == "" || eolDate == "true" || eolDate == "1970-01-01" {
		return 0
	}
	eol, err := time.Parse("2006-01-02", eolDate)
	if err != nil {
		return 0
	}
	days := now.Sub(eol).Hours() / 24
	return int(math.Floor(days))
}

func init() {
	eolReportCmd.Flags().Bool("bod", false, "include BOD 26-02 compliance analysis")
	eolCmd.AddCommand(eolReportCmd)
}
