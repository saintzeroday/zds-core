package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var patchScanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan a Windows host for missing patches via WinRM",
	Long:  "Connects to a Windows host over WinRM and queries the Windows Update Agent for missing patches.",
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		user, _ := cmd.Flags().GetString("user")
		password, _ := cmd.Flags().GetString("password")
		insecure, _ := cmd.Flags().GetBool("insecure")
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if target == "" {
			fmt.Fprintln(os.Stderr, "error: --target is required")
			os.Exit(1)
		}
		if user == "" {
			fmt.Fprintln(os.Stderr, "error: --user is required")
			os.Exit(1)
		}
		if password == "" {
			fmt.Fprintln(os.Stderr, "error: --password is required")
			os.Exit(1)
		}

		fmt.Printf("[*] Scanning %s for missing patches via WinRM...\n", target)

		sr, result, err := scanner.RunPatchScan(target, user, password, !insecure)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[+] Scan completed in %.1fs\n", sr.EndTime.Sub(sr.StartTime).Seconds())
		fmt.Printf("[+] Missing: %d updates, Installed: %d hotfixes\n",
			len(result.Missing), len(result.Installed))

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		if _, err := db.InsertScanRun(sr); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not save scan run: %v\n", err)
		}

		entries := scanner.MissingUpdatesToPatchEntries(result.Missing, tid)
		var inserted, updated int
		for i := range entries {
			_, isNew, err := db.UpsertPatchEntry(&entries[i])
			if err != nil {
				fmt.Fprintf(os.Stderr, "  error storing patch: %v\n", err)
				continue
			}
			if isNew {
				inserted++
			} else {
				updated++
			}
		}

		fmt.Printf("[+] Patches: %d new, %d updated\n", inserted, updated)

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(result)
			return
		}

		if len(result.Missing) > 0 {
			fmt.Printf("\nMISSING UPDATES:\n")
			fmt.Printf("%-12s %-8s %-60s\n", "KB", "SEV", "TITLE")
			fmt.Printf("%-12s %-8s %-60s\n", "--", "---", "-----")
			for _, u := range result.Missing {
				title := u.Title
				if len(title) > 60 {
					title = title[:57] + "..."
				}
				fmt.Printf("%-12s %-8s %-60s\n", u.KBArticleID, u.Severity, title)
			}
		}

		if len(result.Installed) > 0 {
			fmt.Printf("\nINSTALLED HOTFIXES: %d\n", len(result.Installed))
			fmt.Printf("%-12s %-20s %-12s\n", "KB", "TYPE", "INSTALLED")
			fmt.Printf("%-12s %-20s %-12s\n", "--", "----", "---------")
			for _, u := range result.Installed {
				fmt.Printf("%-12s %-20s %-12s\n", u.HotFixID, u.Description, u.InstalledOn)
			}
		}
	},
}

func init() {
	patchScanCmd.Flags().String("target", "", "target IP or hostname (required)")
	patchScanCmd.Flags().String("user", "", "WinRM username (required)")
	patchScanCmd.Flags().String("password", "", "WinRM password (required)")
	patchScanCmd.Flags().Bool("insecure", false, "use HTTP/5985 instead of HTTPS/5986")
	patchScanCmd.Flags().Bool("json", false, "output as JSON")
	patchScanCmd.Flags().String("tenant", "default", "tenant slug")
	patchCmd.AddCommand(patchScanCmd)
}
