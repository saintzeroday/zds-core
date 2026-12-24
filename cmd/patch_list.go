package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var patchListCmd = &cobra.Command{
	Use:   "list",
	Short: "List patch entries",
	Run: func(cmd *cobra.Command, args []string) {
		asJSON, _ := cmd.Flags().GetBool("json")
		tenantSlug, _ := cmd.Flags().GetString("tenant")
		status, _ := cmd.Flags().GetString("status")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		patches, err := db.ListPatchEntries(tid, status)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error listing patches: %v\n", err)
			os.Exit(1)
		}

		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(patches)
			return
		}

		if len(patches) == 0 {
			fmt.Println("No patches found.")
			return
		}

		fmt.Printf("%-4s %-25s %-12s %-8s %-8s %-10s %-10s\n",
			"ID", "PACKAGE", "VERSION", "OS", "SEV", "STATUS", "CATEGORY")
		fmt.Printf("%-4s %-25s %-12s %-8s %-8s %-10s %-10s\n",
			"--", "-------", "-------", "--", "---", "------", "--------")
		for _, p := range patches {
			name := p.PackageName
			if len(name) > 25 {
				name = name[:22] + "..."
			}
			ver := p.AvailableVersion
			if len(ver) > 12 {
				ver = ver[:9] + "..."
			}
			fmt.Printf("%-4d %-25s %-12s %-8s %-8s %-10s %-10s\n",
				p.ID, name, ver, p.OS, p.Severity, p.Status, p.Category)
		}
	},
}

func init() {
	patchListCmd.Flags().Bool("json", false, "output as JSON")
	patchListCmd.Flags().String("tenant", "default", "tenant slug")
	patchListCmd.Flags().String("status", "", "filter by status: available, approved, deployed, installed, failed")
	patchCmd.AddCommand(patchListCmd)
}
