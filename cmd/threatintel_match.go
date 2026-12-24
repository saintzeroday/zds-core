package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/threatintel"
	"github.com/spf13/cobra"
)

var threatintelMatchCmd = &cobra.Command{
	Use:   "match",
	Short: "Match a value against the IOC database",
	Run: func(cmd *cobra.Command, args []string) {
		value, _ := cmd.Flags().GetString("value")
		iocType, _ := cmd.Flags().GetString("type")
		tenantSlug, _ := cmd.Flags().GetString("tenant")

		if value == "" {
			fmt.Fprintln(os.Stderr, "error: --value is required")
			os.Exit(1)
		}
		if iocType == "" {
			fmt.Fprintln(os.Stderr, "error: --type is required")
			os.Exit(1)
		}

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		tid := resolveTenantID(db, tenantSlug)

		matcher := threatintel.NewMatcher(db)
		matches, err := matcher.Match(tid, iocType, value)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error matching: %v\n", err)
			os.Exit(1)
		}

		if len(matches) == 0 {
			fmt.Printf("No IOC match for %s:%s\n", iocType, value)
			return
		}

		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(matches)
	},
}

func init() {
	threatintelMatchCmd.Flags().String("value", "", "value to match (required)")
	threatintelMatchCmd.Flags().String("type", "", "IOC type: ip, domain, url, hash_md5, hash_sha1, hash_sha256, cve")
	threatintelMatchCmd.Flags().String("tenant", "default", "tenant slug")
	threatintelCmd.AddCommand(threatintelMatchCmd)
}
