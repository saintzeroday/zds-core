package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	na "github.com/saintzeroday/zds-core/connector/networkassurance"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

// Errors are bounded JSON and never echo report text, paths or raw SQL errors.
func networkError(code string) error {
	b, _ := json.Marshal(map[string]string{"error": code})
	return errors.New(string(b))
}
func explicitLocalPath(p string) bool {
	return p != "" && !strings.ContainsAny(p, "*?[]\x00") && !strings.Contains(p, "://") && !strings.HasPrefix(p, "file:") && p != ":memory:"
}
func regularNetworkFile(p string) (*os.File, error) {
	if !explicitLocalPath(p) {
		return nil, networkError("explicit_regular_local_file_required")
	}
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() {
		return nil, networkError("explicit_regular_local_file_required")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, networkError("cannot_open_file")
	}
	now, err := f.Stat()
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(info, now) {
		f.Close()
		return nil, networkError("file_changed")
	}
	return f, nil
}

func newNetworkAssessmentCommand() *cobra.Command {
	group := &cobra.Command{Use: "network-assessment", Short: "Import/show local untrusted configuration reports (no collection)", SilenceUsage: true, SilenceErrors: true}
	// Shadow the global default: this command never opens the ordinary default DB.
	group.PersistentFlags().String("db", "", "explicit existing local Core SQLite file (required)")
	group.PersistentFlags().Int64("tenant", 0, "trusted host tenant ID (required)")
	group.SetFlagErrorFunc(func(*cobra.Command, error) error { return networkError("invalid_flags") })
	run := func(c *cobra.Command, args []string) error {
		if len(args) != 0 {
			return networkError("unexpected_arguments")
		}
		path, _ := c.Flags().GetString("db")
		tenant, _ := c.Flags().GetInt64("tenant")
		if !c.Flags().Changed("db") || !c.Flags().Changed("tenant") || tenant <= 0 {
			return networkError("explicit_db_and_positive_tenant_required")
		}
		var input []byte
		var asset, id int64
		if c.Name() == "import" {
			asset, _ = c.Flags().GetInt64("asset")
			file, _ := c.Flags().GetString("file")
			if !c.Flags().Changed("asset") || !c.Flags().Changed("file") || asset <= 0 {
				return networkError("explicit_asset_and_report_file_required")
			}
			f, e := regularNetworkFile(file)
			if e != nil {
				return e
			}
			input, e = na.Read(f)
			ce := f.Close()
			if e != nil || ce != nil {
				return networkError("invalid_report")
			}
		} else {
			id, _ = c.Flags().GetInt64("id")
			if !c.Flags().Changed("id") || id <= 0 {
				return networkError("positive_assessment_id_required")
			}
		}
		f, e := regularNetworkFile(path)
		if e != nil {
			return e
		}
		if e = f.Close(); e != nil {
			return networkError("cannot_close_database_file")
		}
		// Absolute ordinary paths avoid SQLite URI/DSN options being supplied as flags.
		path, e = filepath.Abs(path)
		if e != nil {
			return networkError("invalid_database_path")
		}
		db, e := store.Open(path)
		if e != nil {
			return networkError("database_open_failed")
		}
		defer db.Close()
		var result any
		if c.Name() == "import" {
			result, e = db.ImportNetworkAssessment(tenant, asset, input)
		} else {
			var a *store.NetworkAssessment
			a, e = db.GetNetworkAssessment(id, tenant)
			if e == nil && a == nil {
				return networkError("assessment_not_found")
			}
			result = a
		}
		if e != nil {
			return networkError("assessment_store_failed")
		}
		if e = json.NewEncoder(c.OutOrStdout()).Encode(result); e != nil {
			return networkError("output_failed_commit_may_have_succeeded")
		}
		return nil
	}
	imp := &cobra.Command{Use: "import", SilenceUsage: true, SilenceErrors: true, Short: "Persist a report against an existing tenant-owned asset", RunE: run}
	imp.Flags().Int64("asset", 0, "existing asset ID (required)")
	imp.Flags().String("file", "", "explicit bounded JSON report file (required)")
	show := &cobra.Command{Use: "show", SilenceUsage: true, SilenceErrors: true, Short: "Read complete private evidence within the supplied tenant", RunE: run}
	show.Flags().Int64("id", 0, "assessment record ID (required)")
	group.AddCommand(imp, show)
	addNetworkDriftCommands(group)
	return group
}
func init() { rootCmd.AddCommand(newNetworkAssessmentCommand()) }
