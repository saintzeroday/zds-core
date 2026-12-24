package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/operator"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newOperatorCommand()) }

func operatorError() error { return errors.New("local operator request denied or incomplete") }

// This explicit local entrypoint never opens the global/default application DB.
// A new start workspace must be empty and private; later invocations reuse it.
// Policy is supplied afresh by the trusted CLI caller, never adopted from rows.
func newOperatorCommand() *cobra.Command {
	g := &cobra.Command{Use: "operator", Short: "One bounded local public-fixture diagnostic", SilenceUsage: true, SilenceErrors: true}
	for _, name := range []string{"start", "approve", "resume", "status", "deny"} {
		c := &cobra.Command{Use: name, Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true}
		for _, flag := range []string{"workspace", "task", "not-before", "expires-at"} {
			c.Flags().String(flag, "", "explicit trusted local "+flag)
		}
		c.Flags().Int64("tenant", 0, "explicit tenant")
		c.Flags().Int64("execution", 0, "existing execution ID")
		c.Flags().Bool("allow", false, "host allows this fixed diagnostic")
		c.Flags().Bool("approval", true, "require a separate host approval")
		c.Flags().String("actor", "", "local host actor assertion; not remote authentication")
		c.Flags().String("approval-expires", "", "approval expiry RFC3339")
		c.RunE = func(c *cobra.Command, _ []string) error {
			get := func(n string) string { s, _ := c.Flags().GetString(n); return s }
			for _, flag := range []string{"workspace", "task", "not-before", "expires-at", "tenant", "allow"} {
				if !c.Flags().Changed(flag) {
					return operatorError()
				}
			}
			tenant, _ := c.Flags().GetInt64("tenant")
			id, _ := c.Flags().GetInt64("execution")
			before, e := time.Parse(time.RFC3339Nano, get("not-before"))
			if e != nil {
				return operatorError()
			}
			expires, e := time.Parse(time.RFC3339Nano, get("expires-at"))
			if e != nil {
				return operatorError()
			}
			root := get("workspace")
			if !filepath.IsAbs(root) || filepath.Clean(root) != root {
				return operatorError()
			}
			info, e := os.Lstat(root)
			if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
				return operatorError()
			}
			resolved, e := filepath.EvalSymlinks(root)
			if e != nil || resolved != root {
				return operatorError()
			}
			if name == "start" {
				entries, e := os.ReadDir(root)
				if e != nil || len(entries) != 0 {
					return operatorError()
				}
				if e = os.Mkdir(filepath.Join(root, "tools"), 0700); e != nil {
					return operatorError()
				}
				if e = os.Mkdir(filepath.Join(root, "ledger"), 0700); e != nil {
					return operatorError()
				}
			} else if id <= 0 {
				return operatorError()
			}
			// Reject symlink/special-file substitutions before opening local state.
			for _, n := range []string{"tools", "ledger"} {
				i, e := os.Lstat(filepath.Join(root, n))
				if e != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 {
					return operatorError()
				}
			}
			dbfile := filepath.Join(root, "operator.sqlite")
			if name != "start" {
				i, e := os.Lstat(dbfile)
				if e != nil || !i.Mode().IsRegular() {
					return operatorError()
				}
			}
			db, e := store.Open(dbfile)
			if e != nil {
				return operatorError()
			}
			defer db.Close()
			a, e := chain.Open(filepath.Join(root, "ledger"))
			if e != nil {
				return operatorError()
			}
			defer a.(interface{ Close() error }).Close()
			b, e := execution.NewLocalFixtureBackend(filepath.Join(root, "tools"))
			if e != nil {
				return operatorError()
			}
			allow, _ := c.Flags().GetBool("allow")
			approval, _ := c.Flags().GetBool("approval")
			h, e := operator.NewDiagnosticHost(db, operator.DiagnosticConfig{TenantID: tenant, TaskID: get("task"), Principal: "local-owner", Subject: "local-operator", Approver: "local-reviewer", NotBefore: before, ExpiresAt: expires, Allow: allow, RequireApproval: approval}, b, a.(chain.ProofExporter))
			if e != nil {
				return operatorError()
			}
			var r *operator.DiagnosticRun
			if name == "start" {
				r, e = h.Start(c.Context(), operator.DiagnosticIntent)
			} else {
				r, e = h.Open(c.Context(), id)
			}
			if e != nil {
				return operatorError()
			}
			switch name {
			case "approve":
				end, err := time.Parse(time.RFC3339Nano, get("approval-expires"))
				if err != nil {
					return operatorError()
				}
				e = h.Approve(c.Context(), r, get("actor"), end)
			case "resume":
				_, e = r.Resume(c.Context())
			case "deny":
				e = h.Deny(c.Context(), r)
			}
			if e != nil {
				return operatorError()
			}
			view, e := r.Snapshot(c.Context())
			if e != nil {
				return operatorError()
			}
			if e = json.NewEncoder(c.OutOrStdout()).Encode(view); e != nil {
				return operatorError()
			}
			if view.Status == "failed" {
				return operatorError()
			}
			return nil
		}
		g.AddCommand(c)
	}
	v := &cobra.Command{Use: "verify", Short: "Verify diagnostic custody offline with independent pins", Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true}
	for _, flag := range []string{"receipt", "task", "key"} {
		v.Flags().String(flag, "", "explicit trusted "+flag)
	}
	v.Flags().Int64("tenant", 0, "explicit trusted tenant")
	v.RunE = func(c *cobra.Command, _ []string) error {
		get := func(n string) string { s, _ := c.Flags().GetString(n); return s }
		tenant, _ := c.Flags().GetInt64("tenant")
		key, e := hex.DecodeString(get("key"))
		if e != nil {
			return operatorError()
		}
		f, e := regularNetworkFile(get("receipt"))
		if e != nil {
			return operatorError()
		}
		defer f.Close()
		raw, e := io.ReadAll(io.LimitReader(f, (2<<20)+2))
		if e != nil {
			return operatorError()
		}
		if e = operator.VerifyDiagnosticReceipt(bytes.TrimSuffix(raw, []byte("\n")), tenant, get("task"), key); e != nil {
			return operatorError()
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(map[string]any{"verified": true, "kind": "local_diagnostic_custody", "remediation_verified": false, "classification": operator.DiagnosticClassification})
	}
	g.AddCommand(v)
	return g
}
