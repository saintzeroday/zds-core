package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/chain"
	na "github.com/saintzeroday/zds-core/connector/networkassurance"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func networkIDs(s string, empty bool) ([]int64, error) {
	ids := []int64{}
	seen := map[int64]bool{}
	if s == "" && empty {
		return ids, nil
	}
	for _, part := range strings.Split(s, ",") {
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 || seen[id] || len(ids) >= assessment.MaxAssets {
			return nil, networkError("invalid_identity_list")
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, nil
}

func addNetworkDriftCommands(group *cobra.Command) {
	prove := &cobra.Command{Use: "prove", Short: "Compare selected local report inventories and export custody Proof", SilenceUsage: true, SilenceErrors: true}
	for _, f := range []string{"scope", "baseline-reports", "reports", "ledger"} {
		prove.Flags().String(f, "", "explicit local "+f+" (required)")
	}
	prove.Flags().Int64("baseline-at", 0, "trusted baseline observation Unix seconds")
	prove.Flags().Int64("observed-at", 0, "trusted later observation Unix seconds")
	prove.RunE = func(c *cobra.Command, args []string) error {
		if len(args) != 0 {
			return networkError("unexpected_arguments")
		}
		for _, f := range []string{"db", "tenant", "scope", "baseline-reports", "reports", "ledger", "baseline-at", "observed-at"} {
			if !c.Flags().Changed(f) {
				return networkError("explicit_proof_scope_required")
			}
		}
		tenant, _ := c.Flags().GetInt64("tenant")
		if tenant <= 0 {
			return networkError("positive_tenant_required")
		}
		getIDs := func(name string, empty bool) ([]int64, error) {
			s, _ := c.Flags().GetString(name)
			return networkIDs(s, empty)
		}
		scope, e := getIDs("scope", false)
		if e != nil {
			return e
		}
		before, e := getIDs("baseline-reports", true)
		if e != nil {
			return e
		}
		after, e := getIDs("reports", true)
		if e != nil {
			return e
		}
		bt, _ := c.Flags().GetInt64("baseline-at")
		ct, _ := c.Flags().GetInt64("observed-at")
		path, _ := c.Flags().GetString("db")
		f, e := regularNetworkFile(path)
		if e != nil {
			return e
		}
		if f.Close() != nil {
			return networkError("cannot_close_database_file")
		}
		path, e = filepath.Abs(path)
		if e != nil {
			return networkError("invalid_database_path")
		}
		ledger, _ := c.Flags().GetString("ledger")
		if !explicitLocalPath(ledger) {
			return networkError("explicit_local_ledger_required")
		}
		// Caller explicitly supplies an existing private directory. No default chain,
		// implicit user configuration, remote endpoint or report-selected path.
		info, e := os.Lstat(ledger)
		if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return networkError("private_local_ledger_directory_required")
		}
		db, e := store.Open(path)
		if e != nil {
			return networkError("database_open_failed")
		}
		defer db.Close()
		// Validate reports and comparison before opening/creating signing state.
		b, _, e := db.NetworkSnapshot(tenant, scope, before, bt)
		if e != nil {
			return networkError("invalid_baseline")
		}
		current, _, e := db.NetworkSnapshot(tenant, scope, after, ct)
		if e != nil {
			return networkError("invalid_current_snapshot")
		}
		if _, e = assessment.Compare(b, current); e != nil {
			return networkError("invalid_comparison")
		}
		a, e := chain.Open(ledger)
		if e != nil {
			return networkError("ledger_open_failed")
		}
		defer a.(interface{ Close() error }).Close()
		p, e := db.ProveNetworkDrift(tenant, scope, before, after, bt, ct, a)
		if e != nil {
			return networkError("proof_verification_failed")
		}
		if e = json.NewEncoder(c.OutOrStdout()).Encode(p); e != nil {
			return networkError("output_failed_proof_may_be_anchored")
		}
		return nil
	}
	verify := &cobra.Command{Use: "verify", Short: "Validate portable report Proof with explicit offline trust pins", SilenceUsage: true, SilenceErrors: true}
	for _, f := range []string{"file", "baseline", "snapshot", "key", "scope"} {
		verify.Flags().String(f, "", "explicit trusted "+f+" (required)")
	}
	verify.RunE = func(c *cobra.Command, args []string) error {
		if len(args) != 0 {
			return networkError("unexpected_arguments")
		}
		for _, f := range []string{"file", "tenant", "baseline", "snapshot", "key", "scope"} {
			if !c.Flags().Changed(f) {
				return networkError("explicit_verification_pins_required")
			}
		}
		tenant, _ := c.Flags().GetInt64("tenant")
		get := func(n string) string { s, _ := c.Flags().GetString(n); return s }
		scope, e := networkIDs(get("scope"), false)
		if e != nil {
			return e
		}
		key, e := hex.DecodeString(get("key"))
		if e != nil {
			return networkError("invalid_signing_key")
		}
		f, e := regularNetworkFile(get("file"))
		if e != nil {
			return e
		}
		raw, e := io.ReadAll(io.LimitReader(f, store.MaxNetworkDriftBytes+2))
		ce := f.Close()
		if e != nil || ce != nil {
			return networkError("proof_read_failed")
		}
		// The writer emits exactly one newline; no other noncanonical encoding passes.
		raw = bytes.TrimSuffix(raw, []byte("\n"))
		expect := assessment.Expectations{TenantID: tenant, Source: na.Source, BaselineID: get("baseline"), SnapshotID: get("snapshot")}
		if e = store.VerifyNetworkDrift(raw, expect, key); e != nil {
			return networkError("invalid_proof")
		}
		var p store.NetworkDriftProof
		if json.Unmarshal(raw, &p) != nil {
			return networkError("invalid_proof")
		}
		// Explicit resource selection is independently checked against both snapshots.
		actual := map[int64]bool{}
		for _, id := range scope {
			actual[id] = true
		}
		if len(scope) != len(p.Current.Scope) {
			return networkError("resource_scope_mismatch")
		}
		for _, id := range p.Current.Scope {
			if !actual[id] {
				return networkError("resource_scope_mismatch")
			}
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(map[string]any{"verified": true, "kind": "report_inventory_custody", "remediation_verified": false})
	}
	group.AddCommand(prove, verify)
}
