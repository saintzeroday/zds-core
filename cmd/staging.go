package cmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/pkg/proof"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newStagingCommand()) }
func newStagingCommand() *cobra.Command {
	c := &cobra.Command{Use: "staging", Short: "Operate the isolated staging profile", SilenceErrors: true, SilenceUsage: true}
	addProductionBackupCommands(c)
	initCmd := &cobra.Command{Use: "init", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		root, _ := c.Flags().GetString("dir")
		admission, _ := c.Flags().GetString("graph-admission")
		pin, _ := c.Flags().GetString("graph-sha256")
		listen, _ := c.Flags().GetString("listen")
		target, _ := c.Flags().GetString("target")
		if _, e := stagingRoot(filepath.Join(root, "staging.json")); e != nil {
			return e
		}
		entries, e := os.ReadDir(root)
		if e != nil || len(entries) != 0 {
			return stagingDenied()
		}
		raw, e := os.ReadFile(admission)
		if e != nil || validateStagingAdmission(raw, pin) != nil {
			return stagingDenied()
		}
		cfg := stagingConfig{Version: "staging-v1", Environment: "staging-local", TenantID: 1, Listen: listen, Target: target, GraphSHA: pin, MaxDataBytes: 256 << 20, Imports: map[string]string{"staging-nmap": "192.0.2.10", "staging-network-assurance": "192.0.2.20"}}
		if !stagingAddress(listen) || !stagingAddress(target) || listen == target {
			return stagingDenied()
		}
		for _, n := range []string{"evidence", "ledger"} {
			if e = os.Mkdir(filepath.Join(root, n), 0700); e != nil {
				return e
			}
		}
		key := make([]byte, 32)
		if _, e = rand.Read(key); e != nil {
			return e
		}
		if e = stagingWriteBytes(filepath.Join(root, "issuer.key"), key); e != nil {
			return e
		}
		if e = stagingWriteBytes(filepath.Join(root, "admission.json"), raw); e != nil {
			return e
		}
		st := stagingState{Enabled: true, DisabledPrincipals: map[string]bool{}, Revoked: map[string]bool{}, DisabledConnectors: map[string]bool{}, Failures: map[string]int{}, Last: map[string]string{}}
		if e = stagingWrite(filepath.Join(root, "trust.json"), stagingTrust{GraphSHA: cfg.GraphSHA, Artifacts: map[string]string{}, SigningKeys: map[string][]byte{}, Remediations: map[string]proof.Expectations{}}); e != nil {
			return e
		}
		if e = stagingWrite(filepath.Join(root, "state.json"), st); e != nil {
			return e
		}
		if e = stagingWrite(filepath.Join(root, "staging.json"), cfg); e != nil {
			return e
		}
		if e = stagingWriteBytes(filepath.Join(root, "target.json"), []byte(`{"secure":true}`)); e != nil {
			return e
		}
		if e = issueStaging(root, cfg); e != nil {
			return e
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(map[string]string{"initialized": "staging-local"})
	}}
	initCmd.Flags().String("dir", "", "empty private disposable data directory")
	initCmd.Flags().String("graph-admission", "", "actual existing Graph decision")
	initCmd.Flags().String("graph-sha256", "", "trusted decision hash")
	initCmd.Flags().String("listen", "127.0.0.1:18443", "private API address")
	initCmd.Flags().String("target", "127.0.0.1:18444", "disposable fixture address")
	c.AddCommand(initCmd)
	for _, name := range []string{"check", "serve", "issue", "export"} {
		name := name
		sub := &cobra.Command{Use: name, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			path, _ := cmd.Flags().GetString("config")
			root, e := stagingRoot(path)
			if e != nil {
				return e
			}
			cfg, e := loadStagingConfig(path)
			if e != nil {
				return e
			}
			raw, e := stagingPrivate(filepath.Join(root, "admission.json"), 65536)
			if e != nil || validateStagingAdmission(raw, cfg.GraphSHA) != nil {
				return stagingDenied()
			}
			if name == "check" {
				_, e = loadStagingState(root)
				if e != nil {
					return e
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]bool{"valid": true})
			}
			unlock, e := lockStaging(root)
			if e != nil {
				return e
			}
			defer unlock()
			switch name {
			case "issue":
				return issueStaging(root, cfg)
			case "export":
				return exportStaging(root, cfg)
			case "serve":
				s, e := newStagingRuntime(root, cfg)
				if e != nil {
					return e
				}
				defer s.close()
				ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
				defer cancel()
				return s.serve(ctx)
			}
			return stagingDenied()
		}}
		sub.Flags().String("config", "", "private staging.json path")
		c.AddCommand(sub)
	}
	verify := &cobra.Command{Use: "verify", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		artifact, _ := c.Flags().GetString("artifact")
		pins, _ := c.Flags().GetString("pins")
		a, e := os.Open(artifact)
		if e != nil {
			return e
		}
		defer a.Close()
		b, e := io.ReadAll(io.LimitReader(a, (32<<20)+1))
		if e != nil {
			return e
		}
		if len(b) > 32<<20 {
			return stagingDenied()
		}
		p, e := os.ReadFile(pins)
		if e != nil {
			return e
		}
		if e = verifyStagingExport(b, p); e != nil {
			return e
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(map[string]bool{"verified": true, "production_ready": false})
	}}
	verify.Flags().String("artifact", "", "exported staging evidence")
	verify.Flags().String("pins", "", "separately trusted pins")
	c.AddCommand(verify)
	return c
}
func validateStagingAdmission(raw []byte, pin string) error {
	var a struct {
		Disposition string `json:"disposition"`
		Capability  string `json:"capability"`
		Owners      []any  `json:"owners"`
	}
	sum := sha256.Sum256(raw)
	if len(raw) > 65536 || json.Unmarshal(raw, &a) != nil || a.Disposition != "ALLOW" || a.Capability != "ZDS Core" || len(a.Owners) != 0 || hex.EncodeToString(sum[:]) != pin {
		return stagingDenied()
	}
	return nil
}
func issueStaging(root string, cfg stagingConfig) error {
	db, e := store.Open(filepath.Join(root, "core.sqlite"))
	if e != nil {
		return e
	}
	defer db.Close()
	s := &stagingRuntime{root: root, cfg: cfg, db: db}
	if e = s.makeIdentity(); e != nil {
		return e
	}
	for _, id := range []int64{1, 2, 3, 4} {
		issuer, ok := s.identity.(*auth.StagingVerifier)
		if !ok {
			return stagingDenied()
		}
		token, e := issuer.Issue(context.Background(), id, 15*time.Minute)
		if e != nil {
			return e
		}
		if e = stagingWriteBytes(filepath.Join(root, fmt.Sprintf("principal-%d.jwt", id)), []byte(token)); e != nil {
			return e
		}
	}
	return nil
}
