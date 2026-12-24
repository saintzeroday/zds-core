// chain.go implements the "zds-core chain" commands for inspecting and verifying
// the immutable tamper-evidence ledger (SaintChain): whole-chain verification and
// per-record tamper detection (recompute a record's hash from SQLite and compare
// it to what the ledger immutably holds).
package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/saintzeroday/zds-core/auditlog"
	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

// openAnchor returns the anchor the chain commands operate on: the remote
// SaintChain daemon if --chain-endpoint is set, else the embedded ledger dir
// (flag, else beside the DB).
func openAnchor(cmd *cobra.Command) (chain.Anchor, error) {
	if ep, _ := cmd.Flags().GetString("chain-endpoint"); ep != "" {
		return chain.Remote(ep), nil
	}
	return chain.Open(chainDirDefault(cmd))
}

// chainDirDefault resolves the embedded ledger dir (flag, else beside the DB).
func chainDirDefault(cmd *cobra.Command) string {
	dir, _ := cmd.Flags().GetString("chain-dir")
	if dir == "" {
		dir = filepath.Join(filepath.Dir(dbPath), "zds-chain")
	}
	return dir
}

var chainCmd = &cobra.Command{
	Use:   "chain",
	Short: "Inspect and verify the immutable tamper-evidence ledger",
}

var chainVerifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify the whole ledger's internal integrity (hash chain + signatures)",
	RunE: func(cmd *cobra.Command, args []string) error {
		anchor, err := openAnchor(cmd)
		if err != nil {
			return err
		}
		valid, brokenAt, err := anchor.Verify()
		if err != nil {
			return err
		}
		if valid {
			fmt.Println("[+] ledger verified: chain intact, all blocks hash-linked and signed")
			return nil
		}
		fmt.Printf("[!] LEDGER TAMPERED: chain broken at block %d\n", brokenAt)
		os.Exit(1)
		return nil
	},
}

var chainStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show ledger location and verification status",
	RunE: func(cmd *cobra.Command, args []string) error {
		anchor, err := openAnchor(cmd)
		if err != nil {
			return err
		}
		valid, brokenAt, err := anchor.Verify()
		if err != nil {
			return err
		}
		if ep, _ := cmd.Flags().GetString("chain-endpoint"); ep != "" {
			fmt.Printf("ledger:     remote %s\n", ep)
		} else {
			fmt.Printf("ledger dir: %s\n", chainDirDefault(cmd))
		}
		if valid {
			fmt.Println("status:     intact ✓")
		} else {
			fmt.Printf("status:     BROKEN at block %d ✗\n", brokenAt)
		}
		return nil
	},
}

var chainAuditVerifyCmd = &cobra.Command{
	Use:   "audit-verify",
	Short: "Detect tampering: recompute every audit event's hash and compare to the ledger",
	RunE: func(cmd *cobra.Command, args []string) error {
		db, err := store.Open(dbPath)
		if err != nil {
			return err
		}
		defer db.Close()
		anchor, err := openAnchor(cmd)
		if err != nil {
			return err
		}

		rows, err := db.ListAuditEvents(1, 100000)
		if err != nil {
			return err
		}
		var checked, ok, mismatched, missing int
		for _, r := range rows {
			checked++
			evt := &auditlog.AuditEvent{
				TenantID: r.TenantID, Action: auditlog.UserAction(r.Action), UserID: r.UserID,
				Resource: r.Resource, ResourceID: r.ResourceID, Detail: r.Detail, Success: r.Success,
			}
			recomputed := chain.Hash([]byte(auditlog.AnchorContent(evt, r.Metadata)))
			anchored, found, lerr := anchor.LookupHash(fmt.Sprintf("audit:%d", r.ID))
			if lerr != nil {
				return lerr
			}
			switch {
			case !found:
				missing++
				fmt.Printf("  [missing] audit:%d not anchored in the ledger\n", r.ID)
			case anchored != recomputed:
				mismatched++
				fmt.Printf("  [TAMPERED] audit:%d — SQLite row no longer matches the ledger\n", r.ID)
			default:
				ok++
			}
		}
		fmt.Printf("\nchecked %d audit events: %d verified ✓, %d TAMPERED, %d not anchored\n",
			checked, ok, mismatched, missing)
		if mismatched > 0 {
			os.Exit(1)
		}
		return nil
	},
}

func init() {
	chainCmd.PersistentFlags().String("chain-dir", "", "embedded ledger data dir (default: <db dir>/zds-chain)")
	chainCmd.PersistentFlags().String("chain-endpoint", "", "verify against a remote SaintChain daemon URL instead of the embedded ledger")
	chainCmd.AddCommand(chainVerifyCmd, chainStatusCmd, chainAuditVerifyCmd)
	rootCmd.AddCommand(chainCmd)
}
