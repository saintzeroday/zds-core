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

		tenants, err := db.ListTenants()
		if err != nil {
			return err
		}
		tenantIDs := make([]int64, 0, len(tenants)+1)
		seenTenant := make(map[int64]bool)
		for _, t := range tenants {
			if !seenTenant[t.ID] {
				seenTenant[t.ID] = true
				tenantIDs = append(tenantIDs, t.ID)
			}
		}
		if !seenTenant[1] {
			tenantIDs = append(tenantIDs, 1)
		}

		seenAuditIDs := make(map[string]bool)
		var checked, ok, mismatched, missing, deleted int
		for _, tid := range tenantIDs {
			rows, err := db.ListAuditEvents(tid, 0)
			if err != nil {
				return err
			}
			for _, r := range rows {
				checked++
				recID := fmt.Sprintf("audit:%d", r.ID)
				seenAuditIDs[recID] = true
				evt := &auditlog.AuditEvent{
					TenantID: r.TenantID, Timestamp: r.Timestamp, Action: auditlog.UserAction(r.Action),
					UserID: r.UserID, Username: r.Username, IPAddress: r.IPAddress,
					Resource: r.Resource, ResourceID: r.ResourceID, Detail: r.Detail, Success: r.Success,
				}
				recomputedV2 := chain.Hash([]byte(auditlog.AnchorContent(evt, r.Metadata)))
				recomputedV1 := chain.Hash([]byte(auditlog.AnchorContentV1(evt, r.Metadata)))
				anchored, found, lerr := anchor.LookupHash(recID)
				if lerr != nil {
					return lerr
				}
				switch {
				case !found:
					missing++
					fmt.Printf("  [missing] %s not anchored in the ledger\n", recID)
				case anchored != recomputedV2 && anchored != recomputedV1:
					mismatched++
					fmt.Printf("  [TAMPERED] %s — SQLite row no longer matches the ledger\n", recID)
				default:
					ok++
				}
			}
		}

		// Reverse check: detect audit rows anchored in the ledger that were deleted from SQLite.
		if lister, canList := anchor.(chain.RecordLister); canList {
			anchoredIDs, lerr := lister.ListRecordIDs("audit:")
			if lerr != nil {
				return lerr
			}
			for _, recID := range anchoredIDs {
				if !seenAuditIDs[recID] {
					deleted++
					fmt.Printf("  [DELETED] %s exists in ledger but is missing from SQLite\n", recID)
				}
			}
		}

		fmt.Printf("\nchecked %d audit events across %d tenant(s): %d verified ✓, %d TAMPERED, %d deleted, %d not anchored\n",
			checked, len(tenantIDs), ok, mismatched, deleted, missing)
		if mismatched > 0 || deleted > 0 || missing > 0 {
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
