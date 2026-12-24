// chain_checkpoint.go implements off-host checkpointing: periodically record the
// primary ledger's head (block hash at a height) into a SECOND, independent
// SaintChain "notary" on another host. Even an attacker with full control of the
// primary host can't silently rewrite history — the notary holds an immutable,
// off-host copy of what the head WAS, and checkpoint-verify catches any divergence.
package cmd

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/spf13/cobra"
)

// httpGetJSON fetches url and decodes the JSON body into out.
func httpGetJSON(url string, out any) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// primaryHead returns the primary ledger's current height and head block hash.
func primaryHead(primary string) (uint64, string, error) {
	var s struct {
		Height          uint64 `json:"height"`
		LatestBlockHash string `json:"latest_block_hash"`
	}
	err := httpGetJSON(strings.TrimRight(primary, "/")+"/api/v1/chain/status", &s)
	return s.Height, s.LatestBlockHash, err
}

// primaryBlockHash returns the primary ledger's block hash at the given height.
func primaryBlockHash(primary string, height uint64) (string, error) {
	var b struct {
		BlockHash string `json:"block_hash"`
	}
	err := httpGetJSON(fmt.Sprintf("%s/api/v1/blocks/%d", strings.TrimRight(primary, "/"), height), &b)
	return b.BlockHash, err
}

var chainCheckpointCmd = &cobra.Command{
	Use:   "checkpoint",
	Short: "Record the primary ledger's head into an off-host notary (tamper-proof anchor)",
	RunE: func(cmd *cobra.Command, args []string) error {
		primary, _ := cmd.Flags().GetString("chain-endpoint")
		notaryURL, _ := cmd.Flags().GetString("to")
		if primary == "" || notaryURL == "" {
			return fmt.Errorf("both --chain-endpoint (primary daemon) and --to (off-host notary) are required")
		}
		height, headHash, err := primaryHead(primary)
		if err != nil {
			return fmt.Errorf("reading primary head: %w", err)
		}
		raw, err := hex.DecodeString(headHash)
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("primary returned a malformed head hash %q", headHash)
		}
		var h [32]byte
		copy(h[:], raw)
		notary := chain.Remote(notaryURL)
		if err := notary.Append(fmt.Sprintf("checkpoint:%d", height), chain.RecordCustody, h, "zds", time.Now().Unix()); err != nil {
			return fmt.Errorf("recording checkpoint to notary: %w", err)
		}
		fmt.Printf("[+] checkpointed primary head (height %d, %s…) to off-host notary %s\n", height, headHash[:16], notaryURL)
		return nil
	},
}

var chainCheckpointVerifyCmd = &cobra.Command{
	Use:   "checkpoint-verify",
	Short: "Verify the primary's block at a checkpointed height matches the off-host notary",
	RunE: func(cmd *cobra.Command, args []string) error {
		primary, _ := cmd.Flags().GetString("chain-endpoint")
		notaryURL, _ := cmd.Flags().GetString("to")
		height, _ := cmd.Flags().GetUint64("height")
		if primary == "" || notaryURL == "" {
			return fmt.Errorf("both --chain-endpoint and --to are required")
		}
		// What the off-host notary immutably recorded for this height.
		notaryHash, found, err := chain.Remote(notaryURL).LookupHash(fmt.Sprintf("checkpoint:%d", height))
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("no off-host checkpoint for height %d (not recorded, or notary hasn't sealed it yet)", height)
		}
		// What the primary's block at that height hashes to NOW.
		curHashHex, err := primaryBlockHash(primary, height)
		if err != nil {
			return fmt.Errorf("reading primary block %d: %w", height, err)
		}
		notaryHex := hex.EncodeToString(notaryHash[:])
		if notaryHex == curHashHex {
			fmt.Printf("[+] height %d verified against off-host notary ✓ (%s…)\n", height, curHashHex[:16])
			return nil
		}
		fmt.Printf("[!] REWRITE DETECTED at height %d:\n    notary (off-host): %s\n    primary (now):     %s\n", height, notaryHex, curHashHex)
		os.Exit(1)
		return nil
	},
}

func init() {
	chainCheckpointCmd.Flags().String("to", "", "off-host notary SaintChain daemon URL (e.g. http://10.0.0.9:7433)")
	chainCheckpointVerifyCmd.Flags().String("to", "", "off-host notary SaintChain daemon URL")
	chainCheckpointVerifyCmd.Flags().Uint64("height", 0, "block height to verify against the notary")
	chainCmd.AddCommand(chainCheckpointCmd, chainCheckpointVerifyCmd)
}
