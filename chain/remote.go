package chain

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// remote is an Anchor backed by a separate SaintChain daemon over HTTP. This is
// the tamper-PROOF deployment: the daemon (and the signing key) run as their own
// locked-down process/owner, so an attacker who compromises ZDS Core can anchor
// but cannot rewrite ledger history. Wire it with serve --chain-endpoint.
type remote struct {
	base   string
	client *http.Client
}

// Remote returns an Anchor that POSTs content hashes to a SaintChain daemon's
// HTTP API at endpoint (e.g. http://127.0.0.1:7433).
func Remote(endpoint string) Anchor {
	return &remote{
		base:   strings.TrimRight(endpoint, "/"),
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

// Append POSTs the record to the daemon's /api/v1/entries.
func (r *remote) Append(recordID string, rt RecordType, h [32]byte, org string, ts int64) error {
	body, _ := json.Marshal(map[string]any{
		"entries": []map[string]any{{
			"record_id":    recordID,
			"record_type":  rt.String(),
			"content_hash": hex.EncodeToString(h[:]),
			"org_id":       org,
			"timestamp":    ts,
		}},
	})
	resp, err := r.client.Post(r.base+"/api/v1/entries", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("saintchain entries: HTTP %d", resp.StatusCode)
	}
	return nil
}

// Verify calls the daemon's /api/v1/chain/verify.
func (r *remote) Verify() (bool, int64, error) {
	resp, err := r.client.Get(r.base + "/api/v1/chain/verify")
	if err != nil {
		return false, -1, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return false, -1, fmt.Errorf("saintchain chain/verify: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Valid    bool    `json:"valid"`
		BrokenAt *uint64 `json:"broken_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, -1, err
	}
	brokenAt := int64(-1)
	if out.BrokenAt != nil {
		brokenAt = int64(*out.BrokenAt)
	}
	return out.Valid, brokenAt, nil
}

// LookupHash fetches the daemon's anchored hash for recordID (404 -> not found).
func (r *remote) LookupHash(recordID string) ([32]byte, bool, error) {
	resp, err := r.client.Get(r.base + "/api/v1/entries/" + recordID)
	if err != nil {
		return [32]byte{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return [32]byte{}, false, nil
	}
	if resp.StatusCode/100 != 2 {
		return [32]byte{}, false, fmt.Errorf("saintchain entries/%s: HTTP %d", recordID, resp.StatusCode)
	}
	var out struct {
		ContentHash string `json:"content_hash"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return [32]byte{}, false, err
	}
	b, err := hex.DecodeString(out.ContentHash)
	if err != nil || len(b) != 32 {
		return [32]byte{}, false, fmt.Errorf("saintchain returned malformed content_hash for %s", recordID)
	}
	var h [32]byte
	copy(h[:], b)
	return h, true, nil
}

// Enabled reports the remote daemon anchor is active.
func (r *remote) Enabled() bool { return true }
