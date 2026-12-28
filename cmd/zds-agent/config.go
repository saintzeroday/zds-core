package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"

	"github.com/saintzeroday/zds-core/pkg/secfile"
	"github.com/saintzeroday/zds-core/sentinel"
)

// Config holds all agent configuration.
type Config struct {
	ServerURL            string          `json:"server_url"`
	APIKey               string          `json:"api_key"`
	TenantSlug           string          `json:"tenant_slug"`
	EnrollSecret         string          `json:"enroll_secret"` // tenant enrollment token (required if the tenant sets one)
	HeartbeatSec         int             `json:"heartbeat_sec"`
	CollectSec           int             `json:"collect_sec"`
	AgentVersion         string          `json:"agent_version"`
	StateFilePath        string          `json:"state_file_path"`
	Insecure             bool            `json:"insecure"`
	ServerPin            string          `json:"server_pin"`
	Sentinel             sentinel.Config `json:"sentinel,omitempty"`
	SentinelWatchSec     int             `json:"sentinel_watch_sec,omitempty"`
	SentinelGossipListen string          `json:"sentinel_gossip_listen,omitempty"`
	SentinelGossipPeers  []string        `json:"sentinel_gossip_peers,omitempty"`
}

// AgentState persists between restarts (agent ID, tenant ID, token, mTLS client cert, authority key).
type AgentState struct {
	AgentID                 string `json:"agent_id"`
	TenantID                int64  `json:"tenant_id,omitempty"`
	Token                   string `json:"token"`
	SentinelAuthorityPubHex string `json:"sentinel_authority_pub_hex,omitempty"`
	ClientCert              string `json:"client_cert,omitempty"` // PEM, issued at enrollment (mTLS)
	ClientKey               string `json:"client_key,omitempty"`  // PEM
}

func agentStateFile() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "ZDS", "agent-state.json")
	}
	return filepath.Join("/var/lib/zds", "agent-state.json")
}

func loadState(path string) (*AgentState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var state AgentState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

// saveState writes the agent state (token, mTLS client key) owner-only; on
// Windows that is an explicit DACL, since file modes are ignored there and
// %ProgramData% grants Users read access by default.
func saveState(path string, state *AgentState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return secfile.Write(path, data)
}
