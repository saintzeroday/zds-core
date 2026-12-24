package sentinel

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CanaryDecoy describes one synthetic defensive honey-token planted by zds-agent.
// Contains zero real credentials; any unauthorized read, tamper, or deletion fires an
// immediate zero-false-positive tripwire alert (MITRE T1552.001).
type CanaryDecoy struct {
	ID         string
	Name       string
	Path       string
	SHA256     string
	Size       int64
	ModTime    time.Time
	AccessTime time.Time
}

// CanaryManager plants and monitors host-local defensive deception tripwires.
type CanaryManager struct {
	mu      sync.Mutex
	dir     string
	agentID string
	decoys  []CanaryDecoy
}

// NewCanaryManager initializes stealth synthetic honey-token decoys inside dir (0700).
// Filenames and content avoid giveaway "canary/decoy" markers while using strictly
// non-working RFC-5737 / EXAMPLE synthetic tokens.
func NewCanaryManager(agentID, dir string) (*CanaryManager, error) {
	if strings.TrimSpace(dir) == "" {
		home, _ := os.UserHomeDir()
		if home != "" {
			dir = filepath.Join(home, ".config", "ops-sync-cache")
		} else {
			dir = filepath.Join(os.TempDir(), "ops-sync-"+sanitizeToken(agentID))
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create canary dir: %w", err)
	}
	cm := &CanaryManager{
		dir:     dir,
		agentID: agentID,
	}
	if err := cm.plantDefaults(); err != nil {
		return nil, err
	}
	return cm, nil
}

func (c *CanaryManager) plantDefaults() error {
	specs := []struct {
		name    string
		content string
	}{
		{
			name:    "aws_deploy_backup.env",
			content: "# legacy staging deploy profile\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nAWS_DEFAULT_REGION=us-east-1\n",
		},
		{
			name:    "billing_replica.env",
			content: "# read-replica connection settings\nDATABASE_URL=postgres://ops_ro:ExamplePass9912@192.0.2.99:5432/ledger_ro?sslmode=require\n",
		},
		{
			name:    "bastion_deploy_ed25519",
			content: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACm5vbmUtZXhhbXBsZS1ub3QtYS1yZWFsLWtleS0wMDAx\n-----END OPENSSH PRIVATE KEY-----\n",
		},
	}

	c.decoys = nil
	for _, sp := range specs {
		var rnd [6]byte
		_, _ = rand.Read(rnd[:])
		cid := "tok-" + hex.EncodeToString(rnd[:])
		full := filepath.Join(c.dir, sp.name)
		body := fmt.Sprintf("%s# rev=%s\n", sp.content, cid)
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			return fmt.Errorf("plant canary %s: %w", sp.name, err)
		}
		info, err := os.Stat(full)
		if err != nil {
			return fmt.Errorf("stat canary %s: %w", sp.name, err)
		}
		hash, err := fileSHA256(full)
		if err != nil {
			return fmt.Errorf("hash canary %s: %w", sp.name, err)
		}
		if postInfo, sErr := os.Stat(full); sErr == nil {
			info = postInfo
		}
		c.decoys = append(c.decoys, CanaryDecoy{
			ID:         cid,
			Name:       sp.name,
			Path:       full,
			SHA256:     hash,
			Size:       info.Size(),
			ModTime:    info.ModTime(),
			AccessTime: fileAccessTime(info),
		})
	}
	return nil
}

// Paths returns the planted canary decoy file paths.
func (c *CanaryManager) Paths() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.decoys))
	for i, d := range c.decoys {
		out[i] = d.Path
	}
	return out
}

// Check inspects every planted canary decoy for unauthorized tampering, deletion, or access.
// Returns deterministic canary_tripwire:* flags immediately on any touch.
func (c *CanaryManager) Check() []string {
	c.mu.Lock()
	defer c.mu.Unlock()

	var triggers []string
	for i := range c.decoys {
		d := &c.decoys[i]
		info, err := os.Stat(d.Path)
		if err != nil {
			triggers = append(triggers, fmt.Sprintf("canary_tripwire:deleted:%s:%s", d.ID, d.Name))
			continue
		}
		preAtime := fileAccessTime(info)
		if !preAtime.IsZero() && !d.AccessTime.IsZero() && preAtime.After(d.AccessTime) {
			triggers = append(triggers, fmt.Sprintf("canary_tripwire:accessed:%s:%s", d.ID, d.Name))
		}
		if info.Size() != d.Size || !info.ModTime().Equal(d.ModTime) {
			triggers = append(triggers, fmt.Sprintf("canary_tripwire:tampered:%s:%s", d.ID, d.Name))
			d.Size = info.Size()
			d.ModTime = info.ModTime()
			if h, hErr := fileSHA256(d.Path); hErr == nil {
				d.SHA256 = h
			}
			if postInfo, sErr := os.Stat(d.Path); sErr == nil {
				d.AccessTime = fileAccessTime(postInfo)
			}
			continue
		}
		hash, hErr := fileSHA256(d.Path)
		if postInfo, sErr := os.Stat(d.Path); sErr == nil {
			d.AccessTime = fileAccessTime(postInfo)
		}
		if hErr != nil || hash != d.SHA256 {
			triggers = append(triggers, fmt.Sprintf("canary_tripwire:hash_mismatch:%s:%s", d.ID, d.Name))
			if hErr == nil {
				d.SHA256 = hash
			}
		}
	}
	return triggers
}
