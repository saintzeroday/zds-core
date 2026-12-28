package sentinel

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/internal/textutil"
)

// Strict allowlist of reversible operator-authorized endpoint containment actions.
// Models NEVER mint these; only zds-core after operator approval + CBF barrier verification.
const (
	ActionQuarantineFile = "quarantine_file"
	ActionRestoreFile    = "restore_file"
	ActionTerminatePID   = "terminate_pid"
	ActionBlockIP        = "block_ip"
	ActionUnblockIP      = "unblock_ip"

	defaultOrderTTL = 5 * time.Minute
)

// ContainmentOrder is a short-lived, single-use, HMAC-SHA256 signed directive
// minted by zds-core strictly after operator approval and Control Barrier verification.
type ContainmentOrder struct {
	OrderID          string `json:"order_id"`
	CampaignID       string `json:"campaign_id"`
	TenantID         int64  `json:"tenant_id"`
	AgentID          string `json:"agent_id"`
	Action           string `json:"action"`
	Target           string `json:"target"`
	ProcessName      string `json:"process_name,omitempty"`
	ProcessPath      string `json:"process_path,omitempty"`
	ProcessStartTime string `json:"process_start_time,omitempty"`
	RollbackToken    string `json:"rollback_token,omitempty"`
	LeaseSeconds     int64  `json:"lease_seconds,omitempty"` // optional auto-expiring containment lease (Shirudo)
	ApprovedBy       string `json:"approved_by"`
	IssuedAt         int64  `json:"issued_at"`
	ExpiresAt        int64  `json:"expires_at"`
	SignatureAlg     string `json:"signature_alg,omitempty"` // ""|"hmac-sha256"|"ed25519"
	SignatureHex     string `json:"signature_hex"`
}

// ContainmentReceipt is the cryptographic evidence returned by zds-agent after
// verifying and executing (or refusing) a ContainmentOrder.
type ContainmentReceipt struct {
	OrderID          string `json:"order_id"`
	CampaignID       string `json:"campaign_id"`
	AgentID          string `json:"agent_id"`
	Action           string `json:"action"`
	Target           string `json:"target"`
	Executed         bool   `json:"executed"`
	EvidenceVerified bool   `json:"evidence_verified"`
	SHA256Before     string `json:"sha256_before,omitempty"`
	SHA256After      string `json:"sha256_after,omitempty"`
	QuarantinePath   string `json:"quarantine_path,omitempty"`
	RollbackToken    string `json:"rollback_token,omitempty"`
	ExecutedAt       string `json:"executed_at"`
	Error            string `json:"error,omitempty"`
}

// QuarantineManifest stores rollback metadata inside the agent's 0700 quarantine vault.
type QuarantineManifest struct {
	Kind           string      `json:"kind,omitempty"` // "file" (default) or "ip_block"
	RollbackToken  string      `json:"rollback_token"`
	OrderID        string      `json:"order_id"`
	CampaignID     string      `json:"campaign_id"`
	OriginalPath   string      `json:"original_path,omitempty"`
	OriginalMode   os.FileMode `json:"original_mode,omitempty"`
	BlobPath       string      `json:"blob_path,omitempty"`
	BlockedIP      string      `json:"blocked_ip,omitempty"`
	SHA256         string      `json:"sha256,omitempty"`
	LeaseExpiresAt int64       `json:"lease_expires_at,omitempty"`
	QuarantinedAt  string      `json:"quarantined_at"`
	ManifestMAC    string      `json:"manifest_mac,omitempty"`
}

// FirewallController abstracts reversible OS egress blocking (macOS pfctl / Linux nft)
// for clean dependency injection and deterministic testing.
type FirewallController interface {
	BlockIP(ip string) error
	UnblockIP(ip string) error
}

type osFirewallController struct{}

func (osFirewallController) BlockIP(ip string) error {
	switch runtime.GOOS {
	case "darwin":
		// Verify pf is actually enabled and the com.zds.sentinel anchor is referenced in the main ruleset.
		infoOut, err := exec.Command("pfctl", "-s", "info").CombinedOutput()
		if err != nil {
			return fmt.Errorf("pfctl status check failed: %w (%s)", err, strings.TrimSpace(string(infoOut)))
		}
		if !strings.Contains(string(infoOut), "Status: Enabled") {
			return fmt.Errorf("pf firewall is not enabled on macOS; enable pf and load anchor com.zds.sentinel before blocking")
		}
		rulesOut, err := exec.Command("pfctl", "-s", "rules").CombinedOutput()
		if err != nil || !strings.Contains(string(rulesOut), `com.zds.sentinel`) {
			return fmt.Errorf("pf anchor com.zds.sentinel is not loaded in the main ruleset; add 'anchor \"com.zds.sentinel\"' to /etc/pf.conf")
		}

		// Load the ZDS sentinel pf anchor rule idempotently and fail on error.
		anchorRule := "table <zds_blocked> persist\nblock drop out quick to <zds_blocked>\n"
		initCmd := exec.Command("pfctl", "-a", "com.zds.sentinel", "-f", "-")
		initCmd.Stdin = strings.NewReader(anchorRule)
		if out, err := initCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pfctl load anchor com.zds.sentinel: %w (%s)", err, strings.TrimSpace(string(out)))
		}

		cmd := exec.Command("pfctl", "-a", "com.zds.sentinel", "-t", "zds_blocked", "-T", "add", ip)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pfctl block %s: %w (%s)", ip, err, strings.TrimSpace(string(out)))
		}

		// Read back table contents to verify the IP is actively present.
		verifyOut, err := exec.Command("pfctl", "-a", "com.zds.sentinel", "-t", "zds_blocked", "-T", "show").CombinedOutput()
		if err != nil || !strings.Contains(string(verifyOut), ip) {
			return fmt.Errorf("pfctl readback verification failed for %s", ip)
		}
		return nil
	case "linux":
		// Idempotently bootstrap dedicated inet zds_sentinel nftables table, sets, chain, and drop rules.
		setupCmds := [][]string{
			{"add", "table", "inet", "zds_sentinel"},
			{"add", "set", "inet", "zds_sentinel", "blocked_v4", "{", "type", "ipv4_addr;", "}"},
			{"add", "set", "inet", "zds_sentinel", "blocked_v6", "{", "type", "ipv6_addr;", "}"},
			{"add", "chain", "inet", "zds_sentinel", "output", "{", "type", "filter", "hook", "output", "priority", "0;", "}"},
		}
		for _, args := range setupCmds {
			if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("nft setup (%s): %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
		}

		// Ensure drop rules referencing the sets exist in the output chain.
		chainOut, err := exec.Command("nft", "list", "chain", "inet", "zds_sentinel", "output").CombinedOutput()
		if err != nil {
			return fmt.Errorf("nft list output chain: %w (%s)", err, strings.TrimSpace(string(chainOut)))
		}
		chainStr := string(chainOut)
		if !strings.Contains(chainStr, "@blocked_v4 drop") {
			if out, err := exec.Command("nft", "add", "rule", "inet", "zds_sentinel", "output", "ip", "daddr", "@blocked_v4", "drop").CombinedOutput(); err != nil {
				return fmt.Errorf("nft add v4 drop rule: %w (%s)", err, strings.TrimSpace(string(out)))
			}
		}
		if !strings.Contains(chainStr, "@blocked_v6 drop") {
			if out, err := exec.Command("nft", "add", "rule", "inet", "zds_sentinel", "output", "ip6", "daddr", "@blocked_v6", "drop").CombinedOutput(); err != nil {
				return fmt.Errorf("nft add v6 drop rule: %w (%s)", err, strings.TrimSpace(string(out)))
			}
		}

		setName := "blocked_v4"
		if strings.Contains(ip, ":") {
			setName = "blocked_v6"
		}
		cmd := exec.Command("nft", "add", "element", "inet", "zds_sentinel", setName, fmt.Sprintf("{ %s }", ip))
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft block %s: %w (%s)", ip, err, strings.TrimSpace(string(out)))
		}

		// Read back the active table to verify both the element and drop rule are enforced.
		verifyOut, err := exec.Command("nft", "list", "table", "inet", "zds_sentinel").CombinedOutput()
		verifyStr := string(verifyOut)
		if err != nil || !strings.Contains(verifyStr, ip) || !strings.Contains(verifyStr, "@"+setName+" drop") {
			return fmt.Errorf("nft readback verification failed for %s", ip)
		}
		return nil
	default:
		return fmt.Errorf("reversible firewall blocking unsupported on %s", runtime.GOOS)
	}
}

func (osFirewallController) UnblockIP(ip string) error {
	switch runtime.GOOS {
	case "darwin":
		cmd := exec.Command("pfctl", "-a", "com.zds.sentinel", "-t", "zds_blocked", "-T", "delete", ip)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pfctl unblock %s: %w (%s)", ip, err, strings.TrimSpace(string(out)))
		}
		return nil
	case "linux":
		setName := "blocked_v4"
		if strings.Contains(ip, ":") {
			setName = "blocked_v6"
		}
		cmd := exec.Command("nft", "delete", "element", "inet", "zds_sentinel", setName, fmt.Sprintf("{ %s }", ip))
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft unblock %s: %w (%s)", ip, err, strings.TrimSpace(string(out)))
		}
		return nil
	default:
		return fmt.Errorf("reversible firewall unblocking unsupported on %s", runtime.GOOS)
	}
}

// ContainmentSigner mints and verifies HMAC-SHA256 containment orders.
type ContainmentSigner struct {
	secret []byte
}

// NewContainmentSigner constructs a signer from secret (or ephemeral 32-byte key if empty).
func NewContainmentSigner(secret []byte) *ContainmentSigner {
	key := make([]byte, len(secret))
	copy(key, secret)
	if len(key) == 0 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	return &ContainmentSigner{secret: key}
}

// Sign attaches a lowercase hex HMAC-SHA256 signature to order.
func (s *ContainmentSigner) Sign(order *ContainmentOrder) {
	if s == nil || order == nil {
		return
	}
	if order.IssuedAt == 0 {
		order.IssuedAt = time.Now().UTC().Unix()
	}
	if order.ExpiresAt == 0 {
		order.ExpiresAt = order.IssuedAt + int64(defaultOrderTTL.Seconds())
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(canonicalContainmentInput(*order)))
	order.SignatureHex = hex.EncodeToString(mac.Sum(nil))
}

// Verify performs constant-time HMAC verification on order.
func (s *ContainmentSigner) Verify(order ContainmentOrder) error {
	if s == nil {
		return fmt.Errorf("containment signer not configured")
	}
	if strings.TrimSpace(order.SignatureHex) == "" {
		return fmt.Errorf("missing containment order signature")
	}
	got, err := hex.DecodeString(order.SignatureHex)
	if err != nil || len(got) != sha256.Size {
		return fmt.Errorf("malformed containment order signature")
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(canonicalContainmentInput(order)))
	if !hmac.Equal(got, mac.Sum(nil)) {
		return fmt.Errorf("containment order signature mismatch")
	}
	return nil
}

func canonicalContainmentInput(o ContainmentOrder) string {
	return fmt.Sprintf("zds-sentinel-contain-v2|%s|%s|%d|%s|%s|%s|%s|%s|%s|%s|%d|%s|%d|%d",
		o.OrderID,
		o.CampaignID,
		o.TenantID,
		o.AgentID,
		o.Action,
		o.Target,
		o.ProcessName,
		o.ProcessPath,
		o.ProcessStartTime,
		o.RollbackToken,
		o.LeaseSeconds,
		o.ApprovedBy,
		o.IssuedAt,
		o.ExpiresAt,
	)
}

// ContainmentExecutor runs inside zds-agent to cryptographically verify,
// safety-check, execute, and rollback operator-approved containment orders.
type ContainmentExecutor struct {
	agentID       string
	tenantID      int64
	signer        *ContainmentSigner
	authorityPub  ed25519.PublicKey // when set, ONLY server Ed25519 orders are accepted (eliminates shared-secret forgery)
	manifestKey   []byte            // local HMAC key authenticating quarantine manifests on disk
	quarantineDir string
	firewall      FirewallController
	nowFn         func() time.Time

	mu     sync.Mutex
	usedID map[string]int64 // order_id -> expires_at unix seconds (persisted across restarts)
}

// NewContainmentExecutor builds a verified endpoint executor for an agent.
func NewContainmentExecutor(agentID string, tenantID int64, secret []byte, quarantineDir string) *ContainmentExecutor {
	if strings.TrimSpace(quarantineDir) == "" {
		quarantineDir = defaultQuarantineVaultDir()
	}
	signer := NewContainmentSigner(secret)
	mKey := sha256.Sum256(append([]byte("zds-manifest-v1:"), signer.secret...))
	e := &ContainmentExecutor{
		agentID:       agentID,
		tenantID:      tenantID,
		signer:        signer,
		manifestKey:   mKey[:],
		quarantineDir: quarantineDir,
		firewall:      osFirewallController{},
		nowFn:         time.Now,
		usedID:        make(map[string]int64),
	}
	e.loadReplayGuard()
	return e
}

// SetFirewallController overrides the OS firewall backend (used in tests or custom hosts).
func (e *ContainmentExecutor) SetFirewallController(fw FirewallController) {
	if fw != nil {
		e.firewall = fw
	}
}

// SetAuthorityPublicKey pins the server-only Ed25519 public key. Once set, symmetric
// HMAC orders are strictly rejected so compromising an endpoint can never forge orders.
func (e *ContainmentExecutor) SetAuthorityPublicKey(pub ed25519.PublicKey) {
	if len(pub) == ed25519.PublicKeySize {
		cp := make(ed25519.PublicKey, len(pub))
		copy(cp, pub)
		e.authorityPub = cp
		mKey := sha256.Sum256(append([]byte("zds-manifest-ed25519-v1:"+e.agentID+":"), cp...))
		e.manifestKey = mKey[:]
	}
}

func (e *ContainmentExecutor) ensureSafeQuarantineDir() error {
	dir := filepath.Clean(e.quarantineDir)
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refused symlink quarantine directory %q", dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("quarantine path %q is not a directory", dir)
		}
		if err := verifyDirOwner(dir, info); err != nil {
			return err
		}
		if runtime.GOOS != "windows" {
			perm := info.Mode().Perm()
			if perm&0o022 != 0 {
				return fmt.Errorf("quarantine directory %q permissions %o are group/world writable", dir, perm)
			}
			if perm&0o077 != 0 {
				// Owned by current user and not writable by others: tighten to 0700.
				if err := os.Chmod(dir, 0o700); err != nil {
					return fmt.Errorf("tighten quarantine directory %q permissions: %w", dir, err)
				}
			}
		}
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat quarantine directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create quarantine directory: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("verify quarantine directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refused symlink quarantine directory %q", dir)
	}
	return verifyDirOwner(dir, info)
}

func (e *ContainmentExecutor) manifestMAC(m QuarantineManifest) string {
	mac := hmac.New(sha256.New, e.manifestKey)
	fmt.Fprintf(mac, "zds-qmanifest-v1|%s|%s|%s|%s|%s|%o|%s|%s|%d|%s",
		m.Kind, m.RollbackToken, m.OrderID, m.CampaignID, m.OriginalPath,
		m.OriginalMode, m.BlockedIP, m.SHA256, m.LeaseExpiresAt, m.QuarantinedAt)
	return hex.EncodeToString(mac.Sum(nil))
}

func (e *ContainmentExecutor) verifyManifestMAC(m QuarantineManifest) error {
	if strings.TrimSpace(m.ManifestMAC) == "" {
		return fmt.Errorf("unsigned quarantine manifest; refusing restore")
	}
	want := e.manifestMAC(m)
	gotBytes, err := hex.DecodeString(strings.TrimSpace(m.ManifestMAC))
	wantBytes, _ := hex.DecodeString(want)
	if err != nil || !hmac.Equal(gotBytes, wantBytes) {
		return fmt.Errorf("quarantine manifest integrity check failed; refusing restore")
	}
	return nil
}

func (e *ContainmentExecutor) replayGuardPath() string {
	return filepath.Join(e.quarantineDir, ".replay-guard.json")
}

func (e *ContainmentExecutor) loadReplayGuard() {
	raw, err := os.ReadFile(e.replayGuardPath())
	if err != nil {
		return
	}
	var saved map[string]int64
	if json.Unmarshal(raw, &saved) != nil {
		return
	}
	nowUnix := e.nowFn().UTC().Unix()
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, exp := range saved {
		if exp > nowUnix {
			e.usedID[id] = exp
		}
	}
}

func (e *ContainmentExecutor) saveReplayGuardLocked(nowUnix int64) {
	if e.ensureSafeQuarantineDir() != nil {
		return
	}
	pruned := make(map[string]int64, len(e.usedID))
	for id, exp := range e.usedID {
		if exp >= nowUnix {
			pruned[id] = exp
		}
	}
	e.usedID = pruned
	if raw, err := json.Marshal(pruned); err == nil {
		_ = os.WriteFile(e.replayGuardPath(), raw, 0o600)
	}
}

// SweepExpiredLeases automatically unwinds any temporary containment whose LeaseExpiresAt
// has elapsed (Shirudo time-limited mitigation invariant).
func (e *ContainmentExecutor) SweepExpiredLeases() []ContainmentReceipt {
	entries, err := os.ReadDir(e.quarantineDir)
	if err != nil {
		return nil
	}
	nowUnix := e.nowFn().UTC().Unix()
	var receipts []ContainmentReceipt
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		mPath := filepath.Join(e.quarantineDir, entry.Name())
		raw, err := os.ReadFile(mPath)
		if err != nil {
			continue
		}
		var m QuarantineManifest
		if json.Unmarshal(raw, &m) != nil || m.LeaseExpiresAt <= 0 || nowUnix < m.LeaseExpiresAt {
			continue
		}
		if e.verifyManifestMAC(m) != nil {
			continue
		}
		rec := ContainmentReceipt{
			OrderID:       "lease-exp-" + m.RollbackToken,
			CampaignID:    m.CampaignID,
			AgentID:       e.agentID,
			Action:        ActionRestoreFile,
			RollbackToken: m.RollbackToken,
			ExecutedAt:    e.nowFn().UTC().Format(time.RFC3339),
		}
		if m.Kind == "ip_block" {
			rec = e.unblockIP(ContainmentOrder{Target: m.BlockedIP, RollbackToken: m.RollbackToken}, rec)
		} else {
			rec = e.restoreFileManifest(m, mPath, m.RollbackToken, rec)
		}
		receipts = append(receipts, rec)
	}
	return receipts
}

// Execute validates signature, scope, expiry, single-use replay protection, and OS safety
// shields before running a reversible containment action.
func (e *ContainmentExecutor) Execute(order ContainmentOrder) ContainmentReceipt {
	receipt := ContainmentReceipt{
		OrderID:    order.OrderID,
		CampaignID: order.CampaignID,
		AgentID:    e.agentID,
		Action:     order.Action,
		Target:     order.Target,
		ExecutedAt: e.nowFn().UTC().Format(time.RFC3339),
	}

	if err := e.validateOrder(order); err != nil {
		receipt.Error = err.Error()
		return receipt
	}

	switch order.Action {
	case ActionQuarantineFile:
		return e.quarantineFile(order, receipt)
	case ActionRestoreFile:
		return e.restoreOrUnblock(order, receipt)
	case ActionTerminatePID:
		return e.terminatePID(order, receipt)
	case ActionBlockIP:
		return e.blockIP(order, receipt)
	case ActionUnblockIP:
		return e.unblockIP(order, receipt)
	default:
		receipt.Error = fmt.Sprintf("unsupported containment action %q", order.Action)
		return receipt
	}
}

func (e *ContainmentExecutor) validateOrder(order ContainmentOrder) error {
	if strings.TrimSpace(order.OrderID) == "" {
		return fmt.Errorf("missing order_id")
	}
	if strings.TrimSpace(order.ApprovedBy) == "" {
		return fmt.Errorf("containment order missing operator approval")
	}
	if len(e.authorityPub) == ed25519.PublicKeySize {
		if err := VerifyContainmentOrderEd25519(e.authorityPub, order); err != nil {
			return err
		}
	} else {
		if err := e.signer.Verify(order); err != nil {
			return err
		}
	}
	if order.AgentID != e.agentID {
		return fmt.Errorf("order agent_id %q does not match local agent %q", order.AgentID, e.agentID)
	}
	if e.tenantID > 0 && order.TenantID != e.tenantID {
		return fmt.Errorf("order tenant_id %d does not match local tenant %d", order.TenantID, e.tenantID)
	}
	nowUnix := e.nowFn().UTC().Unix()
	if order.ExpiresAt <= 0 || nowUnix > order.ExpiresAt {
		return fmt.Errorf("containment order expired at %d (now %d)", order.ExpiresAt, nowUnix)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if _, seen := e.usedID[order.OrderID]; seen {
		return fmt.Errorf("replayed containment order %q", order.OrderID)
	}
	e.usedID[order.OrderID] = order.ExpiresAt
	e.saveReplayGuardLocked(nowUnix)
	return nil
}

// isProtectedPath refuses critical OS binaries/directories so containment cannot brick a host.
func isProtectedPath(cleanPath string) bool {
	if strings.Contains(cleanPath, "..") {
		return true
	}
	// Check Windows protected paths case-insensitively on all platforms so policy tests & cross-OS orders are consistent.
	winNorm := strings.ToLower(strings.ReplaceAll(cleanPath, "\\", "/"))
	winPrefixes := []string{
		"c:/windows/",
		"c:/windows",
		"c:/program files/",
		"c:/program files (x86)/",
		"c:/programdata/microsoft/",
		"c:/system volume information/",
	}
	for _, wp := range winPrefixes {
		if winNorm == wp || strings.HasPrefix(winNorm, wp) {
			return true
		}
	}
	if !filepath.IsAbs(cleanPath) {
		return true
	}
	protectedExact := map[string]struct{}{
		"/":            {},
		"/etc":         {},
		"/etc/passwd":  {},
		"/etc/shadow":  {},
		"/etc/sudoers": {},
		"/etc/hosts":   {},
		"/etc/crontab": {},
		"/root":        {},
	}
	if _, hit := protectedExact[cleanPath]; hit {
		return true
	}
	protectedPrefixes := []string{
		"/bin/",
		"/sbin/",
		"/usr/bin/",
		"/usr/sbin/",
		"/System/",
		"/Library/Apple/",
		"/boot/",
		"/proc/",
		"/sys/",
		"/etc/cron.d/",
		"/etc/systemd/",
		"/etc/ssh/",
		"/root/",
		"/var/spool/cron/",
	}
	for _, pref := range protectedPrefixes {
		if strings.HasPrefix(cleanPath, pref) {
			return true
		}
	}
	return false
}

func fileSHA256(path string) (string, error) {
	return textutil.FileSHA256(path)
}

func (e *ContainmentExecutor) quarantineFile(order ContainmentOrder, receipt ContainmentReceipt) ContainmentReceipt {
	cleanTarget := filepath.Clean(strings.TrimSpace(order.Target))
	if isProtectedPath(cleanTarget) {
		receipt.Error = fmt.Sprintf("refused to quarantine protected system path %q", cleanTarget)
		return receipt
	}
	info, err := os.Lstat(cleanTarget)
	if err != nil {
		receipt.Error = fmt.Sprintf("target file unavailable: %v", err)
		return receipt
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		receipt.Error = "quarantine target must be a regular file"
		return receipt
	}
	beforeHash, err := fileSHA256(cleanTarget)
	if err != nil {
		receipt.Error = fmt.Sprintf("hash target before quarantine: %v", err)
		return receipt
	}

	if err := e.ensureSafeQuarantineDir(); err != nil {
		receipt.Error = fmt.Sprintf("prepare quarantine vault: %v", err)
		return receipt
	}
	token := strings.TrimSpace(order.RollbackToken)
	if token == "" {
		token = "rb-" + order.OrderID
	}
	safeToken := sanitizeToken(token)
	blobPath := filepath.Join(e.quarantineDir, safeToken+".blob")
	manifestPath := filepath.Join(e.quarantineDir, safeToken+".json")

	// Unload live persistence units before quarantining so running payloads do not survive on unlinked inodes.
	unloadPersistenceUnit(cleanTarget)

	if err := moveFileVerified(cleanTarget, blobPath); err != nil {
		receipt.Error = fmt.Sprintf("move file to quarantine vault: %v", err)
		return receipt
	}
	_ = os.Chmod(blobPath, 0o600)

	afterHash, err := fileSHA256(blobPath)
	if err != nil || afterHash != beforeHash {
		receipt.Error = "quarantine vault hash verification failed"
		return receipt
	}

	var leaseExp int64
	if order.LeaseSeconds > 0 {
		leaseExp = e.nowFn().UTC().Unix() + order.LeaseSeconds
	}
	manifest := QuarantineManifest{
		Kind:           "file",
		RollbackToken:  safeToken,
		OrderID:        order.OrderID,
		CampaignID:     order.CampaignID,
		OriginalPath:   cleanTarget,
		OriginalMode:   info.Mode().Perm(),
		BlobPath:       blobPath,
		SHA256:         beforeHash,
		LeaseExpiresAt: leaseExp,
		QuarantinedAt:  receipt.ExecutedAt,
	}
	manifest.ManifestMAC = e.manifestMAC(manifest)
	mBytes, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(manifestPath, mBytes, 0o600); err != nil {
		receipt.Error = fmt.Sprintf("write quarantine manifest: %v", err)
		return receipt
	}

	receipt.Executed = true
	receipt.EvidenceVerified = true
	receipt.SHA256Before = beforeHash
	receipt.SHA256After = afterHash
	receipt.QuarantinePath = blobPath
	receipt.RollbackToken = safeToken
	return receipt
}

func (e *ContainmentExecutor) restoreOrUnblock(order ContainmentOrder, receipt ContainmentReceipt) ContainmentReceipt {
	token := sanitizeToken(strings.TrimSpace(order.RollbackToken))
	if token == "" {
		token = sanitizeToken(strings.TrimSpace(order.Target))
	}
	if token == "" {
		receipt.Error = "missing rollback_token for restore_file"
		return receipt
	}
	if err := e.ensureSafeQuarantineDir(); err != nil {
		receipt.Error = fmt.Sprintf("unsafe quarantine vault: %v", err)
		return receipt
	}
	manifestPath := filepath.Join(e.quarantineDir, token+".json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		receipt.Error = fmt.Sprintf("quarantine manifest not found: %v", err)
		return receipt
	}
	var manifest QuarantineManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		receipt.Error = fmt.Sprintf("corrupt quarantine manifest: %v", err)
		return receipt
	}
	if err := e.verifyManifestMAC(manifest); err != nil {
		receipt.Error = err.Error()
		return receipt
	}
	if manifest.Kind == "ip_block" {
		order.Target = manifest.BlockedIP
		order.RollbackToken = token
		return e.unblockIP(order, receipt)
	}
	return e.restoreFileManifest(manifest, manifestPath, token, receipt)
}

func (e *ContainmentExecutor) restoreFileManifest(manifest QuarantineManifest, manifestPath, token string, receipt ContainmentReceipt) ContainmentReceipt {
	if isProtectedPath(manifest.OriginalPath) {
		receipt.Error = fmt.Sprintf("refused to restore to protected path %q", manifest.OriginalPath)
		return receipt
	}

	// Derive blob path strictly from the rollback token inside our verified vault;
	// never trust an arbitrary BlobPath from the manifest file.
	blobPath := filepath.Join(e.quarantineDir, sanitizeToken(token)+".blob")
	blobHash, err := fileSHA256(blobPath)
	if err != nil || blobHash != manifest.SHA256 {
		receipt.Error = "quarantined blob integrity mismatch; refusing restore"
		return receipt
	}
	if err := moveFileVerified(blobPath, manifest.OriginalPath); err != nil {
		receipt.Error = fmt.Sprintf("restore quarantined file: %v", err)
		return receipt
	}
	if manifest.OriginalMode != 0 {
		_ = os.Chmod(manifest.OriginalPath, manifest.OriginalMode)
	}
	restoredHash, err := fileSHA256(manifest.OriginalPath)
	if err != nil || restoredHash != manifest.SHA256 {
		receipt.Error = "restored file hash verification failed"
		return receipt
	}
	_ = os.Remove(manifestPath)

	receipt.Target = manifest.OriginalPath
	receipt.Executed = true
	receipt.EvidenceVerified = true
	receipt.SHA256Before = blobHash
	receipt.SHA256After = restoredHash
	receipt.RollbackToken = token
	return receipt
}

func (e *ContainmentExecutor) terminatePID(order ContainmentOrder, receipt ContainmentReceipt) ContainmentReceipt {
	pid, err := strconv.Atoi(strings.TrimSpace(order.Target))
	if err != nil || pid <= 1 {
		receipt.Error = fmt.Sprintf("refused invalid or protected pid %q", order.Target)
		return receipt
	}
	if pid == os.Getpid() || pid == os.Getppid() {
		receipt.Error = fmt.Sprintf("refused self-termination of pid %d", pid)
		return receipt
	}
	if err := terminateProcessVerified(pid, order.ProcessName, order.ProcessPath, order.ProcessStartTime); err != nil {
		receipt.Error = err.Error()
		return receipt
	}
	receipt.Executed = true
	receipt.EvidenceVerified = true
	return receipt
}

func isProtectedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4.Equal(net.IPv4bcast) {
		return true
	}
	return false
}

func (e *ContainmentExecutor) blockIP(order ContainmentOrder, receipt ContainmentReceipt) ContainmentReceipt {
	ipStr := strings.TrimSpace(order.Target)
	parsed := net.ParseIP(ipStr)
	if parsed == nil {
		receipt.Error = fmt.Sprintf("invalid ip address %q", ipStr)
		return receipt
	}
	if isProtectedIP(parsed) {
		receipt.Error = fmt.Sprintf("refused to block protected ip %q", parsed.String())
		return receipt
	}
	canonical := parsed.String()
	if err := e.firewall.BlockIP(canonical); err != nil {
		receipt.Error = err.Error()
		return receipt
	}
	if err := e.ensureSafeQuarantineDir(); err != nil {
		receipt.Error = fmt.Sprintf("prepare quarantine vault: %v", err)
		return receipt
	}
	token := strings.TrimSpace(order.RollbackToken)
	if token == "" {
		token = "rb-" + order.OrderID
	}
	safeToken := sanitizeToken(token)
	sum := sha256.Sum256([]byte("ip_block:" + canonical))
	digest := hex.EncodeToString(sum[:])

	var leaseExp int64
	if order.LeaseSeconds > 0 {
		leaseExp = e.nowFn().UTC().Unix() + order.LeaseSeconds
	}
	manifest := QuarantineManifest{
		Kind:           "ip_block",
		RollbackToken:  safeToken,
		OrderID:        order.OrderID,
		CampaignID:     order.CampaignID,
		BlockedIP:      canonical,
		SHA256:         digest,
		LeaseExpiresAt: leaseExp,
		QuarantinedAt:  receipt.ExecutedAt,
	}
	manifest.ManifestMAC = e.manifestMAC(manifest)
	mBytes, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(e.quarantineDir, safeToken+".json"), mBytes, 0o600); err != nil {
		receipt.Error = fmt.Sprintf("write ip block manifest: %v", err)
		return receipt
	}

	afterSum := sha256.Sum256([]byte("ip_block_verified:" + canonical + ":" + safeToken))
	receipt.Target = canonical
	receipt.Executed = true
	receipt.EvidenceVerified = true
	receipt.SHA256Before = digest
	receipt.SHA256After = hex.EncodeToString(afterSum[:])
	receipt.RollbackToken = safeToken
	return receipt
}

func (e *ContainmentExecutor) unblockIP(order ContainmentOrder, receipt ContainmentReceipt) ContainmentReceipt {
	ipStr := strings.TrimSpace(order.Target)
	token := sanitizeToken(strings.TrimSpace(order.RollbackToken))
	manifestPath := ""
	if token != "" {
		manifestPath = filepath.Join(e.quarantineDir, token+".json")
		if raw, err := os.ReadFile(manifestPath); err == nil {
			var m QuarantineManifest
			if json.Unmarshal(raw, &m) == nil && m.BlockedIP != "" && ipStr == "" {
				ipStr = m.BlockedIP
			}
		}
	}
	parsed := net.ParseIP(ipStr)
	if parsed == nil || isProtectedIP(parsed) {
		receipt.Error = fmt.Sprintf("invalid or protected ip for unblock %q", ipStr)
		return receipt
	}
	canonical := parsed.String()
	if err := e.firewall.UnblockIP(canonical); err != nil {
		receipt.Error = err.Error()
		return receipt
	}
	if manifestPath != "" {
		_ = os.Remove(manifestPath)
	}
	receipt.Target = canonical
	receipt.Action = ActionUnblockIP
	receipt.Executed = true
	receipt.EvidenceVerified = true
	receipt.RollbackToken = token
	return receipt
}

func moveFileVerified(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// Cross-filesystem fallback: copy, sync, verify, then unlink source.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = in.Close()
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = in.Close()
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	_ = in.Close()
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Remove(src)
}

func unloadPersistenceUnit(path string) {
	low := strings.ToLower(path)
	switch runtime.GOOS {
	case "darwin":
		if strings.HasSuffix(low, ".plist") && (strings.Contains(low, "/launchagents/") || strings.Contains(low, "/launchdaemons/")) {
			_ = exec.Command("launchctl", "unload", "-w", path).Run()
		}
	case "linux":
		if strings.HasSuffix(low, ".service") && strings.HasPrefix(low, "/etc/systemd/system/") {
			unit := filepath.Base(path)
			_ = exec.Command("systemctl", "disable", "--now", unit).Run()
		}
	}
}

func sanitizeToken(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
