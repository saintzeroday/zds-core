package sentinel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBulletinVerifierPerSenderEpochs(t *testing.T) {
	secret := []byte("shared-swarm-secret-32-bytes-ok!")
	signer := NewBulletinSigner(secret)
	v := NewBulletinVerifier(secret)

	// 1. Server bulletin epoch 1 succeeds.
	srv1 := SwarmThreatBulletin{BulletinID: "blt-srv-1", Epoch: 1, TenantID: 1, OriginAgentID: "agt-1", Severity: "high", Verdict: "malicious"}
	signer.Sign(&srv1)
	if err := v.VerifyAndAdvance(srv1); err != nil {
		t.Fatalf("server bulletin 1 rejected: %v", err)
	}

	// 2. Peer gossip bulletin uses UnixNano clock epoch; succeeds in p2p scope.
	p2p := SwarmThreatBulletin{BulletinID: "p2p-abc123", Epoch: time.Now().UnixNano(), TenantID: 1, OriginAgentID: "agt-2", Severity: "high", Verdict: "malicious"}
	signer.Sign(&p2p)
	if err := v.VerifyAndAdvance(p2p); err != nil {
		t.Fatalf("p2p bulletin rejected: %v", err)
	}

	// 3. Next server bulletin epoch 2 must still succeed (not blocked by p2p UnixNano epoch).
	srv2 := SwarmThreatBulletin{BulletinID: "blt-srv-2", Epoch: 2, TenantID: 1, OriginAgentID: "agt-1", Severity: "high", Verdict: "malicious"}
	signer.Sign(&srv2)
	if err := v.VerifyAndAdvance(srv2); err != nil {
		t.Fatalf("server bulletin 2 rejected after p2p gossip: %v", err)
	}

	// 4. Replaying server epoch 2 must fail.
	if err := v.VerifyAndAdvance(srv2); err == nil {
		t.Error("expected replayed server epoch 2 to be rejected")
	}
}

func TestContainmentLeaseSecondsSigned(t *testing.T) {
	ca, err := NewSwarmAuthority(nil)
	if err != nil {
		t.Fatalf("NewSwarmAuthority: %v", err)
	}
	order := ContainmentOrder{
		OrderID:      "ord-lease-1",
		CampaignID:   "cmp-1",
		TenantID:     1,
		AgentID:      "agt-1",
		Action:       ActionBlockIP,
		Target:       "198.51.100.10",
		LeaseSeconds: 300,
		ApprovedBy:   "secops",
	}
	ca.SignContainmentOrder(&order)
	if err := VerifyContainmentOrderEd25519(ca.PublicKey(), order); err != nil {
		t.Fatalf("valid signed order failed verify: %v", err)
	}

	// Tampering with LeaseSeconds must invalidate the signature.
	order.LeaseSeconds = 999999
	if err := VerifyContainmentOrderEd25519(ca.PublicKey(), order); err == nil {
		t.Error("expected LeaseSeconds tamper to fail Ed25519 signature verification")
	}
}

func TestContainmentReplayPersistsAcrossRestart(t *testing.T) {
	ca, err := NewSwarmAuthority(nil)
	if err != nil {
		t.Fatalf("NewSwarmAuthority: %v", err)
	}
	workDir := t.TempDir()
	vaultDir := filepath.Join(workDir, "vault")
	dropper := filepath.Join(workDir, "evil.sh")
	_ = os.WriteFile(dropper, []byte("echo pwn"), 0o644)

	order := ContainmentOrder{
		OrderID:    "ord-persist-1",
		CampaignID: "cmp-1",
		TenantID:   1,
		AgentID:    "agt-1",
		Action:     ActionQuarantineFile,
		Target:     dropper,
		ApprovedBy: "secops",
	}
	ca.SignContainmentOrder(&order)

	exec1 := NewContainmentExecutor("agt-1", 1, nil, vaultDir)
	exec1.SetAuthorityPublicKey(ca.PublicKey())
	rec1 := exec1.Execute(order)
	if !rec1.Executed {
		t.Fatalf("initial execute failed: %+v", rec1)
	}

	// Simulate agent restart with a brand new executor instance pointing at the same vault.
	exec2 := NewContainmentExecutor("agt-1", 1, nil, vaultDir)
	exec2.SetAuthorityPublicKey(ca.PublicKey())
	rec2 := exec2.Execute(order)
	if rec2.Executed {
		t.Error("expected replayed order to be rejected after agent restart")
	}
}

func TestContainmentQuarantineSymlinkManifestTamperAndProtectedPaths(t *testing.T) {
	ca, err := NewSwarmAuthority(nil)
	if err != nil {
		t.Fatalf("NewSwarmAuthority: %v", err)
	}
	workDir := t.TempDir()

	// 1. Symlink quarantine dir must be refused.
	realDir := filepath.Join(workDir, "real")
	_ = os.MkdirAll(realDir, 0o700)
	symVault := filepath.Join(workDir, "symvault")
	if err := os.Symlink(realDir, symVault); err == nil {
		dropper := filepath.Join(workDir, "sample.bin")
		_ = os.WriteFile(dropper, []byte("bad"), 0o644)
		o := ContainmentOrder{OrderID: "ord-sym", TenantID: 1, AgentID: "agt-1", Action: ActionQuarantineFile, Target: dropper, ApprovedBy: "secops"}
		ca.SignContainmentOrder(&o)
		ex := NewContainmentExecutor("agt-1", 1, nil, symVault)
		ex.SetAuthorityPublicKey(ca.PublicKey())
		if rec := ex.Execute(o); rec.Executed {
			t.Error("expected symlink quarantine dir to be refused")
		}
	}

	// 2. Tampering with a quarantine manifest must block restore.
	vaultDir := filepath.Join(workDir, "safe-vault")
	dropper := filepath.Join(workDir, "drop.bin")
	_ = os.WriteFile(dropper, []byte("payload"), 0o644)
	ex := NewContainmentExecutor("agt-1", 1, nil, vaultDir)
	ex.SetAuthorityPublicKey(ca.PublicKey())

	qOrder := ContainmentOrder{OrderID: "ord-m-1", TenantID: 1, AgentID: "agt-1", Action: ActionQuarantineFile, Target: dropper, ApprovedBy: "secops"}
	ca.SignContainmentOrder(&qOrder)
	qRec := ex.Execute(qOrder)
	if !qRec.Executed {
		t.Fatalf("quarantine failed: %+v", qRec)
	}

	mPath := filepath.Join(vaultDir, qRec.RollbackToken+".json")
	raw, err := os.ReadFile(mPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m QuarantineManifest
	_ = json.Unmarshal(raw, &m)
	m.OriginalPath = filepath.Join(workDir, "hijacked.txt")
	tampered, _ := json.Marshal(m)
	_ = os.WriteFile(mPath, tampered, 0o600)

	rOrder := ContainmentOrder{OrderID: "ord-m-2", TenantID: 1, AgentID: "agt-1", Action: ActionRestoreFile, RollbackToken: qRec.RollbackToken, ApprovedBy: "secops"}
	ca.SignContainmentOrder(&rOrder)
	if rRec := ex.Execute(rOrder); rRec.Executed {
		t.Error("expected tampered manifest to be rejected on restore")
	}

	// 3. Protected paths include cron, systemd, root, and case-insensitive Windows system paths.
	for _, p := range []string{
		"/etc/cron.d/evil",
		"/etc/systemd/system/bad.service",
		"/root/.bashrc",
		`C:\Windows\System32\cmd.exe`,
		`c:\program files\app\bin.exe`,
	} {
		if !isProtectedPath(p) {
			t.Errorf("isProtectedPath(%q) = false, want true", p)
		}
	}
}
