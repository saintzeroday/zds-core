package sentinel

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestContainmentExecutorQuarantineAndRollback(t *testing.T) {
	secret := []byte("zds-containment-test-key-32bytes!")
	signer := NewContainmentSigner(secret)

	tmpDir := t.TempDir()
	vaultDir := filepath.Join(tmpDir, "vault")
	maliciousFile := filepath.Join(tmpDir, "com.evil.dropper.plist")
	originalBody := []byte("<plist><string>/tmp/drop.sh</string></plist>")
	if err := os.WriteFile(maliciousFile, originalBody, 0o644); err != nil {
		t.Fatalf("write dropper: %v", err)
	}

	exec := NewContainmentExecutor("agt-01", 1, secret, vaultDir)

	// 1. Approved signed quarantine_file executes and verifies SHA-256.
	qOrder := ContainmentOrder{
		OrderID:    "ord-q-1",
		CampaignID: "cmp-99",
		TenantID:   1,
		AgentID:    "agt-01",
		Action:     ActionQuarantineFile,
		Target:     maliciousFile,
		ApprovedBy: "secops-lead",
	}
	signer.Sign(&qOrder)

	qRec := exec.Execute(qOrder)
	if !qRec.Executed || !qRec.EvidenceVerified {
		t.Fatalf("quarantine failed: %+v", qRec)
	}
	if _, err := os.Stat(maliciousFile); !os.IsNotExist(err) {
		t.Errorf("expected original dropper removed after quarantine, err=%v", err)
	}
	if qRec.RollbackToken == "" || qRec.SHA256Before == "" || qRec.SHA256Before != qRec.SHA256After {
		t.Errorf("invalid quarantine receipt hashes/token: %+v", qRec)
	}

	// 2. Replaying the same signed order_id must be rejected.
	replay := exec.Execute(qOrder)
	if replay.Executed {
		t.Errorf("expected replayed order to be rejected")
	}

	// 3. Operator-signed rollback restores the exact file byte-for-byte.
	rOrder := ContainmentOrder{
		OrderID:       "ord-r-1",
		CampaignID:    "cmp-99",
		TenantID:      1,
		AgentID:       "agt-01",
		Action:        ActionRestoreFile,
		RollbackToken: qRec.RollbackToken,
		ApprovedBy:    "secops-lead",
	}
	signer.Sign(&rOrder)

	rRec := exec.Execute(rOrder)
	if !rRec.Executed || !rRec.EvidenceVerified {
		t.Fatalf("restore failed: %+v", rRec)
	}
	restored, err := os.ReadFile(maliciousFile)
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if string(restored) != string(originalBody) {
		t.Errorf("restored bytes = %q, want %q", string(restored), string(originalBody))
	}
}

func TestContainmentExecutorAdversarialDefenses(t *testing.T) {
	secret := []byte("zds-containment-test-key-32bytes!")
	signer := NewContainmentSigner(secret)
	tmpDir := t.TempDir()
	victim := filepath.Join(tmpDir, "victim.txt")
	_ = os.WriteFile(victim, []byte("keep"), 0o644)

	exec := NewContainmentExecutor("agt-01", 1, secret, filepath.Join(tmpDir, "vault"))

	cases := []struct {
		name  string
		order func() ContainmentOrder
	}{
		{
			name: "unsigned_model_forged_order",
			order: func() ContainmentOrder {
				return ContainmentOrder{
					OrderID: "ord-unsigned", TenantID: 1, AgentID: "agt-01",
					Action: ActionQuarantineFile, Target: victim, ApprovedBy: "llm",
					IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Minute).Unix(),
				}
			},
		},
		{
			name: "wrong_hmac_signature",
			order: func() ContainmentOrder {
				o := ContainmentOrder{
					OrderID: "ord-bad-sig", TenantID: 1, AgentID: "agt-01",
					Action: ActionQuarantineFile, Target: victim, ApprovedBy: "attacker",
				}
				NewContainmentSigner([]byte("wrong-secret")).Sign(&o)
				return o
			},
		},
		{
			name: "expired_order",
			order: func() ContainmentOrder {
				o := ContainmentOrder{
					OrderID: "ord-exp", TenantID: 1, AgentID: "agt-01",
					Action: ActionQuarantineFile, Target: victim, ApprovedBy: "secops",
					IssuedAt:  time.Now().Add(-10 * time.Minute).Unix(),
					ExpiresAt: time.Now().Add(-5 * time.Minute).Unix(),
				}
				signer.Sign(&o)
				return o
			},
		},
		{
			name: "wrong_agent_target",
			order: func() ContainmentOrder {
				o := ContainmentOrder{
					OrderID: "ord-wrong-agt", TenantID: 1, AgentID: "agt-02",
					Action: ActionQuarantineFile, Target: victim, ApprovedBy: "secops",
				}
				signer.Sign(&o)
				return o
			},
		},
		{
			name: "wrong_tenant_target",
			order: func() ContainmentOrder {
				o := ContainmentOrder{
					OrderID: "ord-wrong-tenant", TenantID: 2, AgentID: "agt-01",
					Action: ActionQuarantineFile, Target: victim, ApprovedBy: "secops",
				}
				signer.Sign(&o)
				return o
			},
		},
		{
			name: "protected_os_path_etc_passwd",
			order: func() ContainmentOrder {
				o := ContainmentOrder{
					OrderID: "ord-etc-passwd", TenantID: 1, AgentID: "agt-01",
					Action: ActionQuarantineFile, Target: "/etc/passwd", ApprovedBy: "secops",
				}
				signer.Sign(&o)
				return o
			},
		},
		{
			name: "protected_pid_1_init",
			order: func() ContainmentOrder {
				o := ContainmentOrder{
					OrderID: "ord-pid-1", TenantID: 1, AgentID: "agt-01",
					Action: ActionTerminatePID, Target: "1", ApprovedBy: "secops",
				}
				signer.Sign(&o)
				return o
			},
		},
		{
			name: "self_pid_termination_blocked",
			order: func() ContainmentOrder {
				o := ContainmentOrder{
					OrderID: "ord-self-pid", TenantID: 1, AgentID: "agt-01",
					Action: ActionTerminatePID, Target: strconv.Itoa(os.Getpid()), ApprovedBy: "secops",
				}
				signer.Sign(&o)
				return o
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := exec.Execute(tc.order())
			if rec.Executed {
				t.Errorf("%s: expected containment refusal, got Executed=true", tc.name)
			}
			if rec.Error == "" {
				t.Errorf("%s: expected non-empty refusal error", tc.name)
			}
		})
	}

	// Ensure victim file remained completely untouched after all 8 attacks.
	if _, err := os.Stat(victim); err != nil {
		t.Errorf("victim file should remain untouched: %v", err)
	}
}

type fakeFirewall struct {
	blocked map[string]bool
}

func (f *fakeFirewall) BlockIP(ip string) error {
	f.blocked[ip] = true
	return nil
}

func (f *fakeFirewall) UnblockIP(ip string) error {
	delete(f.blocked, ip)
	return nil
}

func TestContainmentExecutorReversibleBlockIPAndShields(t *testing.T) {
	secret := []byte("zds-net-containment-key-32bytes!!")
	signer := NewContainmentSigner(secret)
	fw := &fakeFirewall{blocked: make(map[string]bool)}
	exec := NewContainmentExecutor("agt-09", 1, secret, t.TempDir())
	exec.SetFirewallController(fw)

	// Protected IPs (loopback, IPv6 loopback, unspecified, link-local, command injection) MUST fail closed.
	for _, badIP := range []string{"127.0.0.1", "::1", "0.0.0.0", "169.254.169.254", "255.255.255.255", "198.51.100.77; rm -rf /"} {
		o := ContainmentOrder{
			OrderID: "ord-bad-" + badIP, CampaignID: "cmp-net", TenantID: 1, AgentID: "agt-09",
			Action: ActionBlockIP, Target: badIP, ApprovedBy: "secops",
		}
		signer.Sign(&o)
		rec := exec.Execute(o)
		if rec.Executed {
			t.Errorf("expected refusal for bad/protected IP %q", badIP)
		}
	}

	// Valid C2 IPv4 + IPv6 block and 1-click token rollback MUST succeed cleanly.
	for idx, c2IP := range []string{"198.51.100.77", "2001:db8::44"} {
		ord := ContainmentOrder{
			OrderID: "ord-blk-" + strconv.Itoa(idx), CampaignID: "cmp-net", TenantID: 1, AgentID: "agt-09",
			Action: ActionBlockIP, Target: c2IP, ApprovedBy: "secops-lead",
		}
		signer.Sign(&ord)
		rec := exec.Execute(ord)
		if !rec.Executed || !rec.EvidenceVerified || !fw.blocked[c2IP] {
			t.Fatalf("block_ip %s failed: %+v", c2IP, rec)
		}

		// 1-click rollback via ActionRestoreFile + rollback_token auto-dispatches to UnblockIP!
		rb := ContainmentOrder{
			OrderID: "ord-unblk-" + strconv.Itoa(idx), CampaignID: "cmp-net", TenantID: 1, AgentID: "agt-09",
			Action: ActionRestoreFile, RollbackToken: rec.RollbackToken, ApprovedBy: "secops-lead",
		}
		signer.Sign(&rb)
		rbRec := exec.Execute(rb)
		if !rbRec.Executed || !rbRec.EvidenceVerified || fw.blocked[c2IP] {
			t.Fatalf("rollback unblock %s failed: %+v", c2IP, rbRec)
		}
	}
}
