package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/sentinel"
	"github.com/saintzeroday/zds-core/store"
	"github.com/coder/websocket"
	"github.com/google/uuid"
)

func TestSentinelSwarmFleetDefenseEndToEnd(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "zds.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// Create Tenant 2 to prove strict cross-tenant swarm isolation.
	t2Secret := enrollTenant(t, db, "tenant-two")

	const adminKey = "test-swarm-admin-key-12345"
	srv := NewServer(db, WithAPIKey(adminKey))
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	registerAndConnect := func(t *testing.T, hostname, tenantSlug, enrollSecret string) (string, string, *websocket.Conn) {
		t.Helper()
		body, _ := json.Marshal(agent.RegistrationRequest{
			Hostname:     hostname,
			IPAddress:    "10.10.0." + hostname[len(hostname)-1:],
			OSFamily:     "linux",
			OSVersion:    "6.8",
			AgentVersion: "1.0.0",
			TenantSlug:   tenantSlug,
			EnrollSecret: enrollSecret,
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/agents/register", bytes.NewReader(body))
		req.Header.Set("X-API-Key", adminKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s failed: err=%v status=%v", hostname, err, resp)
		}
		var reg agent.RegistrationResponse
		if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
			t.Fatalf("decode register: %v", err)
		}
		resp.Body.Close()

		wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/agents/" + reg.AgentID + "/stream"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"X-Agent-Token": []string{reg.Token}},
		})
		if err != nil {
			t.Fatalf("ws dial %s: %v", hostname, err)
		}
		t.Cleanup(func() { _ = conn.CloseNow() })
		return reg.AgentID, reg.Token, conn
	}

	submitReport := func(t *testing.T, agentID, tok string, rep sentinel.TriageReport) int {
		t.Helper()
		rawRep, _ := json.Marshal(rep)
		sub, _ := json.Marshal(agent.ResultSubmission{
			SubmissionID: uuid.NewString(),
			AgentID:      agentID,
			ScanType:     "sentinel_triage",
			Results:      rawRep,
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/agents/results/v2", bytes.NewReader(sub))
		req.Header.Set("X-Agent-Token", tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("submit sentinel report: %v", err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// Boot 4 live Sentinel agents: 3 in Tenant 1 (default), 1 in Tenant 2 (isolated).
	a1ID, a1Tok, _ := registerAndConnect(t, "blue-host-1", "default", "")
	a2ID, a2Tok, ws2 := registerAndConnect(t, "blue-host-2", "default", "")
	_, _, ws3 := registerAndConnect(t, "blue-host-3", "default", "")
	_, _, ws4Tenant2 := registerAndConnect(t, "other-host-4", "tenant-two", t2Secret)

	// Wait briefly for server stream handlers to register on agenthub.
	time.Sleep(50 * time.Millisecond)

	// Optional live-model mode: when ZDS_LIVE_SWARM_MODELS=1, use real LFM2.5-350M + Qwen4-35B-A3B!
	var rep1, rep2 sentinel.TriageReport
	if os.Getenv("ZDS_LIVE_SWARM_MODELS") == "1" {
		eng, err := sentinel.NewEngine(sentinel.Config{
			Enabled:       true,
			TinyEndpoint:  "http://127.0.0.1:8091",
			TinyModel:     "LFM2.5-350M-Q8_0",
			LocalEndpoint: "http://127.0.0.1:8080",
			LocalModel:    "Qwen4-35B-A3B-Q4_K_M",
		}, nil, nil)
		if err != nil {
			t.Fatalf("NewEngine live: %v", err)
		}
		rep1 = eng.TriageSnapshot(context.Background(), sentinel.HostSnapshot{
			AgentID:  a1ID,
			Hostname: "blue-host-1",
			OSFamily: "linux",
			OpenPorts: []sentinel.PortSummary{
				{Port: 4444, Protocol: "tcp", Process: "nc", BindAddr: "0.0.0.0"},
			},
		})
		rep2 = eng.TriageSnapshot(context.Background(), sentinel.HostSnapshot{
			AgentID:  a2ID,
			Hostname: "blue-host-2",
			OSFamily: "linux",
			OpenPorts: []sentinel.PortSummary{
				{Port: 4444, Protocol: "tcp", Process: "nc", BindAddr: "0.0.0.0"},
			},
		})
	} else {
		rep1 = sentinel.TriageReport{
			SchemaVersion:      1,
			AgentID:            a1ID,
			Hostname:           "blue-host-1",
			EvidenceSHA256:     strings.Repeat("1", 64),
			Authorization:      sentinel.AuthorizationNoGrant,
			FinalTier:          sentinel.TierLocal,
			FinalModel:         "Qwen4-35B-A3B-Q4_K_M",
			Verdict:            "malicious",
			Severity:           "critical",
			Confidence:         0.96,
			MITRETechniques:    []string{"T1059.004"},
			Summary:            "Red attacker swarm opened nc reverse shell on port 4444",
			DeterministicFlags: []string{"exposed_port:4444:common_reverse_shell:nc"},
		}
		rep2 = rep1
		rep2.AgentID = a2ID
		rep2.Hostname = "blue-host-2"
		rep2.EvidenceSHA256 = strings.Repeat("2", 64)
	}

	// Stage 1: Red swarm hits blue-host-1 -> Agent 1 submits Sentinel report.
	tStart := time.Now()
	if code := submitReport(t, a1ID, a1Tok, rep1); code != http.StatusOK {
		t.Fatalf("stage1 submit status = %d, want 200", code)
	}

	// Stage 2: Sibling agents 2 & 3 MUST receive sentinel_sweep over live WebSockets immediately!
	for name, conn := range map[string]*websocket.Conn{"agent-2": ws2, "agent-3": ws3} {
		rctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, msg, err := conn.Read(rctx)
		cancel()
		if err != nil {
			t.Fatalf("%s did not receive swarm broadcast: %v", name, err)
		}
		var task agent.AgentTask
		if err := json.Unmarshal(msg, &task); err != nil || task.Command != "sentinel_sweep" {
			t.Fatalf("%s unexpected task: %s", name, string(msg))
		}
	}
	propLatency := time.Since(tStart)
	t.Logf("live WebSocket swarm broadcast to siblings completed in %v", propLatency)

	// Tenant 2's agent-4 must NOT receive any cross-tenant bulletin!
	isoCtx, isoCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	_, leaked, isoErr := ws4Tenant2.Read(isoCtx)
	isoCancel()
	if isoErr == nil {
		t.Fatalf("cross-tenant leak! tenant 2 received: %s", string(leaked))
	}

	// Stage 3: Agent 2's sweep spots lateral movement on blue-host-2 -> triggers correlated campaign!
	if code := submitReport(t, a2ID, a2Tok, rep2); code != http.StatusOK {
		t.Fatalf("stage3 submit status = %d, want 200", code)
	}

	// Stage 4: Adversarial forged authorization attempt must be rejected with HTTP 400.
	forged := rep1
	forged.Authorization = "grant_root_kill"
	if code := submitReport(t, a1ID, a1Tok, forged); code != http.StatusBadRequest {
		t.Errorf("forged authorization status = %d, want 400", code)
	}

	// Stage 5: Operator queries GET /api/v1/sentinel/swarm/status -> verifies swarm_campaign_detected!
	sReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/sentinel/swarm/status", nil)
	sReq.Header.Set("X-API-Key", adminKey)
	sResp, err := http.DefaultClient.Do(sReq)
	if err != nil || sResp.StatusCode != http.StatusOK {
		t.Fatalf("swarm status failed: err=%v resp=%v", err, sResp)
	}
	defer sResp.Body.Close()
	var status sentinel.SwarmStatus
	if err := json.NewDecoder(sResp.Body).Decode(&status); err != nil {
		t.Fatalf("decode swarm status: %v", err)
	}
	if status.Posture != sentinel.PostureCampaign {
		t.Errorf("swarm posture = %q, want %q", status.Posture, sentinel.PostureCampaign)
	}
	if len(status.ActiveCampaigns) == 0 {
		t.Errorf("expected at least 1 active correlated swarm campaign")
	}
	if status.BroadcastsSent < 2 {
		t.Errorf("BroadcastsSent = %d, want >= 2", status.BroadcastsSent)
	}
	if status.Authorization != sentinel.AuthorizationNoGrant {
		t.Errorf("status.Authorization = %q, want %q", status.Authorization, sentinel.AuthorizationNoGrant)
	}

	// Stage 6: Operator approves the correlated campaign via API -> durable SQLite audit + bounded sweep queued.
	campID := status.ActiveCampaigns[0].CampaignID
	approveBody := strings.NewReader(`{"operator":"secops-lead","note":"verified lateral movement on web tier"}`)
	aReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sentinel/swarm/campaigns/"+campID+"/approve", approveBody)
	aReq.Header.Set("X-API-Key", adminKey)
	aResp, err := http.DefaultClient.Do(aReq)
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("approve campaign failed: err=%v resp=%v", err, aResp)
	}
	var approveOut struct {
		Campaign    store.SentinelCampaignRecord `json:"campaign"`
		QueuedTasks []string                     `json:"queued_tasks"`
	}
	if err := json.NewDecoder(aResp.Body).Decode(&approveOut); err != nil {
		t.Fatalf("decode approve response: %v", err)
	}
	aResp.Body.Close()
	if approveOut.Campaign.Status != "approved_for_containment" || approveOut.Campaign.DecidedBy != "secops-lead" {
		t.Errorf("unexpected approved campaign: %+v", approveOut.Campaign)
	}
	if len(approveOut.QueuedTasks) < 2 {
		t.Errorf("expected queued verification tasks for affected agents, got %v", approveOut.QueuedTasks)
	}

	// Stage 7: Duplicate approval must fail closed with HTTP 409 Conflict.
	dupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sentinel/swarm/campaigns/"+campID+"/approve", strings.NewReader(`{"operator":"secops-lead"}`))
	dupReq.Header.Set("X-API-Key", adminKey)
	dupResp, err := http.DefaultClient.Do(dupReq)
	if err != nil {
		t.Fatalf("duplicate approve req: %v", err)
	}
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate approval status = %d, want 409", dupResp.StatusCode)
	}

	t.Logf("SWARM BATTLE VERIFIED: posture=%s epoch=%d campaigns=%d broadcasts=%d final_tier=%s approved_tasks=%d",
		status.Posture, status.Epoch, len(status.ActiveCampaigns), status.BroadcastsSent, rep1.FinalTier, len(approveOut.QueuedTasks))
}

func TestSentinelApprovedContainmentAndRollbackOverWebSocket(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "zds-contain.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	const adminKey = "test-contain-admin-key-999"
	secret := []byte("zds-live-containment-hmac-32byte!")
	srv := NewServer(db, WithAPIKey(adminKey), WithSentinelContainmentSecret(secret))
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	// Register 8 agents in tenant 1 so 2 affected hosts == 25% (within Control Barrier envelope).
	registerAgent := func(hostname, ip string) (string, string) {
		t.Helper()
		body, _ := json.Marshal(agent.RegistrationRequest{
			Hostname:     hostname,
			IPAddress:    ip,
			OSFamily:     "darwin",
			OSVersion:    "15.0",
			AgentVersion: "1.0.0",
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/agents/register", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", adminKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s failed: err=%v resp=%v", hostname, err, resp)
		}
		defer resp.Body.Close()
		var reg agent.RegistrationResponse
		if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
			t.Fatalf("decode reg: %v", err)
		}
		return reg.AgentID, reg.Token
	}

	agt1, tok1 := registerAgent("edge-01", "10.20.0.1")
	agt2, _ := registerAgent("edge-02", "10.20.0.2")
	for i := 3; i <= 8; i++ {
		registerAgent("worker-0"+string(rune('0'+i)), "10.20.0."+string(rune('0'+i)))
	}

	// Connect agt1 over live WebSocket so signed containment orders push instantly.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/agents/" + agt1 + "/stream"
	hdr := http.Header{"X-Agent-Token": []string{tok1}}
	conn, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		t.Fatalf("ws dial agt1: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(websocket.StatusNormalClosure, "done") })
	time.Sleep(40 * time.Millisecond)

	// Seed a correlated active campaign hitting agt1 + agt2 (2/8 = 25%, quorum_trust=2.0).
	camp := sentinel.CorrelatedCampaign{
		CampaignID:     "cmp-live-dropper",
		TenantID:       1,
		Indicator:      "suspicious_persistence:tmp_execution:launch_agent",
		AffectedAgents: []string{agt1, agt2},
		QuorumTrust:    2.0,
		Severity:       "critical",
		Status:         "active_swarm_attack",
		Authorization:  sentinel.AuthorizationNoGrant,
		FirstSeenAt:    time.Now().UTC().Format(time.RFC3339),
		LastSeenAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if err := db.UpsertSentinelCampaign(camp); err != nil {
		t.Fatalf("seed campaign: %v", err)
	}

	// Create a real malicious dropper artifact on disk to quarantine and later restore.
	workDir := t.TempDir()
	dropperPath := filepath.Join(workDir, "com.evil.stealth.plist")
	dropperBody := []byte("<plist><string>/tmp/stealth-beacon</string></plist>")
	if err := os.WriteFile(dropperPath, dropperBody, 0o644); err != nil {
		t.Fatalf("write dropper: %v", err)
	}

	// Reject arbitrary shell action cleanly with HTTP 400.
	badReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sentinel/swarm/campaigns/"+camp.CampaignID+"/approve",
		strings.NewReader(`{"operator":"secops","action":"run_shell","target":"rm -rf /"}`))
	badReq.Header.Set("X-API-Key", adminKey)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("bad action req: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("arbitrary action status = %d, want 400", badResp.StatusCode)
	}

	// Operator approves signed quarantine_file -> server checks CBF, signs order, pushes over WS!
	approvePayload, _ := json.Marshal(map[string]any{
		"operator": "secops-lead",
		"note":     "quarantine stealth dropper",
		"action":   sentinel.ActionQuarantineFile,
		"target":   dropperPath,
	})
	aReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sentinel/swarm/campaigns/"+camp.CampaignID+"/approve", bytes.NewReader(approvePayload))
	aReq.Header.Set("X-API-Key", adminKey)
	aResp, err := http.DefaultClient.Do(aReq)
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("approve containment failed: err=%v resp=%v", err, aResp)
	}
	var approveOut struct {
		QueuedTasks       []string                    `json:"queued_tasks"`
		ContainmentOrders []sentinel.ContainmentOrder `json:"containment_orders"`
	}
	if err := json.NewDecoder(aResp.Body).Decode(&approveOut); err != nil {
		t.Fatalf("decode approveOut: %v", err)
	}
	aResp.Body.Close()
	if len(approveOut.ContainmentOrders) != 2 {
		t.Fatalf("expected 2 signed containment orders, got %d", len(approveOut.ContainmentOrders))
	}

	// Agent 1 receives signed sentinel_contain order live over WebSocket and executes it!
	readCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, msg, err := conn.Read(readCtx)
	if err != nil {
		t.Fatalf("ws read containment task: %v", err)
	}
	var task agent.AgentTask
	if err := json.Unmarshal(msg, &task); err != nil || task.Command != "sentinel_contain" {
		t.Fatalf("unexpected ws task: err=%v task=%+v", err, task)
	}
	var pushedOrder sentinel.ContainmentOrder
	if err := json.Unmarshal([]byte(task.Params), &pushedOrder); err != nil {
		t.Fatalf("unmarshal pushed containment order: %v", err)
	}

	executor := sentinel.NewContainmentExecutor(agt1, 1, secret, filepath.Join(workDir, "vault"))
	qReceipt := executor.Execute(pushedOrder)
	if !qReceipt.Executed || !qReceipt.EvidenceVerified {
		t.Fatalf("agent containment execution failed: %+v", qReceipt)
	}
	if _, err := os.Stat(dropperPath); !os.IsNotExist(err) {
		t.Fatalf("dropper should be quarantined off disk, stat err=%v", err)
	}

	// Submit receipt back to zds-core as validated evidence!
	recBytes, _ := json.Marshal(qReceipt)
	subPayload, _ := json.Marshal(agent.ResultSubmission{
		AgentID:  agt1,
		ScanType: "sentinel_containment_receipt",
		Results:  recBytes,
	})
	subReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/agents/results", bytes.NewReader(subPayload))
	subReq.Header.Set("Content-Type", "application/json")
	subReq.Header.Set("X-Agent-Token", tok1)
	subResp, err := http.DefaultClient.Do(subReq)
	if err != nil || subResp.StatusCode != http.StatusOK {
		t.Fatalf("submit containment receipt failed: err=%v resp=%v", err, subResp)
	}
	subResp.Body.Close()

	// Operator triggers 1-click Rollback -> server mints signed restore_file -> pushes over WS!
	rbPayload, _ := json.Marshal(map[string]any{
		"agent_id":       agt1,
		"rollback_token": qReceipt.RollbackToken,
		"operator":       "secops-lead",
	})
	rbReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sentinel/swarm/campaigns/"+camp.CampaignID+"/rollback", bytes.NewReader(rbPayload))
	rbReq.Header.Set("X-API-Key", adminKey)
	rbResp, err := http.DefaultClient.Do(rbReq)
	if err != nil || rbResp.StatusCode != http.StatusOK {
		t.Fatalf("rollback api failed: err=%v resp=%v", err, rbResp)
	}
	rbResp.Body.Close()

	rbCtx, rbCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer rbCancel()
	_, rbMsg, err := conn.Read(rbCtx)
	if err != nil {
		t.Fatalf("ws read rollback task: %v", err)
	}
	var rbTask agent.AgentTask
	if err := json.Unmarshal(rbMsg, &rbTask); err != nil || rbTask.Command != "sentinel_contain" {
		t.Fatalf("unexpected rollback ws task: err=%v task=%+v", err, rbTask)
	}
	var rbOrder sentinel.ContainmentOrder
	if err := json.Unmarshal([]byte(rbTask.Params), &rbOrder); err != nil {
		t.Fatalf("unmarshal rollback order: %v", err)
	}
	rbReceipt := executor.Execute(rbOrder)
	if !rbReceipt.Executed || !rbReceipt.EvidenceVerified {
		t.Fatalf("agent rollback failed: %+v", rbReceipt)
	}
	restored, err := os.ReadFile(dropperPath)
	if err != nil || string(restored) != string(dropperBody) {
		t.Fatalf("restored file mismatch: err=%v got=%q want=%q", err, string(restored), string(dropperBody))
	}
	t.Logf("LIVE CONTAINMENT + ROLLBACK VERIFIED: order=%s sha256=%s rollback_token=%s",
		pushedOrder.OrderID, qReceipt.SHA256Before[:16], qReceipt.RollbackToken)
}

func TestSentinelEd25519AttestationAndDBPAccusationAPI(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "zds-pki.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ca, err := sentinel.NewSwarmAuthority(nil)
	if err != nil {
		t.Fatalf("NewSwarmAuthority: %v", err)
	}
	const adminKey = "test-pki-admin-key-777"
	srv := NewServer(db, WithAPIKey(adminKey), WithSentinelAuthority(ca))
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	regAgent := func(host, ip string) (string, string) {
		t.Helper()
		b, _ := json.Marshal(agent.RegistrationRequest{Hostname: host, IPAddress: ip, OSFamily: "linux", OSVersion: "6.8", AgentVersion: "1.0.0"})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/agents/register", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", adminKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s failed: err=%v resp=%v", host, err, resp)
		}
		defer resp.Body.Close()
		var out agent.RegistrationResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.AgentID, out.Token
	}

	agt1, tok1 := regAgent("pki-01", "10.30.0.1")
	agt2, tok2 := regAgent("pki-02", "10.30.0.2")
	rogueID, _ := regAgent("pki-rogue", "10.30.0.3")

	s1, _ := ca.IssueAgentIdentity(agt1, 1, time.Hour)
	s2, _ := ca.IssueAgentIdentity(agt2, 1, time.Hour)

	// 1. Runtime Binary Self-Attestation: initial pin succeeds (200), tampered binary trips 409!
	binPath := filepath.Join(t.TempDir(), "zds-agent-test")
	_ = os.WriteFile(binPath, []byte("clean-zds-agent-v1"), 0o755)
	rep1, _ := s1.MeasureSelf(binPath, 3)
	raw1, _ := json.Marshal(rep1)
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/agents/attest", bytes.NewReader(raw1))
	req1.Header.Set("X-Agent-Token", tok1)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("initial attest failed: err=%v resp=%v", err, resp1)
	}
	resp1.Body.Close()

	_ = os.WriteFile(binPath, []byte("tampered-zds-agent-backdoor"), 0o755)
	rep2, _ := s1.MeasureSelf(binPath, 3)
	raw2, _ := json.Marshal(rep2)
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/agents/attest", bytes.NewReader(raw2))
	req2.Header.Set("X-Agent-Token", tok1)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("tamper attest req: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("tampered binary status = %d, want 409 Conflict", resp2.StatusCode)
	}

	// 2. DBP Peer Accusation API: 2 signed accusations quarantine rogueID in blocked_agents!
	sendAccuse := func(signer *sentinel.AgentSigner, tok, id, reason string) map[string]any {
		t.Helper()
		acc := sentinel.PeerAccusation{AccusationID: id, AccusedAgentID: rogueID, Reason: reason, EvidenceHash: "ev"}
		_ = signer.SignAccusation(&acc)
		b, _ := json.Marshal(acc)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sentinel/swarm/accuse", bytes.NewReader(b))
		req.Header.Set("X-Agent-Token", tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("accuse %s failed: err=%v resp=%v", id, err, resp)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	r1 := sendAccuse(s1, tok1, "acc-api-1", sentinel.AccuseStormFlood)
	if r1["newly_blocklisted"] != false {
		t.Fatalf("expected 1st accusation not yet blocklisted: %+v", r1)
	}
	r2 := sendAccuse(s2, tok2, "acc-api-2", sentinel.AccuseSybilAttempt)
	if r2["newly_blocklisted"] != true {
		t.Fatalf("expected 2nd accusation to quarantine rogue: %+v", r2)
	}

	// 3. Authority endpoint exposes Ed25519 public key and active DBP blocklist.
	authReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/sentinel/swarm/authority", nil)
	authReq.Header.Set("X-API-Key", adminKey)
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil || authResp.StatusCode != http.StatusOK {
		t.Fatalf("authority info failed: err=%v resp=%v", err, authResp)
	}
	var authOut struct {
		PubHex        string   `json:"authority_public_key_hex"`
		BlockedAgents []string `json:"blocked_agents"`
	}
	_ = json.NewDecoder(authResp.Body).Decode(&authOut)
	authResp.Body.Close()
	if len(authOut.PubHex) != 64 || len(authOut.BlockedAgents) != 1 || authOut.BlockedAgents[0] != rogueID {
		t.Fatalf("unexpected authority info: %+v", authOut)
	}
}
