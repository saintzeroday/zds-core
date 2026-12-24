package sentinel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPolymorphicRedSwarmKillChainCanaryAndMemory(t *testing.T) {
	// 1. CanaryManager plants decoys, stays quiet while untouched, and fires instantly on tamper/delete.
	canaryDir := t.TempDir()
	cm, err := NewCanaryManager("host-db-03", canaryDir)
	if err != nil {
		t.Fatalf("NewCanaryManager: %v", err)
	}
	if len(cm.Paths()) < 3 {
		t.Fatalf("expected >=3 canary decoys, got %d", len(cm.Paths()))
	}
	if triggers := cm.Check(); len(triggers) != 0 {
		t.Fatalf("untouched canaries fired false positive triggers: %v", triggers)
	}

	// Simulate Red AI Swarm modifying a decoy credential file and deleting another.
	decoy0 := cm.Paths()[0]
	decoy1 := cm.Paths()[1]
	if err := os.WriteFile(decoy0, []byte("stolen"), 0o600); err != nil {
		t.Fatalf("tamper decoy0: %v", err)
	}
	if err := os.Remove(decoy1); err != nil {
		t.Fatalf("remove decoy1: %v", err)
	}
	canaryTriggers := cm.Check()
	if len(canaryTriggers) < 2 {
		t.Fatalf("expected tampered + deleted canary triggers, got %v", canaryTriggers)
	}
	joinedCanary := strings.Join(canaryTriggers, ",")
	if !strings.Contains(joinedCanary, "canary_tripwire:tampered:") || !strings.Contains(joinedCanary, "canary_tripwire:deleted:") {
		t.Fatalf("missing expected canary tripwire events: %v", canaryTriggers)
	}

	// 2. HostWatcher integrates CanaryManager and emits immediate WatchEvent on decoy tamper.
	watcher := NewHostWatcher(
		50*time.Millisecond,
		func(context.Context) (HostSnapshot, error) {
			return HostSnapshot{AgentID: "host-db-03", Hostname: "db-03"}, nil
		},
		NewHostBaseline(1),
		nil,
		nil,
	)
	cmWatch, err := NewCanaryManager("host-watch", t.TempDir())
	if err != nil {
		t.Fatalf("NewCanaryManager watch: %v", err)
	}
	watcher.SetCanaries(cmWatch)
	if ev, err := watcher.PollOnce(context.Background()); err != nil || ev != nil {
		t.Fatalf("prime PollOnce = (%+v, %v), want (nil, nil)", ev, err)
	}
	_ = os.Remove(cmWatch.Paths()[0])
	if ev, err := watcher.PollOnce(context.Background()); err != nil || ev == nil {
		t.Fatalf("expected WatchEvent on canary deletion, got (%+v, %v)", ev, err)
	}

	// 3. Polymorphic Red AI Swarm attacks 3 distinct hosts with ZERO repeated IOC strings!
	coord := NewSwarmCoordinator(0)

	// Host 1: Initial execution (curl | sh)
	d1, err := coord.IngestReport(1, TriageReport{
		SchemaVersion:      1,
		AgentID:            "host-web-01",
		Hostname:           "web-01",
		EvidenceSHA256:     strings.Repeat("1", 64),
		Authorization:      AuthorizationNoGrant,
		FinalTier:          TierTiny,
		FinalModel:         "zds-sentinel-qwen3-1.7b-Q8_0",
		Verdict:            "malicious",
		Severity:           "high",
		Confidence:         0.94,
		MITRETechniques:    []string{"T1059.004"},
		Summary:            "curl pipe shell execution on web-01",
		DeterministicFlags: []string{"suspicious_process:curl_pipe_shell:sh:pid_4112"},
	})
	if err != nil || !d1.Accepted || d1.CampaignTriggered != nil {
		t.Fatalf("stage 1 unexpected decision: %+v err=%v", d1, err)
	}

	// Host 2: Mutated stealth persistence drop (zero IOC overlap with Host 1!)
	d2, err := coord.IngestReport(1, TriageReport{
		SchemaVersion:      1,
		AgentID:            "host-app-02",
		Hostname:           "app-02",
		EvidenceSHA256:     strings.Repeat("2", 64),
		Authorization:      AuthorizationNoGrant,
		FinalTier:          TierLocal,
		FinalModel:         "Qwen4-35B-A3B",
		Verdict:            "malicious",
		Severity:           "critical",
		Confidence:         0.96,
		MITRETechniques:    []string{"T1543.001"},
		Summary:            "stealth launchagent dropped on app-02",
		DeterministicFlags: []string{"realtime_watch:persistence_created:/tmp/com.stealth.sync.plist"},
	})
	if err != nil || !d2.Accepted {
		t.Fatalf("stage 2 failed: %+v err=%v", d2, err)
	}
	if d2.CampaignTriggered == nil || !strings.HasPrefix(d2.CampaignTriggered.Indicator, "polymorphic_killchain:") {
		t.Fatalf("expected polymorphic kill-chain campaign on stage 2, got %+v", d2.CampaignTriggered)
	}

	// Host 3: Canary tripwire + outbound C2 beacon to unique IP
	d3, err := coord.IngestReport(1, TriageReport{
		SchemaVersion:      1,
		AgentID:            "host-db-03",
		Hostname:           "db-03",
		EvidenceSHA256:     strings.Repeat("3", 64),
		Authorization:      AuthorizationNoGrant,
		FinalTier:          TierLocal,
		FinalModel:         "Qwen4-35B-A3B",
		Verdict:            "malicious",
		Severity:           "critical",
		Confidence:         0.99,
		MITRETechniques:    []string{"T1552.001", "T1071.001"},
		Summary:            "canary credential decoy tampered with outbound C2 beacon",
		DeterministicFlags: append(canaryTriggers, "suspicious_outbound:reverse_shell_port:198.51.100.88:4444:pid_7731"),
	})
	if err != nil || !d3.Accepted || d3.AttackGraph == nil {
		t.Fatalf("stage 3 failed: %+v err=%v", d3, err)
	}
	if !d3.AttackGraph.PolymorphicActive || len(d3.AttackGraph.AffectedAgents) != 3 {
		t.Fatalf("expected polymorphic graph across 3 hosts, got %+v", d3.AttackGraph)
	}
	if d3.AttackGraph.PredictedNextStage != "impact" {
		t.Errorf("PredictedNextStage = %q, want impact", d3.AttackGraph.PredictedNextStage)
	}
	if len(d3.AttackGraph.Edges) == 0 {
		t.Errorf("expected directed temporal edges across kill-chain stages")
	}

	// Verify auto-extracted non-executing playbook recommendations (quarantine_file + block_ip + terminate_pid).
	actions := make(map[string]string)
	for _, rec := range d3.AttackGraph.Recommendations {
		if rec.Authorization != AuthorizationNoGrant {
			t.Errorf("recommendation violated no_grant: %+v", rec)
		}
		actions[rec.Action] = rec.Target
	}
	if actions[ActionQuarantineFile] != "/tmp/com.stealth.sync.plist" {
		t.Errorf("expected quarantine_file /tmp/com.stealth.sync.plist, got %v", actions)
	}
	if actions[ActionBlockIP] != "198.51.100.88" {
		t.Errorf("expected block_ip 198.51.100.88, got %v", actions)
	}

	// 4. Semantic Threat Memory Learning Loop: operator approves campaign -> repeat wave gets boosted!
	coord.RecordCampaignDisposition(1, *d3.CampaignTriggered, true, "secops-lead", "block_ip:198.51.100.88")
	dWave2, err := coord.IngestReport(1, TriageReport{
		SchemaVersion:      1,
		AgentID:            "host-edge-04",
		Hostname:           "edge-04",
		EvidenceSHA256:     strings.Repeat("4", 64),
		Authorization:      AuthorizationNoGrant,
		FinalTier:          TierTiny,
		FinalModel:         "zds-sentinel-qwen3-1.7b-Q8_0",
		Verdict:            "malicious",
		Severity:           "critical",
		Confidence:         0.95,
		Summary:            "polymorphic killchain execution persistence credential_access command_and_control block_ip 198.51.100.88",
		DeterministicFlags: []string{"polymorphic_killchain:execution->persistence->credential_access->command_and_control"},
	})
	if err != nil || !dWave2.ApprovedMemoryBoost || len(dWave2.MemoryMatches) == 0 {
		t.Fatalf("expected ApprovedMemoryBoost on repeat wave, got boost=%v matches=%+v", dWave2.ApprovedMemoryBoost, dWave2.MemoryMatches)
	}

	// Strict tenant isolation: Tenant 2 must NEVER recall Tenant 1's memory!
	t2Matches := coord.Memory().Recall(context.Background(), 2, "polymorphic killchain execution persistence", 3)
	if len(t2Matches) != 0 {
		t.Errorf("cross-tenant memory leak: tenant 2 recalled %+v", t2Matches)
	}

	// Operator-dismissed false positive suppresses alert fatigue on repeat benign pattern.
	coord.RecordCampaignDisposition(1, CorrelatedCampaign{
		CampaignID: "cmp-fp-dev",
		TenantID:   1,
		Indicator:  "exposed_port:8080:dev_preview:gopls",
	}, false, "secops-lead", "")
	fpMatches := coord.Memory().Recall(context.Background(), 1, "exposed_port:8080:dev_preview:gopls", 3)
	_, knownFP := ClassifyPrecedent(fpMatches)
	if !knownFP {
		t.Errorf("expected KnownFalsePositive=true for dismissed dev pattern, matches=%+v", fpMatches)
	}
}

func TestThreatMemoryLoopbackDenseEmbeddingRecall(t *testing.T) {
	// Mock local loopback nomic-embed-text-v1.5 /v1/embeddings endpoint.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Input string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		vec := []float64{0.1, 0.9, 0.0}
		if strings.Contains(strings.ToLower(req.Input), "ransomware") || strings.Contains(strings.ToLower(req.Input), "encrypt") {
			vec = []float64{0.98, 0.15, 0.05}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"embedding": vec}},
		})
	}))
	defer ts.Close()

	mem := NewThreatMemory(ts.URL)
	mem.Remember(context.Background(), ThreatPrecedent{
		PrecedentID: "p-ransom-1",
		TenantID:    1,
		CampaignID:  "cmp-ransom",
		Disposition: DispositionApproved,
		Text:        "mass ransomware file encryption detected",
		Playbook:    "terminate_pid",
		RecordedBy:  "secops",
	})

	// Semantically related query with ZERO lexical word overlap ("encrypt" vs "ransomware" handled by dense vector!).
	matches := mem.Recall(context.Background(), 1, "rapid encrypt burst on finance share", 2)
	if len(matches) == 0 || matches[0].CampaignID != "cmp-ransom" || matches[0].Similarity < 0.95 {
		t.Fatalf("expected dense embedding recall match, got %+v", matches)
	}
}
