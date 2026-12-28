package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/sentinel"
)

func buildSentinelSnapshot(
	agentID string,
	sysInfo *agent.SystemInfo,
	ports []agent.OpenPort,
	services []agent.ServiceInfo,
	collectedAt string,
) sentinel.HostSnapshot {
	snap := sentinel.HostSnapshot{
		AgentID:     agentID,
		CollectedAt: collectedAt,
	}
	if sysInfo != nil {
		snap.Hostname = sysInfo.Hostname
		snap.OSFamily = sysInfo.OSFamily
		snap.OSVersion = sysInfo.OSVersion
	}
	if len(ports) > 0 {
		limit := min(len(ports), 64)
		snap.OpenPorts = make([]sentinel.PortSummary, 0, limit)
		for _, p := range ports[:limit] {
			snap.OpenPorts = append(snap.OpenPorts, sentinel.PortSummary{
				Port:     p.Port,
				Protocol: p.Protocol,
				Process:  p.Process,
				PID:      p.PID,
				BindAddr: p.BindAddr,
			})
		}
	}
	if len(services) > 0 {
		limit := min(len(services), 48)
		snap.Services = make([]sentinel.ServiceBrief, 0, limit)
		for _, svc := range services[:limit] {
			snap.Services = append(snap.Services, sentinel.ServiceBrief{
				Name:   svc.Name,
				Status: svc.Status,
				PID:    svc.PID,
			})
		}
	}

	collectCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	snap.Processes = collectBoundedProcesses(collectCtx, 32)
	snap.Connections = collectBoundedConnections(collectCtx, 32)
	snap.Persistence = collectPersistenceEntries(32)
	return snap
}

func collectBoundedProcesses(ctx context.Context, limit int) []sentinel.ProcessBrief {
	ppidByPID := collectUnixPPIDs(ctx)
	events, err := agent.NewProcessCollector(0).Collect(ctx)
	if err != nil || len(events) == 0 {
		return nil
	}
	var flagged, routine []sentinel.ProcessBrief
	for _, ev := range events {
		cmd := sentinel.RedactSecrets(ev.Data["cmdline"])
		if len(cmd) > 200 {
			cmd = cmd[:200]
		}
		pid := ev.Data["pid"]
		pb := sentinel.ProcessBrief{
			PID:     pid,
			PPID:    ppidByPID[pid],
			Name:    ev.Data["name"],
			User:    ev.Data["user"],
			CmdLine: cmd,
		}
		// Always prioritize any process triggering deterministic behavioral rules.
		if len(sentinel.EvaluateDeterministicSignals(sentinel.HostSnapshot{Processes: []sentinel.ProcessBrief{pb}})) > 0 {
			flagged = append(flagged, pb)
		} else if len(routine) < limit {
			routine = append(routine, pb)
		}
	}
	out := append(flagged, routine...)
	if len(out) > limit+len(flagged) {
		out = out[:limit+len(flagged)]
	}
	return out
}

func collectUnixPPIDs(ctx context.Context) map[string]string {
	out := make(map[string]string)
	if runtime.GOOS == "windows" {
		return out
	}
	raw, err := exec.CommandContext(ctx, "ps", "-eo", "pid=,ppid=").Output()
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			out[fields[0]] = fields[1]
		}
	}
	return out
}

func collectBoundedConnections(ctx context.Context, limit int) []sentinel.NetConnBrief {
	events, err := agent.NewNetConnCollector(0).Collect(ctx)
	if err != nil || len(events) == 0 {
		return nil
	}
	var out []sentinel.NetConnBrief
	for _, ev := range events {
		state := ev.Data["state"]
		if !strings.EqualFold(state, "ESTABLISHED") {
			continue
		}
		out = append(out, sentinel.NetConnBrief{
			Protocol:   ev.Data["protocol"],
			LocalAddr:  ev.Data["local_addr"],
			RemoteAddr: ev.Data["remote_addr"],
			State:      state,
			PID:        ev.Data["pid"],
		})
		if len(out) >= limit {
			break
		}
	}
	return out
}

func collectPersistenceEntries(limit int) []sentinel.PersistenceEntry {
	type dirSpec struct {
		kind string
		dir  string
	}
	var specs []dirSpec
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "darwin":
		if home != "" {
			specs = append(specs, dirSpec{"launch_agent", filepath.Join(home, "Library", "LaunchAgents")})
		}
		specs = append(specs,
			dirSpec{"launch_agent", "/Library/LaunchAgents"},
			dirSpec{"launch_daemon", "/Library/LaunchDaemons"},
		)
	case "linux":
		specs = append(specs,
			dirSpec{"cron", "/etc/cron.d"},
			dirSpec{"systemd", "/etc/systemd/system"},
		)
	}
	var entries []sentinel.PersistenceEntry
	for _, sp := range specs {
		items, err := os.ReadDir(sp.dir)
		if err != nil {
			continue
		}
		for _, it := range items {
			if it.IsDir() || strings.HasPrefix(it.Name(), ".") {
				continue
			}
			full := filepath.Join(sp.dir, it.Name())
			target := ""
			if raw, rErr := os.ReadFile(full); rErr == nil {
				snippet := strings.Join(strings.Fields(string(raw)), " ")
				if len(snippet) > 180 {
					snippet = snippet[:180]
				}
				target = sentinel.RedactSecrets(snippet)
			}
			entries = append(entries, sentinel.PersistenceEntry{
				Kind:   sp.kind,
				Path:   full,
				Target: target,
			})
			if len(entries) >= limit {
				return entries
			}
		}
	}
	return entries
}

func runSentinelOnce(cfg sentinel.Config) error {
	eng, err := sentinel.NewEngine(cfg, nil, nil)
	if err != nil {
		return err
	}
	sysInfo, _ := collectSystemInfo()
	ports, _ := collectOpenPorts()
	services, _ := collectServices()
	now := time.Now().UTC().Format(time.RFC3339)

	snap := buildSentinelSnapshot("local-standalone", sysInfo, ports, services, now)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	report := eng.TriageSnapshot(ctx, snap)
	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return sentinel.ValidateReport(report)
}

func (a *Agent) tenantID() int64 {
	if a.state != nil && a.state.TenantID > 0 {
		return a.state.TenantID
	}
	return 1
}

func (a *Agent) initContainmentExecutor() {
	if a.state == nil || a.state.AgentID == "" {
		return
	}
	tid := a.tenantID()
	if pubHex := strings.TrimSpace(a.state.SentinelAuthorityPubHex); pubHex != "" {
		if pub, err := hex.DecodeString(pubHex); err == nil && len(pub) == ed25519.PublicKeySize {
			exec := sentinel.NewContainmentExecutor(a.state.AgentID, tid, nil, "")
			exec.SetAuthorityPublicKey(ed25519.PublicKey(pub))
			a.containment = exec
			return
		}
	}
	if secret := os.Getenv("ZDS_SENTINEL_SWARM_SECRET"); secret != "" {
		a.containment = sentinel.NewContainmentExecutor(a.state.AgentID, tid, []byte(secret), "")
	}
}

func (a *Agent) runSentinelSweep(ctx context.Context, rawBulletin string) (string, error) {
	if a.state == nil {
		return "", fmt.Errorf("agent state unavailable for sentinel sweep")
	}
	var bulletin sentinel.SwarmThreatBulletin
	if rawBulletin != "" {
		if err := json.Unmarshal([]byte(rawBulletin), &bulletin); err != nil {
			return "", fmt.Errorf("invalid swarm threat bulletin: %w", err)
		}
		if a.bulletinVerifier == nil {
			return "", fmt.Errorf("rejected swarm bulletin: ZDS_SENTINEL_SWARM_SECRET not configured to verify signatures")
		}
		if err := a.bulletinVerifier.VerifyAndAdvance(bulletin); err != nil {
			return "", fmt.Errorf("rejected untrusted swarm bulletin: %w", err)
		}
	}
	sysInfo, _ := collectSystemInfo()
	ports, _ := collectOpenPorts()
	services, _ := collectServices()
	now := time.Now().UTC().Format(time.RFC3339)

	snap := buildSentinelSnapshot(a.state.AgentID, sysInfo, ports, services, now)
	if a.baseline != nil {
		snap.Signals = append(snap.Signals, a.baseline.Observe(snap)...)
	}
	for _, ind := range bulletin.Indicators {
		snap.Signals = append(snap.Signals, "swarm_bulletin_check:"+ind)
	}
	if bulletin.DeployReactiveDecoy {
		if addr := a.deployReactiveDecoy(bulletin.ReactiveDecoyService); addr != "" {
			snap.Signals = append(snap.Signals, "reactive_decoy_deployed:"+addr)
		}
	}

	var report sentinel.TriageReport
	if a.sentinel != nil {
		report = a.sentinel.TriageSnapshot(ctx, snap)
	} else {
		detFlags := sentinel.EvaluateDeterministicSignals(snap)
		verdict := "benign"
		sev := "low"
		summary := "Deterministic fleet sweep found no matching active threats on this host"
		if len(detFlags) > 0 {
			verdict = "suspicious"
			sev = "high"
			summary = fmt.Sprintf("Deterministic fleet sweep flagged %d local behavioral indicator(s)", len(detFlags))
		}
		rawSnap, _ := json.Marshal(snap)
		report = sentinel.TriageReport{
			SchemaVersion:      1,
			AgentID:            a.state.AgentID,
			Hostname:           snap.Hostname,
			EvidenceSHA256:     agent.TaskResultDigest(agent.TaskResultSubmission{Result: string(rawSnap)}),
			Authorization:      sentinel.AuthorizationNoGrant,
			FinalTier:          "deterministic_sweep",
			FinalModel:         "none",
			Verdict:            verdict,
			Severity:           sev,
			Confidence:         0.75,
			Summary:            summary,
			DeterministicFlags: detFlags,
			TriagedAt:          now,
		}
	}
	if err := a.submitResult("sentinel_triage", report); err != nil {
		return "", err
	}
	return fmt.Sprintf("sentinel_sweep bulletin=%s tier=%s verdict=%s severity=%s", bulletin.BulletinID, report.FinalTier, report.Verdict, report.Severity), nil
}

func (a *Agent) runSentinelContain(rawOrder string) (string, error) {
	if a.state == nil || a.state.AgentID == "" {
		return "", fmt.Errorf("agent state unavailable for sentinel containment")
	}
	if a.containment == nil {
		a.initContainmentExecutor()
	}
	if a.containment == nil {
		return "", fmt.Errorf("sentinel containment disabled: no Ed25519 authority key or ZDS_SENTINEL_SWARM_SECRET configured")
	}
	var order sentinel.ContainmentOrder
	if err := json.Unmarshal([]byte(rawOrder), &order); err != nil {
		return "", fmt.Errorf("invalid containment order json: %w", err)
	}
	receipt := a.containment.Execute(order)
	_ = a.submitResult("sentinel_containment_receipt", receipt)
	out, _ := json.Marshal(receipt)
	if !receipt.Executed {
		return string(out), fmt.Errorf("containment refused: %s", receipt.Error)
	}
	return string(out), nil
}

func defaultPersistenceWatchDirs() []string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "darwin":
		dirs := []string{"/Library/LaunchAgents", "/Library/LaunchDaemons"}
		if home != "" {
			dirs = append(dirs, filepath.Join(home, "Library", "LaunchAgents"), filepath.Join(home, ".ssh", "authorized_keys"))
		}
		return dirs
	case "linux":
		dirs := []string{"/etc/cron.d", "/etc/systemd/system"}
		if home != "" {
			dirs = append(dirs, filepath.Join(home, ".ssh", "authorized_keys"))
		}
		return dirs
	default:
		return nil
	}
}

func (a *Agent) startSentinelRuntime() {
	watchSec := a.cfg.SentinelWatchSec
	if watchSec <= 0 {
		watchSec = 5
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-a.stopCh
		cancel()
	}()

	// Optional partition-tolerant LAN P2P gossip mesh (active when listen addr + shared secret set)
	if a.cfg.SentinelGossipListen != "" {
		if secret := os.Getenv("ZDS_SENTINEL_SWARM_SECRET"); secret != "" && a.state != nil {
			gn, err := sentinel.NewGossipNode(
				a.state.AgentID,
				a.tenantID(),
				a.cfg.SentinelGossipListen,
				a.cfg.SentinelGossipPeers,
				[]byte(secret),
				func(pkt sentinel.GossipPacket) {
					if raw, mErr := json.Marshal(pkt.Bulletin); mErr == nil {
						go func() {
							sweepCtx, sweepCancel := context.WithTimeout(ctx, 2*time.Minute)
							defer sweepCancel()
							_, _ = a.runSentinelSweep(sweepCtx, string(raw))
						}()
					}
				},
			)
			if err == nil {
				a.gossip = gn
				gn.Start(ctx)
			}
		}
	}

	watcher := sentinel.NewHostWatcher(
		time.Duration(watchSec)*time.Second,
		func(wCtx context.Context) (sentinel.HostSnapshot, error) {
			sysInfo, _ := collectSystemInfo()
			ports, _ := collectOpenPorts()
			services, _ := collectServices()
			aid := "local"
			if a.state != nil {
				aid = a.state.AgentID
			}
			return buildSentinelSnapshot(aid, sysInfo, ports, services, time.Now().UTC().Format(time.RFC3339)), nil
		},
		a.baseline,
		defaultPersistenceWatchDirs(),
		func(ev sentinel.WatchEvent) {
			tCtx, tCancel := context.WithTimeout(ctx, 2*time.Minute)
			defer tCancel()
			report := a.sentinel.TriageSnapshot(tCtx, ev.Snapshot)
			_ = a.submitResult("sentinel_triage", report)
			if a.gossip != nil && report.Verdict != "benign" {
				_, _ = a.gossip.Publish(sentinel.SwarmThreatBulletin{
					BulletinID:      "p2p-" + report.EvidenceSHA256[:12],
					Epoch:           time.Now().UnixNano(),
					TenantID:        a.tenantID(),
					OriginAgentID:   report.AgentID,
					OriginHostname:  report.Hostname,
					Severity:        report.Severity,
					Verdict:         report.Verdict,
					Indicators:      ev.Triggers,
					MITRETechniques: report.MITRETechniques,
					Summary:         report.Summary,
					EvidenceSHA256:  report.EvidenceSHA256,
					IssuedAt:        ev.DetectedAt,
				})
			}
		},
	)
	if a.state != nil && a.state.AgentID != "" {
		if cm, cErr := sentinel.NewCanaryManager(a.state.AgentID, ""); cErr == nil {
			watcher.SetCanaries(cm)
		}
	}

	ps := sentinel.NewProcessEventStream(150*time.Millisecond, 256, nil)
	watcher.SetProcessStream(ps)
	a.mu.Lock()
	a.watcher = watcher
	a.procStream = ps
	a.mu.Unlock()

	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		ps.Start(ctx)
	}()

	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		watcher.Run(ctx)
	}()

	// Enforce temporary containment leases (auto-unwind expired blocks/quarantines).
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if a.containment != nil {
					for _, rec := range a.containment.SweepExpiredLeases() {
						_ = a.submitResult("sentinel_containment_receipt", rec)
					}
				}
			}
		}
	}()
}

const maxReactiveDecoysPerAgent = 3

func (a *Agent) deployReactiveDecoy(service string) string {
	a.mu.Lock()
	if len(a.reactiveDecoys) >= maxReactiveDecoysPerAgent {
		a.mu.Unlock()
		return ""
	}
	w := a.watcher
	a.mu.Unlock()

	if strings.TrimSpace(service) == "" {
		service = "internal-redis"
	}
	banner := "-NOAUTH Authentication required.\r\n"
	switch strings.ToLower(service) {
	case "internal-ssh", "ssh":
		banner = "SSH-2.0-OpenSSH_9.6\r\n"
	case "internal-http-admin", "http":
		banner = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Admin\"\r\n\r\n"
	}
	bindAddr := os.Getenv("ZDS_SENTINEL_DECOY_BIND")
	if strings.TrimSpace(bindAddr) == "" {
		bindAddr = "127.0.0.1:0"
	}
	hp, err := sentinel.NewHoneyPortTrap(service, bindAddr, banner, nil)
	if err != nil {
		return ""
	}
	decoyCtx, cancel := context.WithCancel(context.Background())
	go func() {
		<-a.stopCh
		cancel()
	}()
	hp.Start(decoyCtx)

	a.mu.Lock()
	if len(a.reactiveDecoys) >= maxReactiveDecoysPerAgent {
		a.mu.Unlock()
		cancel()
		_ = hp.Close()
		return ""
	}
	a.reactiveDecoys = append(a.reactiveDecoys, hp)
	a.mu.Unlock()
	if w != nil {
		w.AddHoneyPort(hp)
	}
	return hp.Addr()
}
