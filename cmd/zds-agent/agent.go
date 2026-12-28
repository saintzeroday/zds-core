package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/sentinel"
)

// Agent is the main agent process that handles registration, heartbeats, and collection.
type Agent struct {
	cfg              *Config
	client           *Client
	state            *AgentState
	sentinel         *sentinel.Engine
	baseline         *sentinel.HostBaseline
	bulletinVerifier *sentinel.BulletinVerifier
	containment      *sentinel.ContainmentExecutor
	gossip           *sentinel.GossipNode
	watcher          *sentinel.HostWatcher
	procStream       *sentinel.ProcessEventStream
	reactiveDecoys   []*sentinel.HoneyPortTrap
	clientCert       *tls.Certificate // mTLS client cert (nil until enrolled / if mTLS off)

	startTime   time.Time
	stopCh      chan struct{}
	wg          sync.WaitGroup
	outboxMu    sync.Mutex
	outbox      *resultOutbox
	stopOnce    sync.Once
	collectMu   sync.Mutex
	lifecycleMu sync.Mutex
	stopping    bool

	// latest collection counts for heartbeat
	mu            sync.Mutex
	findingCount  int
	softwareCount int
	lastScanTime  string
}

// NewAgent builds an Agent from config, restoring saved state and any
// previously-issued mTLS client cert so reconnects present it.
func NewAgent(cfg *Config) (*Agent, error) {
	state, err := loadState(cfg.StateFilePath)
	if err != nil {
		log.Printf("warning: could not load state: %v", err)
	}

	a := &Agent{
		cfg:      cfg,
		state:    state,
		baseline: sentinel.NewHostBaseline(1),
		stopCh:   make(chan struct{}),
	}
	if secret := os.Getenv("ZDS_SENTINEL_SWARM_SECRET"); secret != "" {
		a.bulletinVerifier = sentinel.NewBulletinVerifier([]byte(secret))
	}
	a.initContainmentExecutor()
	if cfg.Sentinel.Enabled {
		if manifestPath := strings.TrimSpace(os.Getenv("ZDS_SENTINEL_MODEL_MANIFEST")); manifestPath != "" {
			modelPath := strings.TrimSpace(os.Getenv("ZDS_SENTINEL_MODEL_PATH"))
			if modelPath == "" {
				return nil, fmt.Errorf("ZDS_SENTINEL_MODEL_PATH required when ZDS_SENTINEL_MODEL_MANIFEST is set")
			}
			if _, vErr := sentinel.VerifyModelFromManifest(manifestPath, modelPath); vErr != nil {
				return nil, fmt.Errorf("sentinel model integrity check failed: %w", vErr)
			}
		}
		eng, sErr := sentinel.NewEngine(cfg.Sentinel, nil, nil)
		if sErr != nil {
			return nil, fmt.Errorf("initialize sentinel engine: %w", sErr)
		}
		a.sentinel = eng
	}
	// Restore a previously-issued mTLS client cert so reconnects present it.
	if state != nil && state.ClientCert != "" && state.ClientKey != "" {
		if cert, err := tls.X509KeyPair([]byte(state.ClientCert), []byte(state.ClientKey)); err == nil {
			a.clientCert = &cert
		} else {
			log.Printf("warning: could not load stored client cert: %v", err)
		}
	}
	a.newClient()
	return a, nil
}

// newClient (re)builds the API client with the current TLS identity and
// credentials.
func (a *Agent) newClient() {
	a.client = NewClient(a.cfg.ServerURL, a.cfg.APIKey, a.cfg.Insecure, a.cfg.ServerPin, a.clientCert)
	if a.state != nil {
		a.client.agentToken = a.state.Token
	}
}

// authHeader returns the credential headers for WebSocket dials.
func (a *Agent) authHeader() http.Header {
	h := http.Header{}
	token := ""
	if a.state != nil {
		token = a.state.Token
	}
	setAuthHeaders(h, a.cfg.APIKey, token)
	return h
}

// Start registers if needed, then launches the heartbeat, collection, task-poll,
// and push-stream loops. Returns once the loops are running (it does not block).
func (a *Agent) Start() error {
	a.startTime = time.Now()

	// Register if we don't have an agent ID
	if a.state == nil || a.state.AgentID == "" {
		if err := a.register(); err != nil {
			return err
		}
	} else {
		log.Printf("[*] resuming with agent ID: %s", a.state.AgentID)
	}

	if _, err := a.ensureOutbox(); err != nil {
		return err
	}
	a.wg.Add(1)
	go a.outboxLoop()
	// Start heartbeat loop
	a.wg.Add(1)
	go a.heartbeatLoop()

	// Start collection loop
	a.wg.Add(1)
	go a.collectLoop()

	// Start task polling loop (offline fallback)
	a.wg.Add(1)
	go a.taskPollLoop()

	// Start the persistent push stream (real-time command delivery)
	a.wg.Add(1)
	go a.streamLoop()

	// Start continuous real-time behavioral host watcher & optional LAN P2P gossip mesh
	if a.sentinel != nil {
		a.startSentinelRuntime()
	}

	// Do an immediate collection on startup
	a.launchCollection()

	return nil
}

// Stop signals all loops to exit and waits for them. Safe to call from outside
// the loops; do NOT call it from within a loop goroutine (it waits on them).
func (a *Agent) Stop() {
	a.lifecycleMu.Lock()
	a.stopping = true
	a.stopOnce.Do(func() { close(a.stopCh) })
	a.lifecycleMu.Unlock()
	a.wg.Wait()
	if a.gossip != nil {
		_ = a.gossip.Close()
	}
	a.mu.Lock()
	decoys := a.reactiveDecoys
	a.reactiveDecoys = nil
	a.mu.Unlock()
	for _, d := range decoys {
		if d != nil {
			_ = d.Close()
		}
	}
	a.outboxMu.Lock()
	if a.outbox != nil {
		a.outbox.close()
	}
	a.outboxMu.Unlock()
}

func (a *Agent) register() error {
	sysInfo, err := collectSystemInfo()
	if err != nil {
		return err
	}

	req := &agent.RegistrationRequest{
		Hostname:     sysInfo.Hostname,
		IPAddress:    sysInfo.IPAddress,
		OSFamily:     sysInfo.OSFamily,
		OSVersion:    sysInfo.OSVersion,
		AgentVersion: a.cfg.AgentVersion,
		TenantSlug:   a.cfg.TenantSlug,
		EnrollSecret: a.cfg.EnrollSecret,
	}

	resp, err := a.client.Register(req)
	if err != nil {
		return err
	}

	if !resp.Accepted {
		log.Printf("registration rejected by server")
		return nil
	}

	a.state = &AgentState{
		AgentID:                 resp.AgentID,
		TenantID:                resp.TenantID,
		Token:                   resp.Token,
		SentinelAuthorityPubHex: resp.SentinelAuthorityPubHex,
		ClientCert:              resp.ClientCert,
		ClientKey:               resp.ClientKey,
	}
	a.initContainmentExecutor()

	// mTLS: load the issued client cert so every subsequent call presents it
	// (the server now identifies us by cert).
	if resp.ClientCert != "" && resp.ClientKey != "" {
		if cert, err := tls.X509KeyPair([]byte(resp.ClientCert), []byte(resp.ClientKey)); err == nil {
			a.clientCert = &cert
			log.Printf("[*] enrolled with per-agent client certificate (mTLS)")
		} else {
			log.Printf("warning: server issued a client cert but it failed to load: %v", err)
		}
	}
	// From here on the agent authenticates with its own token.
	a.newClient()

	if err := saveState(a.cfg.StateFilePath, a.state); err != nil {
		log.Printf("warning: could not save state: %v", err)
	}

	log.Printf("[*] registered with agent ID: %s", resp.AgentID)
	return nil
}

func (a *Agent) heartbeatLoop() {
	defer a.wg.Done()
	ticker := time.NewTicker(time.Duration(a.cfg.HeartbeatSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-a.stopCh:
			return
		case <-ticker.C:
			a.sendHeartbeat()
		}
	}
}

func (a *Agent) sendHeartbeat() {
	if a.state == nil {
		return
	}

	a.mu.Lock()
	fc := a.findingCount
	sc := a.softwareCount
	lst := a.lastScanTime
	a.mu.Unlock()

	uptime := int64(time.Since(a.startTime).Seconds())

	req := &agent.HeartbeatRequest{
		AgentID:       a.state.AgentID,
		Status:        "healthy",
		Uptime:        uptime,
		LastScanTime:  lst,
		FindingCount:  fc,
		SoftwareCount: sc,
	}

	resp, err := a.client.Heartbeat(req)
	if err != nil {
		log.Printf("heartbeat failed: %v", err)
		return
	}

	if len(resp.Commands) > 0 {
		log.Printf("server sent %d commands", len(resp.Commands))
		for _, cmd := range resp.Commands {
			a.handleCommand(cmd)
		}
	}
}

func (a *Agent) collectLoop() {
	defer a.wg.Done()
	ticker := time.NewTicker(time.Duration(a.cfg.CollectSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-a.stopCh:
			return
		case <-ticker.C:
			a.collectAll()
		}
	}
}

func (a *Agent) launchCollection() {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.stopping {
		return
	}
	a.wg.Add(1)
	go func() { defer a.wg.Done(); a.collectAll() }()
}

func (a *Agent) collectAll() error {
	if !a.collectMu.TryLock() {
		return errors.New("collection already in progress")
	}
	defer a.collectMu.Unlock()
	if a.state == nil {
		return errors.New("collection recovery state unavailable")
	}

	o, err := a.ensureOutbox()
	if err != nil {
		log.Println("collection paused: recovery state unavailable")
		return errors.New("collection recovery state unavailable")
	}
	tx, err := o.conn.Begin()
	if err != nil {
		return errors.New("collection recovery state unavailable")
	}
	admissionErr := reserveOutbox(tx, 5*maxOutboxEntryBytes, false)
	tx.Rollback()
	if admissionErr != nil {
		log.Println("collection paused: recovery state is full")
		return errors.New("collection recovery state unavailable")
	}
	log.Println("[*] starting collection cycle")
	now := time.Now().UTC().Format(time.RFC3339)

	var failures []error
	// System info
	sysInfo, err := collectSystemInfo()
	if err != nil {
		log.Printf("system info collection failed: %v", err)
		failures = append(failures, errors.New("collection source failed"))
	} else {
		if err := a.submitResult("system_info", sysInfo); err != nil {
			failures = append(failures, err)
		}
	}

	// Software inventory
	software, err := collectSoftware()
	if err != nil {
		log.Printf("software collection failed: %v", err)
		failures = append(failures, errors.New("collection source failed"))
	} else {
		a.mu.Lock()
		a.softwareCount = len(software)
		a.mu.Unlock()
		if err := a.submitResult("software_inventory", software); err != nil {
			failures = append(failures, err)
		}
	}

	// Open ports
	ports, err := collectOpenPorts()
	if err != nil {
		log.Printf("port collection failed: %v", err)
		failures = append(failures, errors.New("collection source failed"))
	} else {
		a.mu.Lock()
		a.findingCount = len(ports)
		a.mu.Unlock()
		if err := a.submitResult("open_ports", ports); err != nil {
			failures = append(failures, err)
		}
	}

	// Running services
	services, err := collectServices()
	if err != nil {
		log.Printf("service collection failed: %v", err)
		failures = append(failures, errors.New("collection source failed"))
	} else {
		if err := a.submitResult("running_services", services); err != nil {
			failures = append(failures, err)
		}
	}

	// Installed patches
	patches, err := collectPatches()
	if err != nil {
		log.Printf("patch collection failed: %v", err)
		failures = append(failures, errors.New("collection source failed"))
	} else {
		if err := a.submitResult("installed_patches", patches); err != nil {
			failures = append(failures, err)
		}
	}

	// Sentinel embedded 3-tier local->frontier triage over collected host telemetry
	if a.sentinel != nil {
		snap := buildSentinelSnapshot(a.state.AgentID, sysInfo, ports, services, now)
		if a.baseline != nil {
			snap.Signals = append(snap.Signals, a.baseline.Observe(snap)...)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		report := a.sentinel.TriageSnapshot(ctx, snap)
		cancel()
		if err := a.submitResult("sentinel_triage", report); err != nil {
			failures = append(failures, err)
		} else {
			log.Printf("[*] sentinel triage complete: tier=%s verdict=%s severity=%s", report.FinalTier, report.Verdict, report.Severity)
		}
	}

	a.mu.Lock()
	a.lastScanTime = now
	a.mu.Unlock()

	log.Println("[*] collection cycle complete")
	return errors.Join(failures...)
}

func (a *Agent) submitResult(scanType string, data interface{}) error {
	raw, err := json.Marshal(data)
	if err != nil {
		log.Printf("cannot encode collection report")
		return errors.New("collection report could not be retained")
	}
	o, err := a.ensureOutbox()
	if err != nil {
		log.Printf("collection recovery state unavailable")
		return errors.New("collection report could not be retained")
	}
	body, err := json.Marshal(agent.ResultSubmission{AgentID: a.state.AgentID, ScanType: scanType, SubmissionID: uuid.NewString(), Results: raw})
	if err != nil {
		log.Printf("cannot encode collection envelope")
		return errors.New("collection report could not be retained")
	}
	if err := o.enqueue("collection", "", body); err != nil {
		log.Printf("collection admission paused: recovery state unavailable or full")
		return errors.New("collection report could not be retained")
	}
	if err := a.flushOutbox(); err != nil {
		log.Printf("collection report retained for retry")
	}
	return nil
}

func (a *Agent) taskPollLoop() {
	defer a.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-a.stopCh:
			return
		case <-ticker.C:
			a.pollTasks()
		}
	}
}

func (a *Agent) pollTasks() {
	if a.state == nil {
		return
	}

	resp, err := a.client.PollTasks(a.state.AgentID)
	if err != nil {
		log.Printf("task poll failed: %v", err)
		return
	}

	for _, task := range resp.Tasks {
		log.Printf("[*] executing task: %s (%s)", task.Command, task.TaskID)
		a.executeTask(task)
	}
}

func (a *Agent) executeTask(task agent.AgentTask) {
	// Live terminal is a long-lived bridge, not a one-shot task — handle it
	// separately (no result reporting; the session ends when the shell exits).
	if task.Command == "open_terminal" {
		go a.openRemoteTerminal(task.Params)
		return
	}

	// Revocation: the server told this agent to stand down. Stop in a separate
	// goroutine (Stop waits on the loops, and we're running inside one).
	if task.Command == "deregister" {
		log.Println("[!] server revoked this agent — shutting down")
		go a.Stop()
		return
	}

	o, err := a.ensureOutbox()
	if err != nil {
		log.Println("task admission paused: recovery state unavailable")
		return
	}
	admitted, err := o.beginTask(task)
	if err != nil || !admitted {
		if err != nil {
			log.Println("task admission refused: retained identity or capacity requires review")
		}
		a.flushOutbox()
		return
	}
	taskCtx, taskCancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer taskCancel()
	executionDone := make(chan struct{})
	defer close(executionDone)
	go func() {
		select {
		case <-a.stopCh:
			taskCancel()
		case <-executionDone:
		}
	}()
	var output string
	var exitCode int
	var taskErr error

	switch task.Command {
	case "collect_software", "collect_now":
		taskErr = a.collectAll()
		output = "collection results retained for delivery"
	case "collect_patches":
		patches, err := collectPatches()
		if err == nil {
			err = a.submitResult("installed_patches", patches)
			output = fmt.Sprintf("%d patches collected", len(patches))
		}
		taskErr = err
	case "collect_services":
		services, err := collectServices()
		if err == nil {
			err = a.submitResult("running_services", services)
			output = fmt.Sprintf("%d services collected", len(services))
		}
		taskErr = err
	case "scan_ports":
		output, exitCode, taskErr = runShellContext(taskCtx, portScanCommand())
	case "ad_scan":
		output, taskErr = runADScanTask(task.Params)
	case "sentinel_sweep":
		output, taskErr = a.runSentinelSweep(taskCtx, task.Params)
	case "sentinel_contain":
		output, taskErr = a.runSentinelContain(task.Params)
	case "run_command":
		if task.Params == "" {
			taskErr = fmt.Errorf("run_command requires a command in params")
		} else {
			output, exitCode, taskErr = runShellContext(taskCtx, task.Params)
		}
	default:
		taskErr = fmt.Errorf("unknown task command: %s", task.Command)
	}

	status := "completed"
	errStr := ""
	if taskErr != nil {
		status = "failed"
		errStr = taskErr.Error()
		log.Printf("task %s (%s) failed: %v", task.TaskID, task.Command, taskErr)
	}
	output = boundedTaskText(output, 1<<20)
	errStr = boundedTaskText(errStr, 64<<10)
	body, err := json.Marshal(agent.TaskResultSubmission{Status: status, Result: output, ExitCode: exitCode, Error: errStr})
	if err != nil {
		log.Println("task report encoding failed; attempt retained for review")
		return
	}
	if err := o.finishTask(task.TaskID, body); err != nil {
		log.Println("task result recovery write failed; attempt retained for review")
		return
	}
	if err := a.flushOutbox(); err != nil {
		log.Println("task result retained for retry")
	}

}

// runShell executes a command locally and returns combined output + exit code.
// On Windows it runs through PowerShell; elsewhere through /bin/sh.
func boundedTaskText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return text[:limit] + "\n[output truncated at agent evidence limit]"
}

func runShell(command string) (string, int, error) {
	return runShellContext(context.Background(), command)
}

func runShellContext(ctx context.Context, command string) (string, int, error) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "powershell", "-NonInteractive", "-NoProfile", "-Command", command)
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", command)
	}
	configureTaskCommand(cmd)
	out := &boundedTaskOutput{}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return out.String(), -1, ctx.Err()
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return out.String(), ee.ExitCode(), nil // non-zero exit is a result, not a transport error
		}
		return out.String(), -1, err
	}
	return out.String(), 0, nil
}

// portScanCommand lists the host's listening ports for the scan_ports task.
func portScanCommand() string {
	if runtime.GOOS == "windows" {
		return "netstat -ano | Select-String 'LISTENING'"
	}
	return "ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null"
}

func (a *Agent) handleCommand(cmd string) {
	switch cmd {
	case "collect_now":
		a.launchCollection()
	case "deregister":
		log.Println("[!] server requested deregistration")
		// Stop() waits on the loops; handleCommand runs inside the heartbeat
		// goroutine, so calling it directly would self-deadlock. Stop async.
		go a.Stop()
	default:
		log.Printf("unknown command: %s", cmd)
	}
}

// boundedTaskOutput keeps a visible truncation marker without blocking a child.
type boundedTaskOutput struct {
	mu        sync.Mutex
	data      []byte
	truncated bool
}

func (b *boundedTaskOutput) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	remaining := (1 << 20) - len(b.data)
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	b.data = append(b.data, p...)
	return n, nil
}
func (b *boundedTaskOutput) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	text := string(b.data)
	if b.truncated {
		text += "\n[output truncated at agent evidence limit]"
	}
	return strings.Clone(text)
}
