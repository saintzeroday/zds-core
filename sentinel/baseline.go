package sentinel

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// HostBaseline learns a rolling per-host behavioral profile (processes, listening
// ports, outbound remote peers, and persistence entries) so Sentinel detects
// zero-day and living-off-the-land deviations even when no static signature matches.
type HostBaseline struct {
	mu               sync.Mutex
	samples          int
	warmupSamples    int
	knownProcesses   map[string]int
	knownPorts       map[int]int
	knownOutbound    map[string]int
	knownProcPorts   map[string]int    // role-scoped "proc:port" -> count (reduces CDN IP churn FP)
	knownLineages    map[string]int    // "parent->child" lineage pairs
	knownPersistence map[string]string // path -> target
	ewmaProcCount    float64
	roleScopedMode   bool
}

// NewHostBaseline creates a per-host behavioral baseline engine.
// warmupSamples controls how many initial snapshots establish the baseline before
// drift alerts fire (default 1 when <= 0).
func NewHostBaseline(warmupSamples int) *HostBaseline {
	if warmupSamples <= 0 {
		warmupSamples = 1
	}
	return &HostBaseline{
		warmupSamples:    warmupSamples,
		knownProcesses:   make(map[string]int),
		knownPorts:       make(map[int]int),
		knownOutbound:    make(map[string]int),
		knownProcPorts:   make(map[string]int),
		knownLineages:    make(map[string]int),
		knownPersistence: make(map[string]string),
	}
}

// EnableRoleScopedMode switches outbound drift tracking from exact remote IP:port
// strings to role-scoped (process_name, remote_port) + (parent->child) lineage pairs,
// eliminating CDN IP churn false positives on production workstations and web servers.
func (b *HostBaseline) EnableRoleScopedMode() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roleScopedMode = true
}

type persistedBaseline struct {
	Samples          int               `json:"samples"`
	WarmupSamples    int               `json:"warmup_samples"`
	KnownProcesses   map[string]int    `json:"known_processes"`
	KnownPorts       map[int]int       `json:"known_ports"`
	KnownOutbound    map[string]int    `json:"known_outbound"`
	KnownProcPorts   map[string]int    `json:"known_proc_ports"`
	KnownLineages    map[string]int    `json:"known_lineages"`
	KnownPersistence map[string]string `json:"known_persistence"`
	EWMAProcCount    float64           `json:"ewma_proc_count"`
	RoleScopedMode   bool              `json:"role_scoped_mode"`
}

// Save atomically persists the learned host baseline to path (0600).
func (b *HostBaseline) Save(path string) error {
	b.mu.Lock()
	snap := persistedBaseline{
		Samples:          b.samples,
		WarmupSamples:    b.warmupSamples,
		KnownProcesses:   b.knownProcesses,
		KnownPorts:       b.knownPorts,
		KnownOutbound:    b.knownOutbound,
		KnownProcPorts:   b.knownProcPorts,
		KnownLineages:    b.knownLineages,
		KnownPersistence: b.knownPersistence,
		EWMAProcCount:    b.ewmaProcCount,
		RoleScopedMode:   b.roleScopedMode,
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	b.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load restores a previously saved host baseline from path.
func (b *HostBaseline) Load(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var snap persistedBaseline
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.samples = snap.Samples
	if snap.WarmupSamples > 0 {
		b.warmupSamples = snap.WarmupSamples
	}
	if snap.KnownProcesses != nil {
		b.knownProcesses = snap.KnownProcesses
	}
	if snap.KnownPorts != nil {
		b.knownPorts = snap.KnownPorts
	}
	if snap.KnownOutbound != nil {
		b.knownOutbound = snap.KnownOutbound
	}
	if snap.KnownProcPorts != nil {
		b.knownProcPorts = snap.KnownProcPorts
	}
	if snap.KnownLineages != nil {
		b.knownLineages = snap.KnownLineages
	}
	if snap.KnownPersistence != nil {
		b.knownPersistence = snap.KnownPersistence
	}
	b.ewmaProcCount = snap.EWMAProcCount
	b.roleScopedMode = snap.RoleScopedMode
	return nil
}

// Observe compares snap against the learned host baseline and returns any
// zero-day behavioral drift signals before updating the baseline state.
func (b *HostBaseline) Observe(snap HostSnapshot) []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	var drift []string
	ready := b.samples >= b.warmupSamples

	// 1. New or modified persistence entries (highest-signal zero-day backdoor indicator)
	for _, pe := range snap.Persistence {
		prevTarget, existed := b.knownPersistence[pe.Path]
		if ready {
			if !existed {
				drift = append(drift, fmt.Sprintf("baseline_drift:new_persistence:%s:%s", pe.Kind, pe.Path))
			} else if prevTarget != pe.Target && pe.Target != "" {
				drift = append(drift, fmt.Sprintf("baseline_drift:modified_persistence:%s:%s", pe.Kind, pe.Path))
			}
		}
		if !ready {
			b.knownPersistence[pe.Path] = pe.Target
		}
	}

	// 2. Newly opened listening ports
	for _, p := range snap.OpenPorts {
		if ready {
			if _, ok := b.knownPorts[p.Port]; !ok {
				drift = append(drift, fmt.Sprintf("baseline_drift:new_listening_port:%d:%s", p.Port, p.Process))
			}
		}
		if !ready {
			b.knownPorts[p.Port]++
		}
	}

	// 3. New non-loopback outbound remote peers (exact IP:port OR role-scoped proc:port)
	procByPID := make(map[string]string, len(snap.Processes))
	for _, p := range snap.Processes {
		procByPID[p.PID] = strings.ToLower(strings.TrimSpace(p.Name))
	}
	for _, conn := range snap.Connections {
		if !strings.EqualFold(conn.State, "ESTABLISHED") || conn.RemoteAddr == "" {
			continue
		}
		host, port, err := net.SplitHostPort(conn.RemoteAddr)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			continue
		}
		if b.roleScopedMode {
			roleKey := procByPID[conn.PID] + ":" + port
			if ready {
				if _, ok := b.knownProcPorts[roleKey]; !ok {
					drift = append(drift, fmt.Sprintf("baseline_drift:new_role_outbound:%s:%s:pid_%s", roleKey, conn.RemoteAddr, conn.PID))
				}
			} else {
				b.knownProcPorts[roleKey]++
			}
			continue
		}
		if ready {
			if _, ok := b.knownOutbound[conn.RemoteAddr]; !ok {
				drift = append(drift, fmt.Sprintf("baseline_drift:new_outbound_peer:%s:pid_%s", conn.RemoteAddr, conn.PID))
			}
		}
		if !ready {
			b.knownOutbound[conn.RemoteAddr]++
		}
	}

	// 4. Unseen process executables + parent->child lineage + anti-boiling-frog EWMA spike
	for _, proc := range snap.Processes {
		name := strings.TrimSpace(proc.Name)
		if name == "" {
			continue
		}
		if ready {
			if _, ok := b.knownProcesses[name]; !ok {
				drift = append(drift, fmt.Sprintf("baseline_drift:new_process:%s:pid_%s", name, proc.PID))
			}
		}
		if !ready {
			b.knownProcesses[name]++
		}
		if proc.PPID != "" {
			if parentName := procByPID[proc.PPID]; parentName != "" {
				lin := parentName + "->" + strings.ToLower(name)
				if b.roleScopedMode && ready {
					if _, ok := b.knownLineages[lin]; !ok {
						drift = append(drift, fmt.Sprintf("baseline_drift:new_lineage:%s:pid_%s", lin, proc.PID))
					}
				} else if !ready {
					b.knownLineages[lin]++
				}
			}
		}
	}

	procCount := float64(len(snap.Processes))
	if b.samples == 0 {
		b.ewmaProcCount = procCount
	} else {
		if ready && b.ewmaProcCount >= 4 && procCount > b.ewmaProcCount*2.5 {
			drift = append(drift, fmt.Sprintf("baseline_drift:process_count_spike:%.0f_vs_ewma_%.1f", procCount, b.ewmaProcCount))
		}
		// Anti-boiling-frog guard: freeze EWMA adaptation during anomalous growth (>1.5x)
		// so a patient Red swarm cannot gradually drag the baseline upward.
		if !ready || procCount <= b.ewmaProcCount*1.5 {
			b.ewmaProcCount = 0.05*procCount + 0.95*b.ewmaProcCount
		}
	}

	b.samples++
	sort.Strings(drift)
	return drift
}

// Samples returns how many host snapshots have been observed.
func (b *HostBaseline) Samples() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.samples
}
