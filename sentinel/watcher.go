package sentinel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// WatchEvent is a real-time host anomaly event emitted immediately when a new
// suspicious process, outbound socket, or persistence file modification occurs,
// without waiting for a 5-minute periodic poll cycle.
type WatchEvent struct {
	DetectedAt string       `json:"detected_at"`
	Triggers   []string     `json:"triggers"`
	Snapshot   HostSnapshot `json:"snapshot"`
}

// SnapshotProvider supplies a live HostSnapshot to HostWatcher (injectable for tests).
type SnapshotProvider func(ctx context.Context) (HostSnapshot, error)

// HostWatcher continuously monitors live host processes, outbound sockets, and
// persistence files at high frequency (default 2s) and triggers immediate Sentinel
// callbacks whenever behavioral drift or deterministic intrusion rules fire.
type HostWatcher struct {
	interval      time.Duration
	provider      SnapshotProvider
	baseline      *HostBaseline
	beacons       *BeaconDetector
	canaries      *CanaryManager
	honeyPort     *HoneyPortTrap
	reactiveTraps []*HoneyPortTrap
	procStream    *ProcessEventStream
	watchPaths    []string
	onEvent       func(WatchEvent)

	mu         sync.Mutex
	fileHashes map[string]string
	primed     bool
}

// SetCanaries attaches active honey-token canary tripwires to the continuous watcher.
func (w *HostWatcher) SetCanaries(cm *CanaryManager) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.canaries = cm
}

// SetHoneyPort attaches an active deception TCP listener to the continuous watcher.
func (w *HostWatcher) SetHoneyPort(hp *HoneyPortTrap) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.honeyPort = hp
}

// AddHoneyPort registers an additional bounded reactive deception listener on the watcher.
func (w *HostWatcher) AddHoneyPort(hp *HoneyPortTrap) {
	if hp == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reactiveTraps = append(w.reactiveTraps, hp)
}

// SetProcessStream attaches a sub-second ephemeral process launch capture stream.
func (w *HostWatcher) SetProcessStream(ps *ProcessEventStream) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.procStream = ps
}

// NewHostWatcher constructs a continuous behavioral watcher with injectable snapshot source.
func NewHostWatcher(
	interval time.Duration,
	provider SnapshotProvider,
	baseline *HostBaseline,
	watchPaths []string,
	onEvent func(WatchEvent),
) *HostWatcher {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if baseline == nil {
		baseline = NewHostBaseline(1)
	}
	return &HostWatcher{
		interval:   interval,
		provider:   provider,
		baseline:   baseline,
		beacons:    NewBeaconDetector(5, 5.0, 0.25),
		watchPaths: append([]string(nil), watchPaths...),
		onEvent:    onEvent,
		fileHashes: make(map[string]string),
	}
}

// PollOnce runs one immediate behavioral + persistence-file inspection tick and
// returns a WatchEvent if any deterministic signal, baseline drift, or persistence
// file change was detected.
func (w *HostWatcher) PollOnce(ctx context.Context) (*WatchEvent, error) {
	snap, err := w.provider(ctx)
	if err != nil {
		return nil, err
	}

	w.mu.Lock()
	cm := w.canaries
	hp := w.honeyPort
	traps := append([]*HoneyPortTrap(nil), w.reactiveTraps...)
	ps := w.procStream
	w.mu.Unlock()

	if ps != nil {
		if ephemeral := ps.Drain(); len(ephemeral) > 0 {
			existing := make(map[string]struct{}, len(snap.Processes))
			for _, p := range snap.Processes {
				existing[procEventKey(p)] = struct{}{}
			}
			for _, ep := range ephemeral {
				if _, dup := existing[procEventKey(ep)]; !dup {
					snap.Processes = append(snap.Processes, ep)
					existing[procEventKey(ep)] = struct{}{}
				}
			}
		}
	}

	var triggers []string
	triggers = append(triggers, EvaluateDeterministicSignals(snap)...)
	triggers = append(triggers, w.baseline.Observe(snap)...)
	if w.beacons != nil {
		triggers = append(triggers, w.beacons.ObserveSnapshot(snap, time.Now().UTC())...)
	}
	triggers = append(triggers, w.checkPersistenceFiles()...)
	if cm != nil {
		triggers = append(triggers, cm.Check()...)
	}
	if hp != nil {
		triggers = append(triggers, hp.DrainSignals()...)
	}
	for _, trap := range traps {
		if trap != nil {
			triggers = append(triggers, trap.DrainSignals()...)
		}
	}

	if len(triggers) == 0 {
		return nil, nil
	}

	sort.Strings(triggers)
	snap.Signals = append(snap.Signals, triggers...)
	ev := &WatchEvent{
		DetectedAt: time.Now().UTC().Format(time.RFC3339),
		Triggers:   triggers,
		Snapshot:   snap,
	}
	if w.onEvent != nil {
		w.onEvent(*ev)
	}
	return ev, nil
}

// Run starts the continuous event-driven watcher loop until ctx is cancelled.
func (w *HostWatcher) Run(ctx context.Context) {
	// Prime baseline + persistence hashes immediately on startup.
	_, _ = w.PollOnce(ctx)

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = w.PollOnce(ctx)
		}
	}
}

func (w *HostWatcher) checkPersistenceFiles() []string {
	if len(w.watchPaths) == 0 {
		return nil
	}
	current := make(map[string]string)
	for _, root := range w.watchPaths {
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if digest, ok := hashBoundedFile(root); ok {
				current[root] = digest
			}
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			full := filepath.Join(root, e.Name())
			if digest, ok := hashBoundedFile(full); ok {
				current[full] = digest
			}
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.primed {
		w.fileHashes = current
		w.primed = true
		return nil
	}

	var alerts []string
	for path, digest := range current {
		prev, existed := w.fileHashes[path]
		if !existed {
			alerts = append(alerts, fmt.Sprintf("realtime_watch:persistence_created:%s", path))
		} else if prev != digest {
			alerts = append(alerts, fmt.Sprintf("realtime_watch:persistence_modified:%s", path))
		}
	}
	w.fileHashes = current
	return alerts
}

func hashBoundedFile(path string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil || info.Size() > 512*1024 {
		return "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16]), true
}
