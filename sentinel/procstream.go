package sentinel

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProcessSampler lists currently active OS processes for high-frequency delta tracking.
type ProcessSampler func(ctx context.Context) ([]ProcessBrief, error)

// ProcessEventStream captures short-lived ephemeral processes (e.g. 250ms shell
// one-liners) that spawn and exit between periodic HostWatcher snapshots.
// On Linux it reads /proc directly with zero subprocess overhead; on macOS it
// samples via unprivileged ps; on Windows it degrades safely to a no-op until
// ETW process tracing is enabled.
type ProcessEventStream struct {
	interval    time.Duration
	maxBuffered int
	sampler     ProcessSampler

	mu       sync.Mutex
	primed   bool
	seen     map[string]struct{}
	buffered []ProcessBrief
}

// NewProcessEventStream constructs a bounded sub-second process launch stream.
func NewProcessEventStream(interval time.Duration, maxBuffered int, sampler ProcessSampler) *ProcessEventStream {
	if interval <= 0 {
		interval = 150 * time.Millisecond
	}
	if maxBuffered <= 0 {
		maxBuffered = 256
	}
	if sampler == nil {
		sampler = defaultProcessSampler
	}
	return &ProcessEventStream{
		interval:    interval,
		maxBuffered: maxBuffered,
		sampler:     sampler,
		seen:        make(map[string]struct{}),
	}
}

// Prime captures the current set of running processes so pre-existing daemon
// processes are not emitted as new launches.
func (s *ProcessEventStream) Prime(ctx context.Context) {
	procs, err := s.sampler(ctx)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = make(map[string]struct{}, len(procs))
	for _, p := range procs {
		s.seen[procEventKey(p)] = struct{}{}
	}
	s.primed = true
}

// SampleOnce performs one delta scan and records any newly launched processes.
func (s *ProcessEventStream) SampleOnce(ctx context.Context) []ProcessBrief {
	procs, err := s.sampler(ctx)
	if err != nil {
		return nil
	}
	current := make(map[string]struct{}, len(procs))
	var launched []ProcessBrief

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.primed {
		for _, p := range procs {
			s.seen[procEventKey(p)] = struct{}{}
		}
		s.primed = true
		return nil
	}

	for _, p := range procs {
		key := procEventKey(p)
		current[key] = struct{}{}
		if _, known := s.seen[key]; !known {
			clean := sanitizeProcessBrief(p)
			launched = append(launched, clean)
			s.buffered = append(s.buffered, clean)
		}
	}
	if len(s.buffered) > s.maxBuffered {
		s.buffered = s.buffered[len(s.buffered)-s.maxBuffered:]
	}
	s.seen = current
	return launched
}

// Start runs the sub-second process launch capture loop until ctx is cancelled.
func (s *ProcessEventStream) Start(ctx context.Context) {
	s.mu.Lock()
	alreadyPrimed := s.primed
	s.mu.Unlock()
	if !alreadyPrimed {
		s.Prime(ctx)
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_ = s.SampleOnce(tickCtx)
			cancel()
		}
	}
}

// Drain returns and clears all buffered ephemeral process launches seen since
// the previous drain.
func (s *ProcessEventStream) Drain() []ProcessBrief {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buffered) == 0 {
		return nil
	}
	out := make([]ProcessBrief, len(s.buffered))
	copy(out, s.buffered)
	s.buffered = nil
	return out
}

func procEventKey(p ProcessBrief) string {
	return p.PID + "|" + p.PPID + "|" + p.Name + "|" + p.CmdLine
}

func sanitizeProcessBrief(p ProcessBrief) ProcessBrief {
	cmd := RedactSecrets(strings.TrimSpace(p.CmdLine))
	if len(cmd) > 240 {
		cmd = cmd[:240]
	}
	p.CmdLine = cmd
	p.Name = strings.TrimSpace(p.Name)
	p.User = strings.TrimSpace(p.User)
	return p
}

func defaultProcessSampler(ctx context.Context) ([]ProcessBrief, error) {
	switch runtime.GOOS {
	case "linux":
		return sampleLinuxProcFS()
	case "darwin":
		return sampleDarwinPS(ctx)
	default:
		return nil, nil
	}
}

func sampleLinuxProcFS() ([]ProcessBrief, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	out := make([]ProcessBrief, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		procDir := filepath.Join("/proc", pid)
		rawCmd, err := os.ReadFile(filepath.Join(procDir, "cmdline"))
		if err != nil {
			continue
		}
		cmdline := strings.TrimSpace(string(bytes.ReplaceAll(rawCmd, []byte{0}, []byte{' '})))
		commBytes, _ := os.ReadFile(filepath.Join(procDir, "comm"))
		name := strings.TrimSpace(string(commBytes))
		if name == "" && cmdline != "" {
			fields := strings.Fields(cmdline)
			if len(fields) > 0 {
				name = filepath.Base(fields[0])
			}
		}
		if cmdline == "" {
			cmdline = name
		}
		ppid := readLinuxPPID(filepath.Join(procDir, "stat"))
		out = append(out, ProcessBrief{
			PID:     pid,
			PPID:    ppid,
			Name:    name,
			CmdLine: cmdline,
		})
	}
	return out, nil
}

func readLinuxPPID(statPath string) string {
	raw, err := os.ReadFile(statPath)
	if err != nil {
		return ""
	}
	text := string(raw)
	rp := strings.LastIndex(text, ")")
	if rp < 0 || rp+2 >= len(text) {
		return ""
	}
	fields := strings.Fields(text[rp+2:])
	// fields[0] = state, fields[1] = ppid
	if len(fields) >= 2 {
		return fields[1]
	}
	return ""
}

func sampleDarwinPS(ctx context.Context) ([]ProcessBrief, error) {
	raw, err := exec.CommandContext(ctx, "ps", "-axww", "-o", "pid=,ppid=,user=,args=").Output()
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(raw), "\n")
	out := make([]ProcessBrief, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// pid ppid user args...
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid := fields[0]
		ppid := fields[1]
		user := fields[2]
		comm := filepath.Base(fields[3])
		cmdline := strings.Join(fields[3:], " ")
		out = append(out, ProcessBrief{
			PID:     pid,
			PPID:    ppid,
			Name:    comm,
			User:    user,
			CmdLine: cmdline,
		})
	}
	return out, nil
}
