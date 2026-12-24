package sentinel

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// BeaconDetector identifies slow-and-low periodic C2 beaconing (even with 10-20%
// randomized jitter) by computing inter-arrival mean and Coefficient of Variation
// (CV = stddev / mean) across outbound connection histories.
type BeaconDetector struct {
	mu            sync.Mutex
	minSamples    int     // minimum contact timestamps before scoring (default 5 -> 4 intervals)
	minMeanSec    float64 // ignore sub-second local bursts (default 5s)
	maxCV         float64 // periodic beacon threshold (default 0.25)
	maxHistory    int
	contactSeries map[string][]time.Time // "proc|remote" -> chronological timestamps
}

// NewBeaconDetector creates a periodic C2 beacon analyzer.
func NewBeaconDetector(minSamples int, minMeanSec, maxCV float64) *BeaconDetector {
	if minSamples < 4 {
		minSamples = 5
	}
	if minMeanSec <= 0 {
		minMeanSec = 5.0
	}
	if maxCV <= 0 {
		maxCV = 0.25
	}
	return &BeaconDetector{
		minSamples:    minSamples,
		minMeanSec:    minMeanSec,
		maxCV:         maxCV,
		maxHistory:    32,
		contactSeries: make(map[string][]time.Time),
	}
}

// RecordContact records one outbound connection event at ts and returns a deterministic
// behavioral_beacon:* flag if the series exhibits low-jitter C2 periodicity.
func (b *BeaconDetector) RecordContact(procName, remoteAddr string, ts time.Time) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	proc := strings.TrimSpace(procName)
	if proc == "" {
		proc = "unknown"
	}
	key := proc + "|" + remoteAddr

	b.mu.Lock()
	defer b.mu.Unlock()

	series := b.contactSeries[key]
	if len(series) > 0 && !ts.After(series[len(series)-1]) {
		return ""
	}
	series = append(series, ts)
	if len(series) > b.maxHistory {
		series = series[len(series)-b.maxHistory:]
	}
	b.contactSeries[key] = series

	if len(series) < b.minSamples {
		return ""
	}
	intervals := make([]float64, 0, len(series)-1)
	var sum float64
	for i := 1; i < len(series); i++ {
		dt := series[i].Sub(series[i-1]).Seconds()
		if dt <= 0 {
			continue
		}
		intervals = append(intervals, dt)
		sum += dt
	}
	if len(intervals) < b.minSamples-1 {
		return ""
	}
	mean := sum / float64(len(intervals))
	if mean < b.minMeanSec {
		return ""
	}
	var sqDiff float64
	for _, dt := range intervals {
		d := dt - mean
		sqDiff += d * d
	}
	stddev := math.Sqrt(sqDiff / float64(len(intervals)))
	cv := stddev / mean
	if cv <= b.maxCV {
		return fmt.Sprintf("behavioral_beacon:periodic_c2:%s:%s:mean_%.0fs_cv_%.2f", proc, remoteAddr, mean, cv)
	}
	return ""
}

// ObserveSnapshot feeds all established external sockets from snap into BeaconDetector.
func (b *BeaconDetector) ObserveSnapshot(snap HostSnapshot, ts time.Time) []string {
	procByPID := make(map[string]string, len(snap.Processes))
	for _, p := range snap.Processes {
		procByPID[p.PID] = p.Name
	}
	seen := make(map[string]struct{})
	var flags []string
	for _, c := range snap.Connections {
		if !strings.EqualFold(c.State, "ESTABLISHED") || c.RemoteAddr == "" {
			continue
		}
		if flag := b.RecordContact(procByPID[c.PID], c.RemoteAddr, ts); flag != "" {
			if _, dup := seen[flag]; !dup {
				seen[flag] = struct{}{}
				flags = append(flags, flag)
			}
		}
	}
	sort.Strings(flags)
	return flags
}
