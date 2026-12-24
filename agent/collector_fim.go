package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// fileState holds the last known state of a monitored file.
type fileState struct {
	Hash  string
	Size  int64
	Mtime time.Time
}

// FIMCollector monitors file integrity by tracking hashes of configured paths.
type FIMCollector struct {
	paths    []string
	interval time.Duration

	mu       sync.Mutex
	baseline map[string]fileState
}

// NewFIMCollector creates a file integrity monitoring collector.
// paths are directories or files to watch. interval is the collection cycle.
func NewFIMCollector(paths []string, interval time.Duration) *FIMCollector {
	return &FIMCollector{
		paths:    paths,
		interval: interval,
		baseline: make(map[string]fileState),
	}
}

// Name returns "fim".
func (f *FIMCollector) Name() string { return "fim" }

// Interval returns the configured collection interval.
func (f *FIMCollector) Interval() time.Duration { return f.interval }

// Collect scans configured paths and returns events for created, modified,
// or deleted files since the last collection cycle.
func (f *FIMCollector) Collect(ctx context.Context) ([]CollectedEvent, error) {
	current := make(map[string]fileState)

	for _, p := range f.paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if info.IsDir() {
			f.scanDir(ctx, p, current)
		} else {
			if st, err := f.hashFile(p); err == nil {
				current[p] = st
			}
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	var events []CollectedEvent
	now := time.Now().UTC()

	// Check for new and modified files.
	for path, cur := range current {
		old, exists := f.baseline[path]
		if !exists {
			events = append(events, CollectedEvent{
				Timestamp: now,
				Source:    "fim",
				EventType: "file_created",
				Severity:  "info",
				Data: map[string]string{
					"path": path,
					"hash": cur.Hash,
					"size": fmt.Sprintf("%d", cur.Size),
				},
			})
		} else if old.Hash != cur.Hash {
			events = append(events, CollectedEvent{
				Timestamp: now,
				Source:    "fim",
				EventType: "file_modified",
				Severity:  "medium",
				Data: map[string]string{
					"path":     path,
					"old_hash": old.Hash,
					"new_hash": cur.Hash,
					"size":     fmt.Sprintf("%d", cur.Size),
				},
			})
		}
	}

	// Check for deleted files.
	for path := range f.baseline {
		if _, exists := current[path]; !exists {
			events = append(events, CollectedEvent{
				Timestamp: now,
				Source:    "fim",
				EventType: "file_deleted",
				Severity:  "high",
				Data: map[string]string{
					"path": path,
				},
			})
		}
	}

	// Update baseline.
	f.baseline = current

	return events, nil
}

// scanDir walks a directory and adds file states to the map.
func (f *FIMCollector) scanDir(ctx context.Context, dir string, out map[string]fileState) {
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // skip errors
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if info.IsDir() {
			return nil
		}
		if st, hashErr := f.hashFile(path); hashErr == nil {
			out[path] = st
		}
		return nil
	})
}

// hashFile computes SHA-256 hash of a file and returns its state.
func (f *FIMCollector) hashFile(path string) (fileState, error) {
	file, err := os.Open(path)
	if err != nil {
		return fileState{}, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return fileState{}, err
	}

	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return fileState{}, err
	}

	return fileState{
		Hash:  fmt.Sprintf("%x", h.Sum(nil)),
		Size:  info.Size(),
		Mtime: info.ModTime(),
	}, nil
}
