package execution

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/shadowbuilder"
)

type Event struct {
	Type     string    `json:"type"`
	TaskID   string    `json:"task_id"`
	TenantID int64     `json:"tenant_id"`
	At       time.Time `json:"at"`
	Data     any       `json:"data"`
}

// Recorder is control-plane-owned. Failure is fatal before further execution.
// Existing auditlog.Logger adapters can use these events without a new service.
type Recorder interface{ Record(Event) error }

// Journal writes bounded, structured evidence outside the worker. The containing
// directory must be private. Creation is exclusive; existing evidence is kept.
type Journal struct {
	mu   sync.Mutex
	file *os.File
}

func NewJournal(filename string) (*Journal, error) {
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	return &Journal{file: f}, nil
}
func (j *Journal) Record(e Event) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := json.NewEncoder(j.file).Encode(e); err != nil {
		return err
	}
	if err := j.file.Sync(); err != nil {
		return err
	}
	slog.Info("execution lifecycle", "event", e.Type, "task_id", e.TaskID, "tenant_id", e.TenantID)
	return nil
}
func (j *Journal) Close() error { return j.file.Close() }

// Reuse ZDS's existing credential detector. Suppress the entire text on a
// match, including private-key blocks. This is defense in depth, not a claim
// to detect arbitrary or encoded secrets. This slice grants no credentials.
func safeText(s string) string {
	if len(shadowbuilder.Redact(s, "execution")) > 0 {
		return "[redacted: possible credential]"
	}
	return s
}
func safeCommand(c Command) Command {
	out := Command{Argv: make([]string, len(c.Argv))}
	for i, a := range c.Argv {
		out.Argv[i] = safeText(a)
	}
	return out
}
func safeResult(r CommandResult) CommandResult {
	r.Stdout = safeText(r.Stdout)
	r.Stderr = safeText(r.Stderr)
	return r
}
func decisionError(d Decision) error {
	if d.Outcome == RequireHuman {
		return fmt.Errorf("%w: %s", ErrApprovalRequired, d.Reason)
	}
	return fmt.Errorf("%w: %s", ErrDenied, d.Reason)
}
