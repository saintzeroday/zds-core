package execution

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const ProtocolName = "zds-core-execution"
const ProtocolReceiptMaxBytes = 65536

type ReceiptBinding struct {
	TaskID     string `json:"task_id"`
	TenantID   int64  `json:"tenant_id"`
	WorkerID   string `json:"worker_id"`
	WorkerRole string `json:"worker_role"`
	Backend    string `json:"backend"`
	Image      string `json:"image"`
}
type ReceiptEvidence struct {
	AttemptDir   string `json:"attempt_dir"`
	PreparedFile string `json:"prepared_file"`
	TerminalFile string `json:"terminal_file"`
	EventsFile   string `json:"events_file"`
	ResultFile   string `json:"result_file"`
}
type PreparedReceipt struct {
	Protocol           string               `json:"protocol"`
	Version            int                  `json:"version"`
	Phase              string               `json:"phase"`
	AttemptID          string               `json:"attempt_id"`
	PolicyFileSHA256   string               `json:"policy_file_sha256"`
	TaskFileSHA256     string               `json:"task_file_sha256"`
	CapacityFileSHA256 string               `json:"capacity_file_sha256,omitempty"`
	CoreBinarySHA256   string               `json:"core_binary_sha256"`
	RequestDigest      string               `json:"request_digest"`
	OwnershipDigest    string               `json:"ownership_digest"`
	Binding            ReceiptBinding       `json:"binding"`
	Environment        ExecutionEnvironment `json:"environment"`
	Evidence           ReceiptEvidence      `json:"evidence"`
	CreatedAt          time.Time            `json:"created_at"`
	MaxRuntimeSeconds  int                  `json:"max_runtime_seconds"`
	EffectsStatus      string               `json:"effects_status"`
	CleanupStatus      string               `json:"cleanup_status"`
	EvidenceStatus     string               `json:"evidence_status"`
}
type ReceiptArtifact struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}
type TerminalReceipt struct {
	PreparedReceipt
	PreparedSHA256 string            `json:"prepared_sha256"`
	ResultSHA256   string            `json:"result_sha256,omitempty"`
	EventsSHA256   string            `json:"events_sha256,omitempty"`
	Status         string            `json:"status"`
	Evaluation     string            `json:"evaluation"`
	Approval       string            `json:"approval"`
	ErrorCode      string            `json:"error_code"`
	Artifacts      []ReceiptArtifact `json:"artifacts"`
}

func hexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
func BytesSHA256(b []byte) string  { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func TaskDigest(t TaskSpec) string { return digest(t) }
func FileSHA256(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > max {
		return "", fmt.Errorf("invalid bounded evidence file")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, max+1))
	if err != nil {
		return "", err
	}
	if n > max {
		return "", fmt.Errorf("evidence exceeds byte limit")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// AttemptReceiptStore owns one exclusive local attempt directory. It never
// reopens an old attempt for execution and is not a fleet idempotency service.
type AttemptReceiptStore struct {
	root           *os.Root
	Prepared       PreparedReceipt
	PreparedSHA256 string
}

func PrepareAttempt(rootPath, attempt string, t TaskSpec, taskSHA, policySHA, capacitySHA, binarySHA string) (*AttemptReceiptStore, error) {
	if err := validateLimits(t.Limits); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(rootPath) || filepath.Clean(rootPath) != rootPath || len(rootPath) > 1024 || !validID(attempt) || !validID(t.TaskID) || !validID(t.WorkerID) || !validID(t.WorkerRole) || len(t.Backend) > 128 || !imageID.MatchString(t.Image) || !hexDigest(taskSHA) || !hexDigest(policySHA) || !hexDigest(binarySHA) || (capacitySHA != "" && !hexDigest(capacitySHA)) {
		return nil, fmt.Errorf("invalid execution receipt binding")
	}
	// Reject symlink components rather than resolving an operator typo into a
	// different authority root. The opened root then pins filesystem operations.
	for current := rootPath; ; current = filepath.Dir(current) {
		fi, err := os.Lstat(current)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("evidence root must have real directory components")
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	info, err := os.Lstat(rootPath)
	if err != nil || info.Mode().Perm()&0077 != 0 || !ownedByCurrentUser(info) {
		return nil, fmt.Errorf("evidence root must be private and owned by current user")
	}
	parent, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err = parent.Mkdir(attempt, 0700); err != nil {
		return nil, fmt.Errorf("exclusive attempt admission failed: %w", err)
	}
	if err = syncRoot(parent); err != nil {
		return nil, err
	}
	r, err := parent.OpenRoot(attempt)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(rootPath, attempt)
	request := TaskDigest(t)
	ownership := BytesSHA256([]byte("zds-core-attempt-v1\x00" + dir + "\x00" + attempt + "\x00" + policySHA + "\x00" + taskSHA + "\x00" + request))
	p := PreparedReceipt{Protocol: ProtocolName, Version: 1, Phase: "prepared", AttemptID: attempt, TaskFileSHA256: taskSHA, PolicyFileSHA256: policySHA, CapacityFileSHA256: capacitySHA, CoreBinarySHA256: binarySHA, RequestDigest: request, OwnershipDigest: ownership, Binding: ReceiptBinding{TaskID: t.TaskID, TenantID: t.TenantID, WorkerID: t.WorkerID, WorkerRole: t.WorkerRole, Backend: t.Backend, Image: t.Image}, Environment: ExecutionEnvironment{ID: "zds-" + ownership[:32], Backend: t.Backend, Image: t.Image}, Evidence: ReceiptEvidence{AttemptDir: dir, PreparedFile: filepath.Join(dir, "prepared.json"), TerminalFile: filepath.Join(dir, "terminal.json"), EventsFile: filepath.Join(dir, "events.jsonl"), ResultFile: filepath.Join(dir, "result.json")}, CreatedAt: time.Now().UTC(), MaxRuntimeSeconds: t.Limits.TimeoutSeconds + 30, EffectsStatus: "none", CleanupStatus: "not_required", EvidenceStatus: "prepared"}
	s := &AttemptReceiptStore{root: r, Prepared: p}
	b, err := receiptJSON(p)
	if err == nil {
		err = s.Write("prepared.json", b)
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	s.PreparedSHA256 = BytesSHA256(b)
	return s, nil
}
func syncRoot(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func receiptJSON(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(b) > ProtocolReceiptMaxBytes {
		return nil, fmt.Errorf("execution receipt exceeds byte limit")
	}
	return append(b, '\n'), nil
}
func (s *AttemptReceiptStore) Write(name string, b []byte) error {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("invalid receipt filename")
	}
	f, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	return writeReceiptFile(f, b, func() error { return syncRoot(s.root) })
}

type receiptFile interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

func writeReceiptFile(f receiptFile, b []byte, syncDirectory func() error) error {
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return syncDirectory()
}
func (s *AttemptReceiptStore) WriteTerminal(t TerminalReceipt) ([]byte, error) {
	b, err := receiptJSON(t)
	if err != nil {
		return nil, err
	}
	if err = s.Write("terminal.json", b); err != nil {
		return nil, err
	}
	return b, nil
}
func (s *AttemptReceiptStore) Close() error { return s.root.Close() }
func (s *AttemptReceiptStore) Sync() error  { return syncRoot(s.root) }
