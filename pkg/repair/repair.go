// Package repair coordinates bounded proposals and independent checks beneath
// Core's existing model routing, storage and isolated execution boundaries.
package repair

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/shadowbuilder"
)

type Store interface {
	SaveRepairRun(context.Context, *model.RepairRun, int) error
	LoadRepairRun(context.Context, int64, string) (*model.RepairRun, error)
	LockRepairRun(context.Context, int64, string) (func(), error)
	SetRepairPause(context.Context, int64, string, bool) error
	RepairPaused(context.Context, int64, string) (bool, error)
}
type Evaluator interface {
	Evaluate(context.Context, model.RepairContract, map[string]string) ([]model.RepairCheck, error)
}
type Proposer interface {
	Propose(context.Context, model.RepairContract, model.RepairRequest) (model.RepairProposal, error)
}
type Engine struct {
	Store     Store
	Evaluator Evaluator
}

var idPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$`)
var imagePattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func Hash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func validPath(p string) bool {
	if !utf8.ValidString(p) || p == "" || len(p) > 200 || path.Clean(p) != p || strings.HasPrefix(p, "/") || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.ContainsAny(p, "\\\x00\r\n:") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".git" || strings.HasPrefix(part, ".zds-") {
			return false
		}
	}
	return true
}
func validateFiles(files map[string]string) error {
	if len(files) == 0 || len(files) > 128 {
		return fmt.Errorf("candidate must contain 1 to 128 files")
	}
	size := 0
	for p, b := range files {
		size += len(b)
		if !validPath(p) || !utf8.ValidString(b) || strings.ContainsRune(b, 0) || size > 96<<10 {
			return fmt.Errorf("invalid or oversized candidate")
		}
		if err := execution.ValidateSourceFile(p, b); err != nil {
			return err
		}
		for parent := path.Dir(p); parent != "."; parent = path.Dir(parent) {
			if _, ok := files[parent]; ok {
				return fmt.Errorf("candidate file/directory collision")
			}
		}
	}
	return nil
}
func ValidateContract(c model.RepairContract) error {
	if c.Version != 1 || !idPattern.MatchString(c.ID) || c.TenantID < 1 || strings.TrimSpace(c.Objective) == "" || len(c.Objective) > 8192 || c.MaxAttempts < 1 || c.MaxAttempts > 8 || !imagePattern.MatchString(c.Image) {
		return fmt.Errorf("invalid repair contract")
	}
	if c.Classification != "PUBLIC" && c.Classification != "INTERNAL" && c.Classification != "CONFIDENTIAL" {
		return fmt.Errorf("unsupported repair classification")
	}
	if c.Deadline.IsZero() {
		return fmt.Errorf("repair deadline required")
	}
	if err := validateFiles(c.BaseFiles); err != nil {
		return err
	}
	if len(c.AllowedPaths) == 0 || len(c.AllowedPaths) > 32 {
		return fmt.Errorf("bounded allowed paths required")
	}
	seen := map[string]bool{}
	for _, p := range c.AllowedPaths {
		if !validPath(p) || execution.ValidateSourceFile(p, "") != nil || seen[p] {
			return fmt.Errorf("invalid allowed path")
		}
		seen[p] = true
	}
	if len(c.Command) == 0 || len(c.Command) > 32 || c.Command[0] == "" {
		return fmt.Errorf("trusted candidate command required")
	}
	n := 0
	for _, a := range c.Command {
		n += len(a)
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("invalid command")
		}
	}
	if n > 8192 {
		return fmt.Errorf("command exceeds limit")
	}
	if len(c.Cases) == 0 || len(c.Cases) > 32 {
		return fmt.Errorf("1 to 32 acceptance cases required")
	}
	seen = map[string]bool{}
	for _, t := range c.Cases {
		if !idPattern.MatchString(t.Name) || seen[t.Name] || len(t.Input) > 8192 || len(t.Expected) > 8192 || !json.Valid(t.Input) || !json.Valid(t.Expected) {
			return fmt.Errorf("invalid acceptance case")
		}
		seen[t.Name] = true
	}
	return validateNoCredentials(c)
}

// Inspect decoded strings before serialization: JSON escaping must not conceal
// a credential-shaped value in source, objective, or evaluator feedback.
func validateRequest(r model.RepairRequest) error {
	if err := validateFiles(r.Files); err != nil {
		return err
	}
	for _, p := range r.AllowedPaths {
		if !validPath(p) || execution.ValidateSourceFile(p, "") != nil {
			return fmt.Errorf("invalid allowed path")
		}
	}
	return validateNoCredentials(r)
}

func validateNoCredentials(value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("invalid repair data")
	}
	// Token traversal preserves duplicate object keys. Decoding into a map would
	// discard earlier values that are still present in the original payload.
	decoder := json.NewDecoder(bytes.NewReader(b))
	var scan func(string) (bool, error)
	scan = func(key string) (bool, error) {
		token, err := decoder.Token()
		if err != nil {
			return false, err
		}
		switch value := token.(type) {
		case string:
			return len(shadowbuilder.Redact(value, "repair")) > 0 || len(shadowbuilder.Redact(key+"="+value, "repair")) > 0, nil
		case json.Delim:
			for decoder.More() {
				field := ""
				if value == '{' {
					t, err := decoder.Token()
					if err != nil {
						return false, err
					}
					field = t.(string)
					if len(shadowbuilder.Redact(field, "repair")) > 0 {
						return true, nil
					}
				}
				if found, err := scan(field); found || err != nil {
					return found, err
				}
			}
			_, err = decoder.Token()
			return false, err
		}
		return false, nil
	}
	found, err := scan("")
	if err != nil {
		return fmt.Errorf("invalid repair data")
	}
	if found {
		return fmt.Errorf("repair data contains possible credentials")
	}
	return nil
}
func (e *Engine) Create(ctx context.Context, c model.RepairContract) (*model.RepairRun, error) {
	if err := ValidateContract(c); err != nil {
		return nil, err
	}
	if !c.Deadline.After(time.Now()) || c.Deadline.After(time.Now().Add(time.Hour)) {
		return nil, fmt.Errorf("deadline must be within one hour")
	}
	// Snapshot every nested value before storing it or passing it to another component.
	b, _ := json.Marshal(c)
	var frozen model.RepairContract
	_ = json.Unmarshal(b, &frozen)
	c = frozen
	r := &model.RepairRun{Contract: c, ContractSHA256: Hash(c), Status: "baseline_pending", Candidate: clone(c.BaseFiles), Attempts: []model.RepairAttempt{}}
	if err := e.Store.SaveRepairRun(ctx, r, -1); err != nil {
		return nil, err
	}
	return r, nil
}
func clone(m map[string]string) map[string]string {
	n := make(map[string]string, len(m))
	for k, v := range m {
		n[k] = v
	}
	return n
}
func (e *Engine) load(ctx context.Context, tenant int64, id string) (*model.RepairRun, error) {
	r, err := e.Store.LoadRepairRun(ctx, tenant, id)
	if err != nil {
		return nil, err
	}
	if Hash(r.Contract) != r.ContractSHA256 {
		return nil, fmt.Errorf("repair contract changed")
	}
	if err = ValidateContract(r.Contract); err != nil {
		return nil, err
	}
	if err = validateFiles(r.Candidate); err != nil {
		return nil, err
	}
	for _, attempt := range r.Attempts {
		if err = validateRequest(attempt.Request); err != nil {
			return nil, err
		}
	}
	if err = validateNoCredentials(r); err != nil {
		return nil, err
	}
	return r, nil
}
func (e *Engine) save(ctx context.Context, r *model.RepairRun) error {
	old := r.Revision
	r.Revision++
	if err := e.Store.SaveRepairRun(ctx, r, old); err != nil {
		r.Revision = old
		return err
	}
	return nil
}
func (e *Engine) locked(ctx context.Context, tenant int64, id string, fn func(*model.RepairRun) error) (*model.RepairRun, error) {
	unlock, err := e.Store.LockRepairRun(ctx, tenant, id)
	if err != nil {
		return nil, err
	}
	defer unlock()
	r, err := e.load(ctx, tenant, id)
	if err != nil {
		return nil, err
	}
	err = fn(r)
	if err != nil {
		readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		persisted, readErr := e.load(readCtx, tenant, id)
		if readErr != nil {
			return nil, errors.Join(err, readErr)
		}
		return persisted, err
	}
	return r, nil
}
func terminal(s string) bool {
	return s == "awaiting_review" || s == "no_progress" || s == "budget_exhausted"
}
func (e *Engine) gate(ctx context.Context, r *model.RepairRun) (bool, error) {
	if terminal(r.Status) {
		return false, nil
	}
	if !time.Now().Before(r.Contract.Deadline) {
		r.Status = "budget_exhausted"
		return false, e.save(ctx, r)
	}
	if r.PauseRequested && r.Status != "paused" {
		r.ResumeStatus = r.Status
		r.Status = "paused"
		return false, e.save(ctx, r)
	}
	return r.Status != "paused" && r.Status != "blocked", nil
}
func (e *Engine) Next(ctx context.Context, tenant int64, id string) (*model.RepairRun, error) {
	return e.locked(ctx, tenant, id, func(r *model.RepairRun) error {
		ok, err := e.gate(ctx, r)
		if !ok || err != nil {
			return err
		}
		if r.Status == "awaiting_proposal" {
			return nil
		}
		if r.Status != "ready" {
			return fmt.Errorf("repair run is not ready for a proposal")
		}
		if len(r.Attempts) >= r.Contract.MaxAttempts {
			r.Status = "budget_exhausted"
			return e.save(ctx, r)
		}
		feedback := r.Baseline
		if len(r.Attempts) > 0 {
			feedback = r.Attempts[len(r.Attempts)-1].Checks
		}
		a := model.RepairAttempt{Number: len(r.Attempts) + 1, LessonStatus: "unvalidated"}
		a.Request = model.RepairRequest{RunID: r.Contract.ID, Attempt: a.Number, Objective: r.Contract.Objective, BaseSHA256: Hash(r.Candidate), Files: clone(r.Candidate), AllowedPaths: slices.Clone(r.Contract.AllowedPaths), Feedback: feedback}
		r.Attempts = append(r.Attempts, a)
		r.Status = "awaiting_proposal"
		return e.save(ctx, r)
	})
}
func Apply(files map[string]string, allowed []string, p model.RepairProposal) (map[string]string, error) {
	if p.BaseSHA256 != Hash(files) || strings.TrimSpace(p.Hypothesis) == "" || len(p.Hypothesis) > 8192 || len(p.Lesson) > 8192 || len(p.Changes) == 0 || len(p.Changes) > 32 {
		return nil, fmt.Errorf("invalid or stale repair proposal")
	}
	if err := validateNoCredentials(p); err != nil {
		return nil, err
	}
	out := clone(files)
	seen := map[string]bool{}
	for _, c := range p.Changes {
		if !validPath(c.Path) || !slices.Contains(allowed, c.Path) || seen[c.Path] {
			return nil, fmt.Errorf("proposal edit outside allowed scope")
		}
		seen[c.Path] = true
		if c.Delete {
			if _, ok := out[c.Path]; !ok || c.Content != "" {
				return nil, fmt.Errorf("invalid deletion")
			}
			delete(out, c.Path)
		} else {
			out[c.Path] = c.Content
		}
	}
	if err := validateFiles(out); err != nil {
		return nil, err
	}
	return out, nil
}
func (e *Engine) submit(ctx context.Context, r *model.RepairRun, p model.RepairProposal) error {
	if r.Status != "awaiting_proposal" && r.Status != "proposing" {
		return fmt.Errorf("repair run is not awaiting a proposal")
	}
	candidate, err := Apply(r.Candidate, r.Contract.AllowedPaths, p)
	if err != nil {
		return err
	}
	r.Attempts[len(r.Attempts)-1].Proposal = &p
	r.Candidate = candidate
	r.Status = "verification_pending"
	return e.save(ctx, r) // proposal and exact candidate become durable together
}
func (e *Engine) Submit(ctx context.Context, tenant int64, id string, p model.RepairProposal) (*model.RepairRun, error) {
	return e.locked(ctx, tenant, id, func(r *model.RepairRun) error {
		ok, err := e.gate(ctx, r)
		if !ok || err != nil {
			return err
		}
		return e.submit(ctx, r, p)
	})
}

// watch stops active work on durable pause, deadline, caller cancellation OR a
// failed pause read. It never treats an unavailable store as permission to run.
func (e *Engine) watch(ctx context.Context, r *model.RepairRun) (context.Context, func()) {
	child, cancel := context.WithDeadline(ctx, r.Contract.Deadline)
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-child.Done():
				return
			case <-ticker.C:
				paused, err := e.Store.RepairPaused(child, r.Contract.TenantID, r.Contract.ID)
				if err != nil || paused {
					cancel()
					return
				}
			}
		}
	}()
	return child, func() { cancel(); close(done); <-exited }
}
func (e *Engine) interrupted(r *model.RepairRun, resume string, cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	paused, err := e.Store.RepairPaused(ctx, r.Contract.TenantID, r.Contract.ID)
	if err != nil {
		return errors.Join(cause, err)
	}
	r.ResumeStatus = resume
	r.Status = "blocked"
	if !time.Now().Before(r.Contract.Deadline) {
		r.Status = "budget_exhausted"
	} else if paused || errors.Is(cause, context.Canceled) {
		r.Status = "paused"
	}
	return errors.Join(cause, e.save(ctx, r))
}
func (e *Engine) Propose(ctx context.Context, tenant int64, id string, p Proposer) (*model.RepairRun, error) {
	return e.locked(ctx, tenant, id, func(r *model.RepairRun) error {
		ok, err := e.gate(ctx, r)
		if !ok || err != nil {
			return err
		}
		if r.Status != "awaiting_proposal" || p == nil {
			return fmt.Errorf("pending proposal and explicit provider required")
		}
		if err := validateRequest(r.Attempts[len(r.Attempts)-1].Request); err != nil {
			return err
		}
		r.Status = "proposing"
		if err = e.save(ctx, r); err != nil {
			return err
		}
		child, stop := e.watch(ctx, r)
		defer stop()
		payload, _ := json.Marshal(struct {
			Contract model.RepairContract
			Request  model.RepairRequest
		}{r.Contract, r.Attempts[len(r.Attempts)-1].Request})
		var frozen struct {
			Contract model.RepairContract
			Request  model.RepairRequest
		}
		_ = json.Unmarshal(payload, &frozen)
		proposal, err := p.Propose(child, frozen.Contract, frozen.Request)
		if err == nil {
			err = child.Err()
		}
		if err != nil {
			return e.interrupted(r, "awaiting_proposal", err)
		}
		if _, err = Apply(r.Candidate, r.Contract.AllowedPaths, proposal); err != nil {
			return e.interrupted(r, "awaiting_proposal", err)
		}
		return e.submit(ctx, r, proposal)
	})
}
func (e *Engine) Verify(ctx context.Context, tenant int64, id string) (*model.RepairRun, error) {
	return e.locked(ctx, tenant, id, func(r *model.RepairRun) error {
		ok, err := e.gate(ctx, r)
		if !ok || err != nil {
			return err
		}
		if e.Evaluator == nil {
			return fmt.Errorf("independent evaluator required")
		}
		baseline := r.Status == "baseline_pending" || r.Status == "baseline_verifying"
		if !baseline && r.Status != "verification_pending" && r.Status != "verifying" {
			return fmt.Errorf("no candidate awaiting verification")
		}
		pending := "verification_pending"
		r.Status = "verifying"
		if baseline {
			pending = "baseline_pending"
			r.Status = "baseline_verifying"
		}
		if err = e.save(ctx, r); err != nil {
			return err
		}
		child, stop := e.watch(ctx, r)
		defer stop()
		// Evaluator receives a deep copy, never a pointer to the persisted controller state.
		b, _ := json.Marshal(r.Contract)
		var contract model.RepairContract
		_ = json.Unmarshal(b, &contract)
		checks, err := e.Evaluator.Evaluate(child, contract, clone(r.Candidate))
		if err == nil {
			err = child.Err()
		}
		if err != nil {
			return e.interrupted(r, pending, err)
		}
		if len(checks) != len(r.Contract.Cases) {
			return e.interrupted(r, pending, fmt.Errorf("incomplete verification"))
		}
		if err := validateNoCredentials(checks); err != nil {
			return e.interrupted(r, pending, err)
		}
		passed := true
		for i, c := range checks {
			expected := r.Contract.Cases[i]
			if c.Name != expected.Name || !JSONEqual(c.Expected, expected.Expected) || len(c.Actual) > 65536 || len(c.Reason) > 128 {
				return e.interrupted(r, pending, fmt.Errorf("invalid checker result"))
			}
			if c.Passed && (!JSONEqual(c.Actual, expected.Expected) || c.Reason != "matched") {
				return e.interrupted(r, pending, fmt.Errorf("checker success mismatch"))
			}
			passed = passed && c.Passed
		}
		if baseline {
			r.Baseline = checks
		} else {
			r.Attempts[len(r.Attempts)-1].Checks = checks
		}
		if passed {
			r.Status = "awaiting_review"
		} else {
			signature := Hash(checks)
			r.Status = "ready"
			if r.LastFailureSHA256 == signature && !baseline {
				r.Status = "no_progress"
			}
			r.LastFailureSHA256 = signature
			if r.Status == "ready" && len(r.Attempts) >= r.Contract.MaxAttempts {
				r.Status = "budget_exhausted"
			}
		}
		return e.save(ctx, r)
	})
}
func (e *Engine) Pause(ctx context.Context, tenant int64, id string) error {
	return e.Store.SetRepairPause(ctx, tenant, id, true)
}
func (e *Engine) Resume(ctx context.Context, tenant int64, id string) (*model.RepairRun, error) {
	return e.locked(ctx, tenant, id, func(r *model.RepairRun) error {
		if terminal(r.Status) {
			return fmt.Errorf("terminal repair run cannot resume")
		}
		if !time.Now().Before(r.Contract.Deadline) {
			r.Status = "budget_exhausted"
			return e.save(ctx, r)
		}
		if r.Status == "proposing" {
			r.Status = "awaiting_proposal"
		} else if r.Status == "paused" || r.Status == "blocked" {
			r.Status = r.ResumeStatus
		} else if !r.PauseRequested {
			return fmt.Errorf("repair run does not need resuming")
		}
		if r.Status == "" {
			return fmt.Errorf("missing resume state")
		}
		r.ResumeStatus = ""
		r.PauseRequested = false
		// Save resumable state first. Failure to clear pause leaves work stopped.
		if err := e.save(ctx, r); err != nil {
			return err
		}
		return e.Store.SetRepairPause(ctx, tenant, id, false)
	})
}
func (e *Engine) Status(ctx context.Context, tenant int64, id string) (*model.RepairRun, error) {
	return e.load(ctx, tenant, id)
}

// Run is explicit and bounded. It never starts a scheduler, shell worker, or
// provider fallback. A recovered in-flight model call requires explicit resume;
// it might already have incurred provider usage and is never silently replayed.
func (e *Engine) Run(ctx context.Context, tenant int64, id string, p Proposer) (*model.RepairRun, error) {
	for {
		r, err := e.Status(ctx, tenant, id)
		if err != nil {
			return nil, err
		}
		if terminal(r.Status) || r.Status == "paused" || r.Status == "blocked" || r.Status == "proposing" {
			return r, nil
		}
		switch r.Status {
		case "baseline_pending", "baseline_verifying", "verification_pending", "verifying":
			r, err = e.Verify(ctx, tenant, id)
		case "ready":
			r, err = e.Next(ctx, tenant, id)
		case "awaiting_proposal":
			r, err = e.Propose(ctx, tenant, id, p)
		default:
			return r, fmt.Errorf("unsupported repair state")
		}
		if err != nil {
			return r, err
		}
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
	}
}
func JSONEqual(a, b []byte) bool {
	parse := func(raw []byte) (any, error) {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var v any
		if !json.Valid(raw) {
			return nil, fmt.Errorf("invalid json")
		}
		err := d.Decode(&v)
		return v, err
	}
	x, err := parse(a)
	if err != nil {
		return false
	}
	y, err := parse(b)
	return err == nil && reflect.DeepEqual(x, y)
}

type DiffEntry struct {
	Path   string  `json:"path"`
	Before *string `json:"before"`
	After  *string `json:"after"`
}

// Diff reconstructs ALL changes from controller-owned bytes, including deletions
// and additions. It never trusts worker Git metadata and never applies changes.
func Diff(r *model.RepairRun) []DiffEntry {
	names := map[string]bool{}
	for p := range r.Contract.BaseFiles {
		names[p] = true
	}
	for p := range r.Candidate {
		names[p] = true
	}
	sorted := []string{}
	for p := range names {
		sorted = append(sorted, p)
	}
	slices.Sort(sorted)
	out := []DiffEntry{}
	for _, p := range sorted {
		a, aok := r.Contract.BaseFiles[p]
		b, bok := r.Candidate[p]
		if aok == bok && a == b {
			continue
		}
		d := DiffEntry{Path: p}
		if aok {
			d.Before = &a
		}
		if bok {
			d.After = &b
		}
		out = append(out, d)
	}
	return out
}
