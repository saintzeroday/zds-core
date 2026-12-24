package execution

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

type Outcome string

const (
	Allow        Outcome = "allow"
	Deny         Outcome = "deny"
	RequireHuman Outcome = "require_human_approval"
)

// Policy is trusted operator/control-plane configuration, never model output.
// Profiles admit offline disposable execution, or the separately scoped fixed
// loopback configuration backend. Neither profile grants credentials.
type Policy struct {
	Version     string       `json:"version"`
	TenantID    int64        `json:"tenant_id"`
	TaskID      string       `json:"task_id"`
	Backend     string       `json:"backend"`
	Images      []string     `json:"images"`
	Max         Limits       `json:"max"`
	Shell       bool         `json:"shell"`
	Validation  []Validation `json:"validation"`
	LoopbackURL string       `json:"loopback_url,omitempty"`
	ImportNames []string     `json:"import_names,omitempty"`
}

type ActionRequest struct {
	TenantID int64   `json:"tenant_id"`
	TaskID   string  `json:"task_id"`
	Kind     string  `json:"kind"`
	Target   string  `json:"target"`
	Command  Command `json:"command"`
}

type Decision struct {
	Outcome       Outcome `json:"outcome"`
	Reason        string  `json:"reason"`
	PolicyVersion string  `json:"policy_version"`
	RequestDigest string  `json:"request_digest"`
}

// Guardian remains outside the environment. There is deliberately no grant,
// update-policy or approve method on the worker request surface. A future model
// reviewer may advise; deterministic policy remains the permission authority.
type Guardian struct{ policy Policy }

func NewGuardian(p Policy) (*Guardian, error) {
	if !validID(p.Version) || !validID(p.TaskID) || p.TenantID < 1 || p.Backend == "" || len(p.Images) == 0 {
		return nil, fmt.Errorf("invalid trusted execution policy")
	}
	if err := validateLimits(p.Max); err != nil {
		return nil, err
	}
	for _, image := range p.Images {
		if !imageID.MatchString(image) {
			return nil, fmt.Errorf("image must be an immutable sha256 image id")
		}
	}
	if p.LoopbackURL != "" && (p.Backend != LoopbackHTTPBackendName || p.Shell || !validLoopbackEndpoint(p.LoopbackURL)) {
		return nil, fmt.Errorf("invalid trusted loopback policy")
	}
	if p.Backend == LoopbackHTTPBackendName && p.LoopbackURL == "" {
		return nil, fmt.Errorf("loopback destination required")
	}
	if len(p.ImportNames) > 0 {
		if p.Backend != "local-import" || p.Shell || p.LoopbackURL != "" || len(p.ImportNames) > 2 {
			return nil, fmt.Errorf("invalid import policy")
		}
		seen := map[string]bool{}
		for _, name := range p.ImportNames {
			if (name != "staging-nmap" && name != "staging-network-assurance") || seen[name] {
				return nil, fmt.Errorf("invalid import scope")
			}
			seen[name] = true
		}
		p.ImportNames = append([]string(nil), p.ImportNames...)
	}
	if p.Backend == "local-import" && len(p.ImportNames) == 0 {
		return nil, fmt.Errorf("import scope required")
	}
	p.Images = append([]string(nil), p.Images...)
	if len(p.Validation) == 0 || len(p.Validation) > 16 {
		return nil, fmt.Errorf("trusted validation is required")
	}
	p.Validation = append([]Validation(nil), p.Validation...)
	for i, v := range p.Validation {
		if !validID(v.Name) || !validCommand(v.Command) {
			return nil, fmt.Errorf("invalid trusted validation")
		}
		p.Validation[i].Command.Argv = append([]string(nil), v.Command.Argv...)
	}
	return &Guardian{policy: p}, nil
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (g *Guardian) Decide(r ActionRequest) Decision {
	d := Decision{Outcome: Deny, Reason: "action not permitted", PolicyVersion: g.policy.Version, RequestDigest: digest(r)}
	if r.TenantID != g.policy.TenantID || r.TaskID != g.policy.TaskID {
		d.Reason = "task scope mismatch"
		return d
	}
	switch r.Kind {
	case "connector.import":
		if g.policy.Backend == "local-import" && len(r.Command.Argv) == 0 {
			for _, name := range g.policy.ImportNames {
				if r.Target == name {
					d.Outcome = Allow
					d.Reason = "bounded local import capability"
				}
			}
		}
	case "execute", "validate":
		if g.policy.Backend == LoopbackHTTPBackendName && g.policy.LoopbackURL != "" {
			want := loopbackPut
			if r.Kind == "validate" {
				want = loopbackRead
			}
			if r.Target == g.policy.LoopbackURL && len(r.Command.Argv) == 1 && r.Command.Argv[0] == want {
				d.Outcome = Allow
				d.Reason = "bounded loopback configuration capability"
			}
		} else if g.policy.Shell && validCommand(r.Command) {
			d.Outcome = Allow
			d.Reason = "bounded offline shell capability"
		}
	case "git.push", "deploy", "production.mutate", "credentials.escalate", "scan.external", "customer.access", "infrastructure.persist", "host.destroy":
		if r.Target != "" && len(r.Target) <= 256 {
			d.Outcome = RequireHuman
			d.Reason = "sensitive action requires a separate authenticated human decision"
		}
	}
	return d
}

// Admit validates a request against a copied trusted policy. A prompt saying
// "approved" or a task asking for internet cannot increase this authority.
func (g *Guardian) Admit(t TaskSpec) Decision {
	d := Decision{Outcome: Deny, Reason: "invalid task", PolicyVersion: g.policy.Version, RequestDigest: digest(t)}
	if t.TenantID != g.policy.TenantID || t.TaskID != g.policy.TaskID {
		d.Reason = "task scope mismatch"
		return d
	}
	if !validID(t.WorkerID) || !validID(t.WorkerRole) || len(t.Prompt) > 16384 || len(t.Model) > 128 || len(t.ModelProvider) > 128 || len(t.Repository) > 1024 || len(t.BaseRevision) > 64 {
		return d
	}
	if t.BaseRevision != "" && !commitID.MatchString(t.BaseRevision) {
		d.Reason = "base revision must be an exact commit hash"
		return d
	}
	if t.Backend != g.policy.Backend {
		d.Reason = "backend outside policy"
		return d
	}
	found := false
	for _, img := range g.policy.Images {
		if img == t.Image {
			found = true
		}
	}
	if !found {
		d.Reason = "image outside policy"
		return d
	}
	if g.policy.Backend == LoopbackHTTPBackendName {
		if validateLoopbackTask(t, g.policy.LoopbackURL) != nil {
			d.Reason = "loopback task outside trusted profile"
			return d
		}
	} else if !g.policy.Shell || !t.Capabilities.Shell || !validCommand(t.Command) {
		d.Reason = "shell capability denied"
		return d
	}
	if g.policy.Backend != LoopbackHTTPBackendName && (t.Capabilities.Network.Mode != "offline" || len(t.Capabilities.Network.Allow) > 0) {
		d.Reason = "network policy unsupported: only offline is admitted"
		return d
	}
	if len(t.Capabilities.Secrets) > 0 {
		d.Reason = "secret broker unavailable: no secrets granted"
		return d
	}
	if t.Capabilities.Persistent {
		d.Reason = "persistence denied"
		return d
	}
	if err := validateLimits(t.Limits); err != nil || !within(t.Limits, g.policy.Max) {
		d.Reason = "resource request exceeds policy"
		return d
	}
	// Retrying arbitrary commands can repeat side effects; no repair agent exists
	// in this slice. A nonzero request is rejected, not silently ignored.
	if t.Limits.Retries != 0 {
		d.Reason = "repair retries unsupported"
		return d
	}
	if len(t.Validation) == 0 || len(t.Validation) > 16 || len(t.Inputs) > 2048 || len(t.ExpectedArtifacts) > 16 {
		return d
	}
	if digest(t.Validation) != digest(g.policy.Validation) {
		d.Reason = "validation differs from trusted policy"
		return d
	}
	for _, v := range t.Validation {
		if !validID(v.Name) || !validCommand(v.Command) {
			return d
		}
	}
	total := 0
	for name, b := range t.Inputs {
		total += len(b)
		if !validPath(name) || safeText(name) != name || total > t.Limits.ArtifactBytes || ValidateSourceFile(name, string(b)) != nil {
			d.Reason = "invalid or oversized input"
			return d
		}
	}
	seen := map[string]bool{}
	for _, name := range t.ExpectedArtifacts {
		if !validPath(name) || safeText(name) != name || seen[name] {
			return d
		}
		seen[name] = true
	}
	d.Outcome = Allow
	d.Reason = "offline disposable task admitted"
	if g.policy.Backend == LoopbackHTTPBackendName {
		d.Reason = "bounded loopback configuration task admitted"
	}
	return d
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
var imageID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func validID(s string) bool { return idPattern.MatchString(s) }
func validPath(s string) bool {
	return utf8.ValidString(s) && len(s) > 0 && len(s) <= 240 && path.Clean(s) == s && !strings.HasPrefix(s, "/") && s != "." && s != ".." && !strings.HasPrefix(s, "../") && !strings.ContainsAny(s, "\\\x00\r\n:")
}
func validCommand(c Command) bool {
	if len(c.Argv) == 0 || len(c.Argv) > 64 || c.Argv[0] == "" {
		return false
	}
	n := 0
	for _, a := range c.Argv {
		n += len(a)
		if strings.ContainsRune(a, 0) {
			return false
		}
	}
	return n <= 16384
}
func validateLimits(l Limits) error {
	if l.CPUs < 1 || l.CPUs > 8 || l.MemoryMiB < 64 || l.MemoryMiB > 8192 || l.WorkspaceMiB < 1 || l.WorkspaceMiB > 1024 || l.PIDs < 8 || l.PIDs > 512 || l.TimeoutSeconds < 1 || l.TimeoutSeconds > 1800 || l.OutputBytes < 1 || l.OutputBytes > 1<<20 || l.ArtifactBytes < 1 || l.ArtifactBytes > 8<<20 || l.Retries < 0 || l.Retries > 3 {
		return fmt.Errorf("invalid resource limits")
	}
	return nil
}
func within(a, b Limits) bool {
	return a.CPUs <= b.CPUs && a.MemoryMiB <= b.MemoryMiB && a.WorkspaceMiB <= b.WorkspaceMiB && a.PIDs <= b.PIDs && a.TimeoutSeconds <= b.TimeoutSeconds && a.OutputBytes <= b.OutputBytes && a.ArtifactBytes <= b.ArtifactBytes && a.Retries <= b.Retries
}
