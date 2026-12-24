// Package intelligence owns provider-neutral investigation and provenance contracts.
package intelligence

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	DNSCapability      = "intel.domain.dns"
	ServicesCapability = "intel.ip.services"
	ParserVersion      = "zds-intelligence/1"
	Indicated          = "PROVIDER INDICATION — NOT VALIDATED"
)

var (
	ErrInvalid  = errors.New("invalid request")
	ErrDenied   = errors.New("scope or policy denied")
	ErrNotFound = errors.New("not found")
	ErrBusy     = errors.New("another enrichment is running")
	ErrBudget   = errors.New("request or storage budget exhausted")
	ErrProvider = errors.New("provider unavailable")
	ErrNoData   = errors.New("provider has no data")
)

type Principal struct {
	Tenant string `json:"tenant"`
	Actor  string `json:"actor"`
}
type Entity struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Value      string `json:"value"`
	Label      string `json:"label"`
	Resolution string `json:"resolution"`
}
type Relationship struct {
	ID        string `json:"id"`
	Subject   string `json:"subject"`
	Predicate string `json:"predicate"`
	Object    string `json:"object"`
}
type Observation struct {
	ID             string            `json:"id"`
	RelationshipID string            `json:"relationship_id"`
	EvidenceID     string            `json:"evidence_id"`
	Provider       string            `json:"provider"`
	ObservedAt     *time.Time        `json:"observed_at"`
	RetrievedAt    time.Time         `json:"retrieved_at"`
	Confidence     string            `json:"confidence"`
	Attributes     map[string]string `json:"attributes,omitempty"`
}
type Evidence struct {
	ImportedAt    time.Time       `json:"imported_at"`
	ID            string          `json:"id"`
	Provider      string          `json:"provider"`
	Source        string          `json:"source"`
	SourceURL     string          `json:"source_url,omitempty"`
	RetrievedAt   time.Time       `json:"retrieved_at"`
	ObservedAt    *time.Time      `json:"observed_at"`
	Hash          string          `json:"hash"`
	ParserVersion string          `json:"parser_version"`
	FreshUntil    time.Time       `json:"fresh_until"`
	Rights        string          `json:"rights"`
	Attribution   string          `json:"attribution"`
	RawState      string          `json:"raw_state"`
	Synthetic     bool            `json:"synthetic"`
	Raw           json.RawMessage `json:"-"`
}
type Finding struct {
	ID            string `json:"id"`
	EntityID      string `json:"entity_id"`
	CVE           string `json:"cve"`
	Status        string `json:"status"`
	ObservationID string `json:"observation_id"`
	EvidenceID    string `json:"evidence_id"`
}
type Scope struct {
	Domains []string `json:"domains"`
	CIDRs   []string `json:"cidrs"`
}
type Investigation struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Owner       string    `json:"owner"`
	Scope       Scope     `json:"scope"`
	CreatedAt   time.Time `json:"created_at"`
	Status      string    `json:"status"`
	Mode        string    `json:"mode"`
}
type Graph struct {
	SourceAssetID int64          `json:"source_asset_id"`
	Snapshots     []SnapshotMeta `json:"snapshots"`
	Investigation Investigation  `json:"investigation"`
	Entities      []Entity       `json:"entities"`
	Relationships []Relationship `json:"relationships"`
	Observations  []Observation  `json:"observations"`
	Evidence      []Evidence     `json:"evidence"`
	Findings      []Finding      `json:"findings"`
	Audit         []AuditEvent   `json:"audit"`
}
type AuditEvent struct {
	ID              string    `json:"id"`
	InvestigationID string    `json:"investigation_id"`
	Actor           string    `json:"actor"`
	Target          string    `json:"target"`
	Capability      string    `json:"capability"`
	Provider        string    `json:"provider"`
	Timestamp       time.Time `json:"timestamp"`
	PolicyResult    string    `json:"policy_result"`
	PolicyVersion   string    `json:"policy_version"`
	Outcome         string    `json:"outcome"`
	EvidenceIDs     []string  `json:"evidence_ids"`
}

// Result contains only normalized claims plus separately controlled raw evidence.
type Result struct {
	Status        string         `json:"status,omitempty"`
	Entities      []Entity       `json:"entities"`
	Relationships []Relationship `json:"relationships"`
	Observations  []Observation  `json:"observations"`
	Findings      []Finding      `json:"findings"`
	Evidence      Evidence       `json:"evidence"`
}

func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func Hash(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }
func StableID(parts ...string) string {
	b, _ := json.Marshal(parts)
	return strings.TrimPrefix(Hash(b), "sha256:")[:32]
}

var domainLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func Domain(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if len(s) > 253 {
		return "", ErrInvalid
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", ErrInvalid
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return "", ErrInvalid
	}
	for _, p := range parts {
		if !domainLabel.MatchString(p) {
			return "", ErrInvalid
		}
	}
	return s, nil
}
func NewEntity(kind, value string) Entity {
	return Entity{ID: StableID(kind, value), Kind: kind, Value: value, Label: value, Resolution: "exact_identifier"}
}
func (r *Result) Entity(e Entity) Entity {
	for _, v := range r.Entities {
		if v.ID == e.ID {
			return v
		}
	}
	r.Entities = append(r.Entities, e)
	return e
}
func (r *Result) Claim(a Entity, predicate string, b Entity, observed *time.Time, confidence string, attrs map[string]string) string {
	r.Entity(a)
	r.Entity(b)
	rel := Relationship{ID: StableID(a.ID, predicate, b.ID), Subject: a.ID, Predicate: predicate, Object: b.ID}
	found := false
	for _, v := range r.Relationships {
		if v.ID == rel.ID {
			found = true
		}
	}
	if !found {
		r.Relationships = append(r.Relationships, rel)
	}
	o := Observation{ID: NewID(), RelationshipID: rel.ID, EvidenceID: r.Evidence.ID, Provider: r.Evidence.Provider, ObservedAt: observed, RetrievedAt: r.Evidence.RetrievedAt, Confidence: confidence, Attributes: attrs}
	r.Observations = append(r.Observations, o)
	return o.ID
}
func NewEvidence(provider, source string, raw []byte, observed *time.Time, ttl time.Duration, synthetic bool) Evidence {
	now := time.Now().UTC()
	return Evidence{ID: NewID(), Provider: provider, Source: source, RetrievedAt: now, ObservedAt: observed, Hash: Hash(raw), ParserVersion: ParserVersion, FreshUntil: now.Add(ttl), Rights: "internal-use; redistribution-not-authorized", Attribution: provider, RawState: "not_retained", Synthetic: synthetic}
}

// SnapshotMeta links historical claims to the authoritative Core asset.
type SnapshotMeta struct {
	ID         string    `json:"id"`
	AssetID    int64     `json:"asset_id"`
	ImportedAt time.Time `json:"imported_at"`
	SourceHash string    `json:"source_hash"`
}
