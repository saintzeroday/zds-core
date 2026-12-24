package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DispositionApproved  = "approved_true_positive"
	DispositionDismissed = "dismissed_false_positive"

	defaultApprovedMatchThreshold  = 0.72
	defaultDismissedMatchThreshold = 0.85
)

// ThreatPrecedent records one operator-verified incident or dismissed false-positive
// inside Sentinel's local semantic memory (LOOM-aligned persistent learning).
type ThreatPrecedent struct {
	PrecedentID  string   `json:"precedent_id"`
	TenantID     int64    `json:"tenant_id"`
	CampaignID   string   `json:"campaign_id"`
	Disposition  string   `json:"disposition"` // approved_true_positive | dismissed_false_positive
	Text         string   `json:"text"`
	Indicators   []string `json:"indicators,omitempty"`
	Playbook     string   `json:"playbook,omitempty"`
	RecordedBy   string   `json:"recorded_by"`
	RecordedAt   string   `json:"recorded_at"`
	embedding    []float64
	tokenWeights map[string]float64
}

// MemoryMatch is a recalled historical precedent matched to a live Sentinel alert.
type MemoryMatch struct {
	PrecedentID string  `json:"precedent_id"`
	CampaignID  string  `json:"campaign_id"`
	Disposition string  `json:"disposition"`
	Similarity  float64 `json:"similarity"`
	Playbook    string  `json:"playbook,omitempty"`
	RecordedBy  string  `json:"recorded_by"`
}

// ThreatMemory provides tenant-isolated semantic recall over past operator decisions.
// Uses local loopback nomic-embed-text-v1.5 (127.0.0.1:8095) when available, with automatic
// air-gapped deterministic lexical-cosine fallback so recall never fails offline.
type ThreatMemory struct {
	mu       sync.RWMutex
	embedURL string
	client   *http.Client
	byTenant map[int64][]ThreatPrecedent
}

// NewThreatMemory builds a local semantic memory store. embedURL must be loopback-only
// (e.g. http://127.0.0.1:8095) or empty for pure deterministic lexical cosine.
func NewThreatMemory(embedURL string) *ThreatMemory {
	clean := ""
	if strings.TrimSpace(embedURL) != "" {
		if v, err := ValidateLoopbackURL(embedURL); err == nil {
			clean = v
		}
	}
	return &ThreatMemory{
		embedURL: clean,
		client:   &http.Client{Timeout: 2 * time.Second},
		byTenant: make(map[int64][]ThreatPrecedent),
	}
}

// Remember stores an operator-verified disposition in tenant-scoped semantic memory.
func (m *ThreatMemory) Remember(ctx context.Context, p ThreatPrecedent) {
	if m == nil || p.TenantID <= 0 || strings.TrimSpace(p.Text) == "" {
		return
	}
	if p.RecordedAt == "" {
		p.RecordedAt = time.Now().UTC().Format(time.RFC3339)
	}
	p.tokenWeights = lexicalVector(p.Text)
	if vec, ok := m.fetchLocalEmbedding(ctx, p.Text); ok {
		p.embedding = vec
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.byTenant[p.TenantID]
	list = append(list, p)
	if len(list) > 500 {
		list = list[len(list)-500:]
	}
	m.byTenant[p.TenantID] = list
}

// Recall retrieves the topK most similar historical precedents for tenantID.
func (m *ThreatMemory) Recall(ctx context.Context, tenantID int64, queryText string, topK int) []MemoryMatch {
	if m == nil || tenantID <= 0 || strings.TrimSpace(queryText) == "" {
		return nil
	}
	if topK <= 0 {
		topK = 3
	}
	qLex := lexicalVector(queryText)
	qEmb, hasEmb := m.fetchLocalEmbedding(ctx, queryText)

	m.mu.RLock()
	items := append([]ThreatPrecedent(nil), m.byTenant[tenantID]...)
	m.mu.RUnlock()

	if len(items) == 0 {
		return nil
	}

	type scored struct {
		match MemoryMatch
	}
	var hits []scored
	for _, it := range items {
		sim := 0.0
		if hasEmb && len(it.embedding) == len(qEmb) && len(qEmb) > 0 {
			sim = denseCosine(qEmb, it.embedding)
		} else {
			sim = sparseCosine(qLex, it.tokenWeights)
		}
		lowQ := strings.ToLower(queryText)
		for _, ind := range it.Indicators {
			if ind != "" && strings.Contains(lowQ, strings.ToLower(ind)) {
				if sim < 0.92 {
					sim = 0.92
				}
				break
			}
		}
		if sim < 0.35 {
			continue
		}
		hits = append(hits, scored{
			match: MemoryMatch{
				PrecedentID: it.PrecedentID,
				CampaignID:  it.CampaignID,
				Disposition: it.Disposition,
				Similarity:  math.Round(sim*10000) / 10000,
				Playbook:    it.Playbook,
				RecordedBy:  it.RecordedBy,
			},
		})
	}
	sort.Slice(hits, func(i, j int) bool {
		return hits[i].match.Similarity > hits[j].match.Similarity
	})
	if len(hits) > topK {
		hits = hits[:topK]
	}
	out := make([]MemoryMatch, len(hits))
	for i := range hits {
		out[i] = hits[i].match
	}
	return out
}

// ClassifyPrecedent evaluates whether recalled matches represent a confirmed repeat attack
// or a known operator-dismissed false positive.
func ClassifyPrecedent(matches []MemoryMatch) (approvedBoost bool, knownFalsePositive bool) {
	if len(matches) == 0 {
		return false, false
	}
	top := matches[0]
	if top.Disposition == DispositionApproved && top.Similarity >= defaultApprovedMatchThreshold {
		return true, false
	}
	if top.Disposition == DispositionDismissed && top.Similarity >= defaultDismissedMatchThreshold {
		return false, true
	}
	return false, false
}

func (m *ThreatMemory) fetchLocalEmbedding(ctx context.Context, text string) ([]float64, bool) {
	if m.embedURL == "" {
		return nil, false
	}
	payload, err := json.Marshal(map[string]any{
		"input": text,
	})
	if err != nil {
		return nil, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.embedURL+"/v1/embeddings", bytes.NewReader(payload))
	if err != nil {
		return nil, false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, false
	}
	var parsed struct {
		Data []struct {
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Data) == 0 || len(parsed.Data[0].Embedding) == 0 {
		return nil, false
	}
	return parsed.Data[0].Embedding, true
}

func lexicalVector(text string) map[string]float64 {
	vec := make(map[string]float64)
	replacer := strings.NewReplacer(":", " ", "/", " ", "_", " ", "-", " ", ".", " ", ",", " ", "(", " ", ")", " ", "\"", " ", "'", " ")
	for _, tok := range strings.Fields(strings.ToLower(replacer.Replace(text))) {
		if len(tok) < 2 {
			continue
		}
		vec[tok] += 1.0
	}
	var norm float64
	for _, v := range vec {
		norm += v * v
	}
	norm = math.Sqrt(norm)
	if norm > 0 {
		for k, v := range vec {
			vec[k] = v / norm
		}
	}
	return vec
}

func sparseCosine(a, b map[string]float64) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	var dot float64
	for k, va := range a {
		if vb, ok := b[k]; ok {
			dot += va * vb
		}
	}
	return dot
}

func denseCosine(a, b []float64) float64 {
	var dot, na, nb float64
	for i := range a {
		dot += a[i] * b[i]
		na += a[i] * a[i]
		nb += b[i] * b[i]
	}
	denom := math.Sqrt(na) * math.Sqrt(nb)
	if denom == 0 {
		return 0
	}
	return dot / denom
}
