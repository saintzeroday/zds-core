package modelrouter

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrResearchPolicy      = errors.New("research requires explicit public scope, manifest, accounting and opt-in")
	ErrResearchUnavailable = errors.New("native research unavailable")
	ErrResearchMalformed   = errors.New("invalid or unsupported research response")
)

// ResearchDate preserves the provider's representation and field; a day is not
// silently promoted to an instant. Missing values require an explicit reason.
type ResearchDate struct {
	Value         *string `json:"value"`
	Field         string  `json:"field"`
	Precision     string  `json:"precision"`
	MissingReason string  `json:"missing_reason,omitempty"`
}

type ResearchSource struct {
	ID                    string       `json:"id"`
	URL                   string       `json:"url"`
	Title                 string       `json:"title,omitempty"`
	Attribution           string       `json:"attribution"`
	CitationOrigin        string       `json:"citation_origin"`
	ProviderField         string       `json:"provider_field"`
	StartIndex            *int         `json:"start_index,omitempty"`
	EndIndex              *int         `json:"end_index,omitempty"`
	PublishedAt           ResearchDate `json:"published_at"`
	UpdatedAt             ResearchDate `json:"updated_at"`
	ObservedAt            ResearchDate `json:"observed_at"`
	ProviderRetrievedAt   ResearchDate `json:"provider_retrieved_at"`
	AcquiredAt            time.Time    `json:"acquired_at"`
	OriginalContentSHA256 *string      `json:"original_content_sha256"`
	Rights                string       `json:"rights"`
}

type ResearchAssertion struct {
	ID           string   `json:"id"`
	Text         string   `json:"text"`
	SourceIDs    []string `json:"source_ids"`
	Label        string   `json:"label"`
	Verification string   `json:"verification"`
	Support      string   `json:"support"`
}

// ResearchToolUsage retains reported counters without treating a tool count as
// token usage or applying an unverified monetary conversion to provider ticks.
type ResearchToolUsage struct {
	SourcesUsed         *int   `json:"sources_used"`
	ServerSideToolsUsed *int   `json:"server_side_tools_used"`
	CostInUSDTicks      *int64 `json:"cost_in_usd_ticks"`
	Provenance          string `json:"provenance"`
}

// ResearchEvidence supplements CompletionResponse; the content remains
// unverified model synthesis. No field grants policy or execution authority.
type ResearchEvidence struct {
	SchemaVersion      int                 `json:"schema_version"`
	Provenance         string              `json:"provenance"`
	AcquisitionKind    string              `json:"acquisition_kind"`
	Capability         string              `json:"capability"`
	ProviderResponseID string              `json:"provider_response_id,omitempty"`
	AcquiredAt         time.Time           `json:"acquired_at"`
	ProviderCreatedAt  ResearchDate        `json:"provider_created_at"`
	ParserRevision     string              `json:"parser_revision"`
	ResponseSHA256     string              `json:"response_sha256"`
	HashBasis          string              `json:"hash_basis"`
	RawState           string              `json:"raw_state"`
	Coverage           string              `json:"coverage"`
	Limitations        []string            `json:"limitations"`
	ContentLabel       string              `json:"content_label"`
	Verification       string              `json:"verification"`
	TotalCost          string              `json:"total_cost"`
	ToolUsage          ResearchToolUsage   `json:"tool_usage"`
	Sources            []ResearchSource    `json:"sources"`
	Assertions         []ResearchAssertion `json:"assertions"`
}

type researchScopeKey struct{}
type researchScope struct {
	provider *XAIProvider
	recorder InferenceRecorder
}

// CompleteResearch is the only xAI entry. It uses ordinary router dispatch and
// snapshots the required recorder for attempt and task events. No fallback is
// allowed. This library entry neither saves content nor starts an agent/service.
func (r *Router) CompleteResearch(ctx context.Context, messages []Message, opts CompletionOptions) (*CompletionResponse, error) {
	if err := validateResearchScope(ctx, messages, opts); err != nil {
		return nil, err
	}
	r.mu.RLock()
	p, ok := r.providers[r.modelMap[opts.Model]].(*XAIProvider)
	recorder := r.recorder
	r.mu.RUnlock()
	if !ok {
		return nil, ErrResearchUnavailable
	}
	if !p.enabled {
		return nil, ErrXAIDisabled
	}
	if recorder == nil {
		return nil, ErrInferenceLedger
	}
	ctx = context.WithValue(ctx, researchScopeKey{}, researchScope{p, recorder})
	resp, err := r.Complete(ctx, messages, opts)
	outcome := "needs_review"
	if err != nil {
		outcome = "failed"
	}
	if recordErr := r.RecordTaskOutcome(ctx, outcome, nil); recordErr != nil {
		return nil, recordErr
	}
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func validateResearchScope(ctx context.Context, messages []Message, opts CompletionOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	class, explicit := ClassificationFromContext(ctx)
	metadata := InferenceMetadataFromContext(ctx)
	_, _, manifest := TaskContextFromContext(ctx)
	_, allowlist := ctx.Value(providerAllowlistKey{}).(map[string]bool)
	if !explicit || class != ClassificationPublic || ValidateClassification(ctx) != nil || !manifest || !allowlist || !ProviderAllowed(ctx, "xai") || !validRateID(metadata.TaskID) || !validRateID(metadata.TraceID) || !validRateID(metadata.TenantID) || (metadata.AgentRunID != "" && !validRateID(metadata.AgentRunID)) {
		return ErrResearchPolicy
	}
	if err := validateTaskContext(ctx, messages, opts); err != nil {
		return ErrResearchPolicy
	}
	if len(messages) == 0 || opts.Model == "" || len(opts.Tools) != 0 || len(opts.JSONSchema) != 0 || len(opts.Stop) != 0 || opts.Temperature != 0 {
		return ErrResearchPolicy
	}
	for _, m := range messages {
		if (m.Role != "user" && m.Role != "system" && m.Role != "assistant") || !utf8.ValidString(m.Content) {
			return ErrResearchPolicy
		}
	}
	return nil
}

// ValidateResearchResponse checks normalized bounds and provenance, not truth.
func ValidateResearchResponse(resp *CompletionResponse) error {
	if resp == nil || resp.Research == nil {
		return ErrResearchUnavailable
	}
	e := resp.Research
	for _, id := range []string{resp.TaskID, resp.TraceID, resp.InferenceID} {
		if id != "" && !validRateID(id) {
			return ErrResearchMalformed
		}
	}
	if e.SchemaVersion != 1 || e.Provenance != "untrusted_research" || (e.AcquisitionKind != "fixture" && e.AcquisitionKind != "provider_response") || e.Capability != "native_search" || e.AcquiredAt.IsZero() || e.ContentLabel != "MODEL_SYNTHESIS" || e.Verification != "unverified" || e.TotalCost != "unknown" || e.HashBasis != "provider_response_bytes" || e.RawState != "not_retained" || e.Coverage != "non_exhaustive" || !researchText(e.ParserRevision, 256, true) || !researchText(e.ProviderResponseID, 256, false) || len(e.ResponseSHA256) != 64 || len(resp.ToolCalls) != 0 || !researchText(resp.Content, 64<<10, true) || !validRateID(resp.Model) || resp.Provider != "xai" || resp.StopReason != "completed" {
		return ErrResearchMalformed
	}
	if _, err := hex.DecodeString(e.ResponseSHA256); err != nil {
		return ErrResearchMalformed
	}
	if !validResearchDate(e.ProviderCreatedAt) || len(e.Sources) > 64 || len(e.Assertions) > 64 || len(e.Limitations) > 64 {
		return ErrResearchMalformed
	}
	if resp.Usage.Reported && !validUsage(resp.Usage) {
		return ErrResearchMalformed
	}
	if !resp.Usage.Reported && (resp.Usage.PromptTokens != 0 || resp.Usage.CompletionTokens != 0 || resp.Usage.TotalTokens != 0 || resp.Usage.CachedInputTokens != nil || resp.Usage.CacheCreationInputTokens != nil || resp.Usage.ReasoningTokens != nil) {
		return ErrResearchMalformed
	}
	for _, count := range []*int{e.ToolUsage.SourcesUsed, e.ToolUsage.ServerSideToolsUsed} {
		if count != nil && *count < 0 {
			return ErrResearchMalformed
		}
	}
	if e.ToolUsage.CostInUSDTicks != nil && *e.ToolUsage.CostInUSDTicks < 0 {
		return ErrResearchMalformed
	}
	if e.ToolUsage.Provenance != "response.usage; provider_reported_unverified" {
		return ErrResearchMalformed
	}
	size := 0
	for _, limitation := range e.Limitations {
		if !researchText(limitation, 8192, true) {
			return ErrResearchMalformed
		}
		size += len(limitation)
	}
	if size > 8192 {
		return ErrResearchMalformed
	}
	seen := map[string]bool{}
	for _, s := range e.Sources {
		if !validRateID(s.ID) || seen[s.ID] || !safeResearchURL(s.URL) || !researchText(s.Title, 512, false) || !researchText(s.Attribution, 512, true) || !researchText(s.ProviderField, 256, true) || s.CitationOrigin != "native_provider_annotation" || !s.AcquiredAt.Equal(e.AcquiredAt) || s.OriginalContentSHA256 != nil || s.Rights != "unknown_not_authorized_for_redistribution" {
			return ErrResearchMalformed
		}
		if (s.StartIndex == nil) != (s.EndIndex == nil) || (s.StartIndex != nil && (*s.StartIndex < 0 || *s.EndIndex < *s.StartIndex || *s.EndIndex > utf8.RuneCountInString(resp.Content))) {
			return ErrResearchMalformed
		}
		for _, d := range []ResearchDate{s.PublishedAt, s.UpdatedAt, s.ObservedAt, s.ProviderRetrievedAt} {
			if !validResearchDate(d) {
				return ErrResearchMalformed
			}
		}
		seen[s.ID] = true
	}
	assertions := map[string]bool{}
	for _, a := range e.Assertions {
		if !validRateID(a.ID) || assertions[a.ID] || !researchText(a.Text, 4096, true) || len(a.SourceIDs) > 16 || (a.Label != "MODEL_SYNTHESIS" && a.Label != "PROVIDER_CLAIM") || a.Verification != "unverified" || (len(a.SourceIDs) == 0 && a.Support != "unsupported") || (len(a.SourceIDs) > 0 && a.Support != "provider_linked_unverified") {
			return ErrResearchMalformed
		}
		refs := map[string]bool{}
		for _, id := range a.SourceIDs {
			if !seen[id] || refs[id] {
				return ErrResearchMalformed
			}
			refs[id] = true
		}
		assertions[a.ID] = true
	}
	encoded, err := json.Marshal(resp)
	if err != nil || len(encoded) > 256<<10 {
		return ErrResearchMalformed
	}
	return nil
}

func missingResearchDate() ResearchDate {
	return ResearchDate{Precision: "unknown", MissingReason: "not_supplied_by_supported_native_schema"}
}
func validResearchDate(d ResearchDate) bool {
	if d.Value == nil {
		return d.Precision == "unknown" && d.Field == "" && researchText(d.MissingReason, 256, true)
	}
	if !researchText(*d.Value, 256, true) || !researchText(d.Field, 256, true) || d.MissingReason != "" {
		return false
	}
	switch d.Precision {
	case "day":
		_, err := time.Parse("2006-01-02", *d.Value)
		return err == nil
	case "second":
		_, err := time.Parse(time.RFC3339, *d.Value)
		return err == nil
	case "unix_second":
		var n json.Number = json.Number(*d.Value)
		v, err := n.Int64()
		return err == nil && v > 0 && v <= 253402300799
	default:
		return false
	}
}
func researchText(s string, max int, required bool) bool {
	if len(s) > max || !utf8.ValidString(s) || (required && strings.TrimSpace(s) == "") {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) && c != '\n' && c != '\t' {
			return false
		}
	}
	return true
}
func safeResearchURL(raw string) bool {
	if !researchText(raw, 2048, true) || strings.ContainsAny(raw, "\\\r\n\t ") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || !strings.Contains(host, ".") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && (!ip.IsGlobalUnicast() || ip.IsPrivate()) {
		return false
	}
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return false
	}
	for _, c := range decoded {
		if unicode.IsControl(c) {
			return false
		}
	}
	// Conservative protection against obvious credential-bearing links. This is
	// not a general secret detector and links are never automatically opened.
	lower := strings.ToLower(decoded)
	for _, token := range []string{"api_key=", "api-key=", "apikey=", "token=", "key=", "password=", "secret=", "signature=", "authorization=", "bearer ", "xai-", "sk-"} {
		if strings.Contains(lower, token) {
			return false
		}
	}
	return true
}
