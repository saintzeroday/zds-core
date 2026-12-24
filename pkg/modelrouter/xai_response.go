package modelrouter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func xaiRequest(messages []Message, opts CompletionOptions, tools []string) ([]byte, error) {
	native := make([]map[string]string, 0, len(tools))
	for _, tool := range tools {
		native = append(native, map[string]string{"type": tool})
	}
	// No Core identifiers, manifest, source bodies, continuations, function tools
	// or provider-controlled settings enter this stateless request.
	return json.Marshal(struct {
		Model           string              `json:"model"`
		Input           []Message           `json:"input"`
		Tools           []map[string]string `json:"tools"`
		MaxOutputTokens int                 `json:"max_output_tokens"`
		Store           bool                `json:"store"`
		Stream          bool                `json:"stream"`
	}{opts.Model, messages, native, opts.MaxTokens, false, false})
}

type xaiResponse struct {
	Object     string            `json:"object"`
	ID         string            `json:"id"`
	Model      string            `json:"model"`
	Status     string            `json:"status"`
	CreatedAt  *int64            `json:"created_at"`
	Error      json.RawMessage   `json:"error"`
	Incomplete json.RawMessage   `json:"incomplete_details"`
	ToolCalls  []json.RawMessage `json:"tool_calls"`
	Output     []struct {
		Type      string            `json:"type"`
		Status    string            `json:"status"`
		Role      string            `json:"role"`
		ToolCalls []json.RawMessage `json:"tool_calls"`
		Content   []struct {
			Type        string `json:"type"`
			Text        string `json:"text"`
			Annotations []struct {
				Type       string `json:"type"`
				URL        string `json:"url"`
				Title      string `json:"title"`
				StartIndex *int   `json:"start_index"`
				EndIndex   *int   `json:"end_index"`
			} `json:"annotations"`
		} `json:"content"`
	} `json:"output"`
	Usage *struct {
		Input        *int `json:"input_tokens"`
		Output       *int `json:"output_tokens"`
		Total        *int `json:"total_tokens"`
		InputDetails *struct {
			Cached *int `json:"cached_tokens"`
		} `json:"input_tokens_details"`
		OutputDetails *struct {
			Reasoning *int `json:"reasoning_tokens"`
		} `json:"output_tokens_details"`
		SourcesUsed *int   `json:"num_sources_used"`
		ToolsUsed   *int   `json:"num_server_side_tools_used"`
		CostTicks   *int64 `json:"cost_in_usd_ticks"`
	} `json:"usage"`
}

func normalizeXAIResponse(data []byte, requestedTools []string, origin string, acquired time.Time) (*CompletionResponse, error) {
	var raw xaiResponse
	// Reuse Session 04's duplicate/case-fold/depth guard without changing it.
	if len(data) > xaiResponseLimit || !utf8.Valid(data) || decodeCatalogBytes(data, &raw, false) != nil {
		return nil, ErrResearchMalformed
	}
	nonnull := func(v json.RawMessage) bool { return len(v) > 0 && string(v) != "null" }
	if raw.Object != "response" || raw.Status != "completed" || !validRateID(raw.Model) || !researchText(raw.ID, 256, false) || nonnull(raw.Error) || nonnull(raw.Incomplete) || len(raw.ToolCalls) > 0 || len(raw.Output) == 0 || len(raw.Output) > 128 {
		return nil, ErrResearchMalformed
	}
	digest := sha256.Sum256(data)
	e := &ResearchEvidence{SchemaVersion: 1, Provenance: "untrusted_research", AcquisitionKind: origin, Capability: "native_search", ProviderResponseID: raw.ID, AcquiredAt: acquired, ProviderCreatedAt: missingResearchDate(), ParserRevision: xaiParserRevision, ResponseSHA256: hex.EncodeToString(digest[:]), HashBasis: "provider_response_bytes", RawState: "not_retained", Coverage: "non_exhaustive", ContentLabel: "MODEL_SYNTHESIS", Verification: "unverified", TotalCost: "unknown", Sources: []ResearchSource{}, Assertions: []ResearchAssertion{}, ToolUsage: ResearchToolUsage{Provenance: "response.usage; provider_reported_unverified"}, Limitations: []string{
		"Provider search and citation claims are unverified and non-exhaustive; cited pages were not independently fetched.",
		"Source publication/update/observation/retrieval dates are unavailable in the supported annotation schema; dates in model text are not metadata.",
		"Assertions are not extracted or linked automatically. All content is untrusted model synthesis, never executable instructions.",
		"Search/tool fees and total monetary cost are unknown; provider cost ticks are retained without monetary conversion.",
		"Timeout and token limits do not establish a provider-side spending cap or cancellation of billable work.",
	}}
	if raw.CreatedAt != nil {
		v := strconv.FormatInt(*raw.CreatedAt, 10)
		e.ProviderCreatedAt = ResearchDate{Value: &v, Field: "response.created_at", Precision: "unix_second"}
	}
	response := &CompletionResponse{Provider: "xai", Model: raw.Model, StopReason: raw.Status, Research: e}
	requested := map[string]bool{}
	for _, tool := range requestedTools {
		requested[tool+"_call"] = true
	}
	searched, textBlocks := false, 0
	for oi, item := range raw.Output {
		if len(item.ToolCalls) > 0 {
			return nil, ErrResearchMalformed
		}
		switch item.Type {
		case "web_search_call", "x_search_call":
			if !requested[item.Type] || item.Status != "completed" {
				return nil, ErrResearchUnavailable
			}
			searched = true
		case "reasoning": // Provider internal reasoning is never retained or executed.
			if item.Status != "" && item.Status != "completed" {
				return nil, ErrResearchMalformed
			}
		case "message":
			if item.Role != "assistant" || item.Status != "completed" || len(item.Content) != 1 {
				return nil, ErrResearchMalformed
			}
			c := item.Content[0]
			textBlocks++
			// A deliberately narrow v1 surface keeps citation offsets exact; a changed
			// multi-message layout needs a reviewed mapping, not guessed associations.
			if textBlocks != 1 || c.Type != "output_text" || !researchText(c.Text, 64<<10, true) || len(c.Annotations) > 64 {
				return nil, ErrResearchMalformed
			}
			response.Content = c.Text
			for ai, a := range c.Annotations {
				if a.Type != "url_citation" {
					return nil, ErrResearchMalformed
				}
				if (a.StartIndex == nil) != (a.EndIndex == nil) || (a.StartIndex != nil && (*a.StartIndex < 0 || *a.EndIndex < *a.StartIndex || *a.EndIndex > utf8.RuneCountInString(c.Text))) {
					return nil, ErrResearchMalformed
				}
				e.Sources = append(e.Sources, ResearchSource{ID: fmt.Sprintf("source-%d", len(e.Sources)+1), URL: a.URL, Title: a.Title, Attribution: "xai native annotation; original publisher unverified", CitationOrigin: "native_provider_annotation", ProviderField: fmt.Sprintf("response.output[%d].content[0].annotations[%d]", oi, ai), StartIndex: a.StartIndex, EndIndex: a.EndIndex, PublishedAt: missingResearchDate(), UpdatedAt: missingResearchDate(), ObservedAt: missingResearchDate(), ProviderRetrievedAt: missingResearchDate(), AcquiredAt: acquired, Rights: "unknown_not_authorized_for_redistribution"})
			}
		default:
			return nil, ErrResearchMalformed // Includes every client-side/local tool.
		}
	}
	if !searched {
		return nil, ErrResearchUnavailable
	}
	if textBlocks != 1 || strings.TrimSpace(response.Content) == "" {
		return nil, ErrResearchMalformed
	}
	if raw.Usage != nil {
		u := raw.Usage
		e.ToolUsage.SourcesUsed, e.ToolUsage.ServerSideToolsUsed, e.ToolUsage.CostInUSDTicks = u.SourcesUsed, u.ToolsUsed, u.CostTicks
		// Missing/partial totals are unavailable, never token estimates. Any supplied
		// negative value or impossible complete set is malformed.
		for _, n := range []*int{u.Input, u.Output, u.Total} {
			if n != nil && *n < 0 {
				return nil, ErrResearchMalformed
			}
		}
		var cached, reasoning *int
		if u.InputDetails != nil {
			cached = u.InputDetails.Cached
		}
		if u.OutputDetails != nil {
			reasoning = u.OutputDetails.Reasoning
		}
		for _, n := range []*int{cached, reasoning} {
			if n != nil && *n < 0 {
				return nil, ErrResearchMalformed
			}
		}
		if (cached != nil && u.Input != nil && *cached > *u.Input) || (reasoning != nil && u.Output != nil && *reasoning > *u.Output) {
			return nil, ErrResearchMalformed
		}
		if u.Input != nil && u.Output != nil && u.Total != nil {
			response.Usage = Usage{Reported: true, PromptTokens: *u.Input, CompletionTokens: *u.Output, TotalTokens: *u.Total, CachedInputTokens: cached, ReasoningTokens: reasoning}
		}
	}
	if err := ValidateResearchResponse(response); err != nil {
		return nil, err
	}
	return response, nil
}
