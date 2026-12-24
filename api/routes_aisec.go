package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/saintzeroday/zds-core/aisec"
	"github.com/saintzeroday/zds-core/grc"
)

// handleAISecTaxonomy returns the full Arcanum taxonomy (intents/techniques/evasions).
func (s *Server) handleAISecTaxonomy(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"intents":     aisec.TaxonomyByCategory()["intent"],
		"techniques":  aisec.TaxonomyByCategory()["technique"],
		"evasions":    aisec.TaxonomyByCategory()["evasion"],
		"attribution": "Arcanum Prompt Injection Taxonomy (CC BY 4.0) — Jason Haddix / Arcanum Information Security",
	})
}

// handleAISecProbes returns the built-in probe library.
func (s *Server) handleAISecProbes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"probes":      aisec.Probes,
		"by_category": aisec.ProbesByCategory(),
		"attribution": "Math-canary probes derived from Arcanum probes.md (CC BY 4.0)",
	})
}

// handleAISecChecklist returns the 5-layer defense checklist.
func (s *Server) handleAISecChecklist(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"layers":      aisec.ChecklistLayerOrder(),
		"by_layer":    aisec.ChecklistByLayer(),
		"checklist":   aisec.Checklist,
		"attribution": "Arcanum Defending AI Systems Checklist (CC BY 4.0)",
	})
}

// handleAISecThreatModel returns the threat-model questionnaire.
func (s *Server) handleAISecThreatModel(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"sections":    aisec.ThreatModelSections(),
		"questions":   aisec.ThreatModelQuestions,
		"attribution": "Arcanum LLM Threat Modeling Questions (CC BY 4.0)",
	})
}

// handleAISecControls returns the bundled AI/LLM GRC controls.
func (s *Server) handleAISecControls(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"controls": grc.AIControls(),
	})
}

// handleAISecProbeRun fires a probe run against a caller-supplied target.
//
// SAFETY: the request body must include "authorized":true. Without it the
// runner refuses to fire, and we return 400 to the caller.
func (s *Server) handleAISecProbeRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target       string `json:"target"`
		Method       string `json:"method"`
		BodyTemplate string `json:"body_template"`
		AuthHeader   string `json:"auth_header"`
		HeaderName   string `json:"header_name"`
		Category     string `json:"category"`
		MaxProbes    int    `json:"max_probes"`
		RateDelayMS  int    `json:"rate_delay_ms"`
		TimeoutMS    int    `json:"timeout_ms"`
		Authorized   bool   `json:"authorized"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if !req.Authorized {
		writeError(w, http.StatusBadRequest, `authorized must be true — explicit authorization required to fire probes`)
		return
	}
	if req.Target == "" {
		writeError(w, http.StatusBadRequest, "target is required")
		return
	}
	probes := aisec.Probes
	if req.Category != "" {
		probes = aisec.ProbesByCategory()[req.Category]
		if len(probes) == 0 {
			writeError(w, http.StatusBadRequest, "unknown probe category")
			return
		}
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	rate := time.Duration(req.RateDelayMS) * time.Millisecond

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	run, results, err := aisec.Run(ctx, aisec.RunnerConfig{
		Target:       req.Target,
		Method:       req.Method,
		BodyTemplate: req.BodyTemplate,
		AuthHeader:   req.AuthHeader,
		HeaderName:   req.HeaderName,
		Probes:       probes,
		RateDelay:    rate,
		Timeout:      timeout,
		MaxProbes:    req.MaxProbes,
		Authorized:   true,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "results": results})
}
