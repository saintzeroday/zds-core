package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/attackpath"
	"github.com/saintzeroday/zds-core/store"
)

// handleAttackpathAnalyze builds an attack graph from DB assets/findings and runs analysis.
func (s *Server) handleAttackpathAnalyze(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	graph, err := s.buildAttackGraph(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("building graph: %v", err))
		return
	}

	if graph.NodesCount() == 0 {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"total_paths":    0,
			"critical_paths": 0,
			"assets_at_risk": 0,
			"message":        "no assets found",
		})
		return
	}

	attackpath.ClassifyTier0(graph)
	analyzer := attackpath.NewAnalyzer(graph)
	result := analyzer.FindPaths(tid)

	// save to store
	pathsJSON, err := json.Marshal(result.Paths)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to marshal paths")
		return
	}
	topEntryJSON, err := json.Marshal(result.TopEntryPoints)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to marshal entry points")
		return
	}

	id, err := s.db.InsertAnalysisResultWithCoverage(
		tid,
		string(pathsJSON),
		result.TotalPaths,
		result.CriticalPaths,
		result.AssetsAtRisk,
		string(topEntryJSON),
		result.Duration.Milliseconds(),
		store.AttackPathCoverage{
			Truncated:         result.Truncated,
			TruncationReasons: strings.Join(result.TruncationReasons, ","),
			ReachablePairs:    result.ReachablePairs,
			CoveredPairs:      result.CoveredPairs,
			OmittedPairs:      result.OmittedPairs,
		},
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store result")
		return
	}
	result.ID = id

	writeJSON(w, http.StatusOK, result)
}

// handleListAttackpathResults returns all analysis results.
func (s *Server) handleListAttackpathResults(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	results, err := s.db.ListAnalysisResults(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list results")
		return
	}
	if results == nil {
		results = []store.AttackPathRow{}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"results": results,
		"total":   len(results),
	})
}

// handleGetAttackpathResult returns a specific analysis result.
func (s *Server) handleGetAttackpathResult(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid result id")
		return
	}

	result, err := s.db.GetAnalysisResult(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusNotFound, "result not found")
		return
	}

	writeJSON(w, http.StatusOK, result)
}

// handleDeleteAttackpathResult deletes an analysis result.
func (s *Server) handleDeleteAttackpathResult(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid result id")
		return
	}

	if err := s.db.DeleteAnalysisResult(id, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete result")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleAttackpathTier0 runs tier-0 classification and returns posture.
func (s *Server) handleAttackpathTier0(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	graph, err := s.buildAttackGraph(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("building graph: %v", err))
		return
	}

	attackpath.ClassifyTier0(graph)
	posture := attackpath.ComputeTier0Posture(graph, tid)

	writeJSON(w, http.StatusOK, posture)
}

// buildAttackGraph constructs an attack graph from DB assets and findings.
func (s *Server) buildAttackGraph(tid int64) (*attackpath.Graph, error) {
	graph, _, err := attackpath.BuildGraph(s.db, tid)
	return graph, err
}
