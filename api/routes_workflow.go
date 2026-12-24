package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
)

func (s *Server) handleListWorkflows(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	workflows, err := s.db.ListWorkflows(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list workflows")
		return
	}
	if workflows == nil {
		workflows = []store.WorkflowRow{}
	}
	writeJSON(w, http.StatusOK, workflows)
}

func (s *Server) handleCreateWorkflow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Trigger     string `json:"trigger"`
		Conditions  string `json:"conditions"`
		StepsJSON   string `json:"steps_json"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Trigger == "" {
		writeError(w, http.StatusBadRequest, "trigger is required")
		return
	}
	if !workflow.ValidTrigger(req.Trigger) {
		writeError(w, http.StatusBadRequest, "invalid trigger type")
		return
	}

	if req.Conditions == "" {
		req.Conditions = "{}"
	}
	if req.StepsJSON == "" {
		req.StepsJSON = "[]"
	}

	tid := tenantID(r)
	id, err := s.db.InsertWorkflow(tid, req.Name, req.Description, req.Trigger, req.Conditions, req.StepsJSON)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create workflow")
		return
	}

	wf, err := s.db.GetWorkflow(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get created workflow")
		return
	}
	writeJSON(w, http.StatusCreated, wf)
}

func (s *Server) handleGetWorkflow(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workflow id")
		return
	}

	wf, err := s.db.GetWorkflow(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get workflow")
		return
	}
	if wf == nil {
		writeError(w, http.StatusNotFound, "workflow not found")
		return
	}
	writeJSON(w, http.StatusOK, wf)
}

func (s *Server) handleEnableWorkflow(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workflow id")
		return
	}

	wf, err := s.db.GetWorkflow(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get workflow")
		return
	}
	if wf == nil {
		writeError(w, http.StatusNotFound, "workflow not found")
		return
	}

	if err := s.db.UpdateWorkflowEnabled(id, tenantID(r), true); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to enable workflow")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "enabled"})
}

func (s *Server) handleDisableWorkflow(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workflow id")
		return
	}

	wf, err := s.db.GetWorkflow(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get workflow")
		return
	}
	if wf == nil {
		writeError(w, http.StatusNotFound, "workflow not found")
		return
	}

	if err := s.db.UpdateWorkflowEnabled(id, tenantID(r), false); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to disable workflow")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

func (s *Server) handleExecuteWorkflow(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid workflow id")
		return
	}

	var req struct {
		Event string `json:"event"`
	}
	if s.staging != nil {
		// This profile has exactly one manual trigger. Reject other text before
		// the durable engine can persist it outside the shared payload gate.
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		var compact bytes.Buffer
		if err != nil || len(raw) > 4096 {
			writeError(w, http.StatusBadRequest, "staging workflow requires manual trigger")
			return
		}
		if len(bytes.Trim(raw, " \t\r\n")) > 0 {
			if json.Compact(&compact, raw) != nil || (compact.String() != `{}` && compact.String() != `{"event":"manual"}` && compact.String() != `{"event":""}`) {
				writeError(w, http.StatusBadRequest, "staging workflow requires manual trigger")
				return
			}
		}
		req.Event = "manual"
	} else {
		// An absent or whitespace-only body is the legacy manual trigger. Any
		// supplied document must validate before workflow execution begins.
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 10<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid json body")
			return
		}
		if len(bytes.Trim(raw, " \t\r\n")) != 0 {
			if err := decodeActionJSONBody(bytes.NewReader(raw), &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid json body")
				return
			}
			if err := rejectActionAliases(raw, []string{"event"}); err != nil {
				writeError(w, http.StatusBadRequest, "invalid json body")
				return
			}
		}
	}
	if req.Event == "" {
		req.Event = "manual"
	}

	wf, err := s.db.GetWorkflow(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get workflow")
		return
	}
	if wf == nil {
		writeError(w, http.StatusNotFound, "workflow not found")
		return
	}
	if !wf.Enabled {
		writeError(w, http.StatusBadRequest, "workflow is disabled")
		return
	}

	// Parse steps from stored JSON.
	var steps []workflow.WorkflowStep
	if wf.StepsJSON != "" && wf.StepsJSON != "[]" {
		if err := json.Unmarshal([]byte(wf.StepsJSON), &steps); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to parse workflow steps")
			return
		}
	}

	wfObj := &workflow.Workflow{
		ID:       wf.ID,
		TenantID: wf.TenantID,
		Name:     wf.Name,
		Trigger:  wf.TriggerType,
		Enabled:  wf.Enabled,
		Steps:    steps,
	}

	binding := s.localWorkflow
	if s.localResolver != nil {
		if executor := s.localResolver(tenantID(r), id); executor != nil {
			binding = &localWorkflowBinding{tenant: tenantID(r), workflowID: id, action: executor}
		}
	}
	selectedLocal := binding != nil && binding.workflowID == id && binding.tenant == tenantID(r)
	if selectedLocal {
		user := userFromContext(r)
		if user == nil || user.Role != auth.RoleAdmin || user.Status != auth.StatusActive {
			writeError(w, http.StatusForbidden, "authenticated local administrator required")
			return
		}
	}
	for _, step := range steps {
		if step.Action == "remediate_local_config" && !selectedLocal {
			writeError(w, http.StatusServiceUnavailable, "trusted local workflow binding unavailable")
			return
		}
	}
	engine := workflow.NewEngine(s.db)
	if binding != nil && binding.workflowID == id && binding.tenant == tenantID(r) {
		engine, err = workflow.NewScopedEngine(s.db, binding.tenant, nil)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "local workflow unavailable")
			return
		}
		registry := workflow.NewActionRegistry()
		registry.Register("remediate_local_config", binding.action)
		engine.SetRegistry(registry)
	}
	exec, err := engine.ExecuteContext(r.Context(), wfObj, req.Event)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to execute workflow")
		return
	}
	writeJSON(w, http.StatusOK, exec)
}

func (s *Server) handleListExecutions(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	executions, err := s.db.ListExecutions(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list executions")
		return
	}

	// Filter by workflow ID if specified.
	if wfIDStr := r.URL.Query().Get("workflow_id"); wfIDStr != "" {
		wfID, err := strconv.ParseInt(wfIDStr, 10, 64)
		if err == nil {
			var filtered []store.ExecutionRow
			for _, e := range executions {
				if e.WorkflowID == wfID {
					filtered = append(filtered, e)
				}
			}
			executions = filtered
		}
	}

	if executions == nil {
		executions = []store.ExecutionRow{}
	}
	writeJSON(w, http.StatusOK, executions)
}

func (s *Server) handleListWorkflowTemplates(w http.ResponseWriter, _ *http.Request) {
	templates := workflow.DefaultTemplates()
	writeJSON(w, http.StatusOK, templates)
}
