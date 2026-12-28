package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/agenthub"
	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/sentinel"
	"github.com/saintzeroday/zds-core/store"
)

// pushTask delivers a task to a connected agent over its live WebSocket for
// instant execution. Returns true if the agent was online; otherwise the agent
// picks the task up on its next poll (offline fallback).
func pushTask(agentID string, t *store.AgentTask) bool {
	msg, err := json.Marshal(agent.AgentTask{TaskID: t.TaskID, Command: t.Command, Params: t.Params})
	if err != nil {
		return false
	}
	return agenthub.Default.Push(agentID, msg)
}

// handleAgentStream is the agent's persistent outbound WebSocket. The agent dials
// out (no inbound port on the endpoint); the server pushes dispatched tasks down
// this channel for real-time execution. The agent reports results via the normal
// result endpoint. The connection also serves as a fast liveness signal.
func (s *Server) handleAgentStream(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "agent id is required")
		return
	}
	// Agents are not browsers — skip Origin checking for this endpoint.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		log.Printf("agent stream accept (%s): %v", agentID, err)
		return
	}
	defer conn.CloseNow()

	ch, unregister := agenthub.Default.Register(agentID)
	defer unregister()
	log.Printf("agent %s connected (push channel open)", agentID)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Reader: we don't expect agent->server frames here (results go over HTTP),
	// but reading detects disconnects and drains pings.
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			if err := conn.Write(ctx, websocket.MessageText, msg); err != nil {
				return
			}
		}
	}
}

func (s *Server) handleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	var req agent.RegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Hostname == "" || req.IPAddress == "" {
		writeError(w, http.StatusBadRequest, "hostname and ip_address are required")
		return
	}

	// Resolve tenant. The default tenant (1) is used when no slug is given, for
	// single-install deployments.
	var tid int64 = 1
	var enrollSecret string
	if req.TenantSlug != "" {
		t, err := s.db.GetTenantBySlug(req.TenantSlug)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to resolve tenant")
			return
		}
		if t == nil {
			writeError(w, http.StatusBadRequest, "unknown tenant slug")
			return
		}
		tid = t.ID
		enrollSecret = t.EnrollSecret
	} else {
		// No slug → default tenant 1; honor its secret too if one was set.
		if t, err := s.db.GetTenant(1); err == nil && t != nil {
			enrollSecret = t.EnrollSecret
		}
	}

	// Enrollment gate: a tenant with a secret only accepts agents that present it.
	// An empty secret means "no token required" (single-install / legacy), so
	// existing deployments are unaffected. Constant-time compare avoids leaking
	// the secret via timing.
	// A caller with no API key may enroll only via a tenant enrollment secret.
	if enrollOnly(r) && enrollSecret == "" {
		writeError(w, http.StatusUnauthorized, "API key or tenant enrollment secret required")
		return
	}
	if enrollSecret != "" && subtle.ConstantTimeCompare([]byte(req.EnrollSecret), []byte(enrollSecret)) != 1 {
		writeError(w, http.StatusForbidden, "invalid or missing enrollment secret")
		return
	}

	agentUUID := generateUUID()
	token, err := generateToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate agent token")
		return
	}

	a := &model.Agent{
		AgentID:       agentUUID,
		TenantID:      tid,
		Hostname:      req.Hostname,
		IPAddress:     req.IPAddress,
		OSFamily:      req.OSFamily,
		OSVersion:     req.OSVersion,
		AgentVersion:  req.AgentVersion,
		Status:        "active",
		LastHeartbeat: time.Now(),
	}

	if _, err := s.db.InsertAgent(a); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to register agent")
		return
	}
	// Keep only a hash of the token; the agent presents it as X-Agent-Token.
	if err := s.db.SetAgentTokenHash(agentUUID, hashAgentToken(token)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store agent credential")
		return
	}

	resp := agent.RegistrationResponse{
		AgentID:  agentUUID,
		TenantID: tid,
		Token:    token,
		Accepted: true,
	}
	if s.sentinelAuthority != nil && s.sentinelUseEd25519 {
		resp.SentinelAuthorityPubHex = hex.EncodeToString(s.sentinelAuthority.PublicKey())
	}

	// mTLS: mint this agent its own client cert (CN = agent ID) and bind the
	// fingerprint, so future connections are identified by cert, not a shared key.
	if s.ca != nil {
		certPEM, keyPEM, fp, err := s.ca.IssueClientCert(agentUUID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to issue client certificate")
			return
		}
		if err := s.db.UpdateAgentCertFingerprint(agentUUID, fp); err != nil {
			log.Printf("warning: could not bind cert fingerprint for agent %s: %v", agentUUID, err)
		}
		resp.ClientCert = string(certPEM)
		resp.ClientKey = string(keyPEM)
		resp.CACert = string(s.ca.CertPEM())
	}

	writeJSON(w, http.StatusCreated, resp)
}

// handleRevokeAgent marks an agent deregistered and pushes a stand-down command.
// The agent connects outbound, so we can't force it off — we flip its status
// (heartbeats won't resurrect it) and tell it to stop, instantly if it's online.
func (s *Server) handleRevokeAgent(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	if s.agentInTenant(w, r, agentID) == nil {
		return
	}
	if err := s.db.DeregisterAgent(agentID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke agent")
		return
	}
	if msg, err := json.Marshal(agent.AgentTask{Command: "deregister"}); err == nil {
		agenthub.Default.Push(agentID, msg)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "agent_id": agentID})
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req agent.HeartbeatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.AgentID == "" {
		writeError(w, http.StatusBadRequest, "agent_id is required")
		return
	}
	// The agent id is client-supplied in the body; bind it to the mTLS cert so an
	// agent can't heartbeat (and thus write) as another agent / tenant.
	if !s.agentCertMatches(r, req.AgentID) {
		writeError(w, http.StatusForbidden, "client certificate does not match agent id")
		return
	}

	existing, err := s.db.GetAgentByAgentID(req.AgentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to look up agent")
		return
	}
	if existing == nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	// Revoked agent: do NOT let a heartbeat resurrect it to active. Tell it to
	// stand down (covers an agent that was offline or restarted when revoked).
	if existing.Status == "deregistered" {
		writeJSON(w, http.StatusOK, agent.HeartbeatResponse{
			Acknowledged: true,
			Commands:     []string{"deregister"},
		})
		return
	}

	status := req.Status
	if status == "" {
		status = "active"
	}

	if err := s.db.UpdateAgentHeartbeat(req.AgentID, status); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update heartbeat")
		return
	}

	writeJSON(w, http.StatusOK, agent.HeartbeatResponse{
		Acknowledged: true,
	})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	agents, err := s.db.ListAgents(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list agents")
		return
	}
	if agents == nil {
		agents = []model.Agent{}
	}
	writeJSON(w, http.StatusOK, agents)
}

// agentInTenant fetches an agent and confirms it belongs to the caller's tenant.
// On any miss (not found, or owned by another customer) it writes 404 and returns
// nil — so an operator scoped to one customer cannot read, control, or even
// confirm the existence of another customer's agents by UUID. Used by every
// operator-facing agent endpoint (the agent self-service endpoints authenticate
// by mTLS cert CN instead, via requireAgentCert).
func (s *Server) agentInTenant(w http.ResponseWriter, r *http.Request, agentID string) *model.Agent {
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "agent id is required")
		return nil
	}
	a, err := s.db.GetAgentByAgentID(agentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to look up agent")
		return nil
	}
	if a == nil || a.TenantID != tenantID(r) {
		writeError(w, http.StatusNotFound, "agent not found")
		return nil
	}
	return a
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	a := s.agentInTenant(w, r, r.PathValue("id"))
	if a == nil {
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleAgentResults(w http.ResponseWriter, r *http.Request) {
	var req agent.ResultSubmission
	if err := decodeActionJSONBodyFields(http.MaxBytesReader(w, r.Body, store.MaxAgentSubmissionBytes), &req, []string{"agent_id", "scan_type", "results", "submission_id"}); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.AgentID == "" || req.ScanType == "" || (r.URL.Path == "/api/v1/agents/results/v2" && req.SubmissionID == "") {
		writeError(w, http.StatusBadRequest, "agent_id, scan_type and v2 submission identity are required")
		return
	}
	if !s.agentCertMatches(r, req.AgentID) {
		writeError(w, http.StatusForbidden, "client certificate does not match agent id")
		return
	}
	if err := s.db.AcceptAgentResults(r.Context(), req); err != nil {
		switch {
		case errors.Is(err, store.ErrAgentSubmissionInvalid):
			writeError(w, http.StatusBadRequest, "invalid agent result payload")
		case errors.Is(err, store.ErrAgentSubmissionNotFound):
			writeError(w, http.StatusNotFound, "agent not found")
		case errors.Is(err, store.ErrAgentSubmissionConflict):
			writeError(w, http.StatusConflict, "submission identity conflicts with retained evidence")
		default:
			writeError(w, http.StatusInternalServerError, "failed to store complete results")
		}
		return
	}
	if req.ScanType == "sentinel_triage" && s.sentinelSwarm != nil {
		s.processSentinelSwarmReport(req)
	}
	writeJSON(w, http.StatusOK, agent.ResultResponse{Accepted: true, SubmissionID: req.SubmissionID, Message: "complete results accepted"})
}

func (s *Server) processSentinelSwarmReport(req agent.ResultSubmission) {
	var report sentinel.TriageReport
	if err := json.Unmarshal(req.Results, &report); err != nil {
		return
	}
	owner, err := s.db.GetAgentByAgentID(req.AgentID)
	if err != nil || owner == nil {
		return
	}
	// Bind report identity to the authenticated submitting agent (never trust spoofed body agent_id).
	report.AgentID = owner.AgentID
	if report.Hostname == "" {
		report.Hostname = owner.Hostname
	}
	decision, err := s.sentinelSwarm.IngestReport(owner.TenantID, report)
	if err != nil || decision.Bulletin == nil {
		return
	}
	if err := s.db.SaveSentinelBulletin(*decision.Bulletin); err != nil {
		log.Printf("warning: failed to persist sentinel bulletin %s: %v", decision.Bulletin.BulletinID, err)
	}
	if decision.CampaignTriggered != nil {
		if err := s.db.UpsertSentinelCampaign(*decision.CampaignTriggered); err != nil {
			log.Printf("warning: failed to persist sentinel campaign %s: %v", decision.CampaignTriggered.CampaignID, err)
		}
	}
	peers, err := s.db.ListAgents(owner.TenantID)
	if err != nil || len(peers) == 0 {
		return
	}
	bulletinBytes, err := json.Marshal(decision.Bulletin)
	if err != nil {
		return
	}
	sweepTask, err := json.Marshal(agent.AgentTask{
		TaskID:  decision.Bulletin.BulletinID,
		Command: "sentinel_sweep",
		Params:  string(bulletinBytes),
	})
	if err != nil {
		return
	}
	siblingIDs := make([]string, 0, len(peers))
	for _, peer := range peers {
		if peer.AgentID != owner.AgentID && peer.Status != "deregistered" {
			siblingIDs = append(siblingIDs, peer.AgentID)
		}
	}
	delivered := agenthub.Default.Broadcast(siblingIDs, sweepTask)
	s.sentinelSwarm.RecordBroadcasts(owner.TenantID, delivered)
	log.Printf("sentinel swarm broadcast %s (tenant=%d origin=%s peers=%d posture=%s)",
		decision.Bulletin.BulletinID, owner.TenantID, owner.AgentID, delivered, decision.Posture)
}

func (s *Server) handleSentinelSwarmStatus(w http.ResponseWriter, r *http.Request) {
	if s.sentinelSwarm == nil {
		writeError(w, http.StatusServiceUnavailable, "sentinel swarm coordinator unavailable")
		return
	}
	tid := tenantID(r)
	status := s.sentinelSwarm.Status(tid)
	if len(status.ActiveBulletins) == 0 {
		if stored, err := s.db.ListSentinelBulletins(tid, 50); err == nil && len(stored) > 0 {
			status.ActiveBulletins = stored
			if status.Posture == sentinel.PostureNormal {
				status.Posture = sentinel.PostureElevated
			}
		}
	}
	if storedCamps, err := s.db.ListSentinelCampaigns(tid, 50); err == nil && len(storedCamps) > 0 {
		campaigns := make([]sentinel.CorrelatedCampaign, 0, len(storedCamps))
		hasActive := false
		for _, sc := range storedCamps {
			campaigns = append(campaigns, sc.CorrelatedCampaign)
			if sc.Status == "active_swarm_attack" {
				hasActive = true
			}
		}
		status.ActiveCampaigns = campaigns
		if hasActive {
			status.Posture = sentinel.PostureCampaign
		}
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleSentinelSwarmTimeline(w http.ResponseWriter, r *http.Request) {
	if s.sentinelSwarm == nil {
		writeError(w, http.StatusServiceUnavailable, "sentinel swarm coordinator unavailable")
		return
	}
	tid := tenantID(r)
	bulletins := s.sentinelSwarm.Status(tid).ActiveBulletins
	if len(bulletins) == 0 {
		if stored, err := s.db.ListSentinelBulletins(tid, 100); err == nil {
			bulletins = stored
		}
	}
	timeline := sentinel.BuildForensicTimelineFromBulletins(bulletins)
	writeJSON(w, http.StatusOK, timeline)
}

func (s *Server) handleApproveSentinelCampaign(w http.ResponseWriter, r *http.Request) {
	s.decideSentinelCampaign(w, r, "approved_for_containment")
}

func (s *Server) handleDismissSentinelCampaign(w http.ResponseWriter, r *http.Request) {
	s.decideSentinelCampaign(w, r, "dismissed")
}

func (s *Server) decideSentinelCampaign(w http.ResponseWriter, r *http.Request, targetStatus string) {
	campaignID := r.PathValue("id")
	if strings.TrimSpace(campaignID) == "" {
		writeError(w, http.StatusBadRequest, "campaign id is required")
		return
	}
	var body struct {
		Operator        string            `json:"operator"`
		Note            string            `json:"note"`
		OverrideBarrier bool              `json:"override_barrier"`
		Action          string            `json:"action"`
		Target          string            `json:"target"`
		TargetsByAgent  map[string]string `json:"targets_by_agent"`
		ProcessName     string            `json:"process_name"`
		ProcessPath     string            `json:"process_path"`
		LeaseSeconds    int64             `json:"lease_seconds"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body)
	}
	action := strings.TrimSpace(body.Action)
	target := strings.TrimSpace(body.Target)
	if targetStatus == "approved_for_containment" && action != "" {
		if action != sentinel.ActionQuarantineFile && action != sentinel.ActionTerminatePID && action != sentinel.ActionBlockIP {
			writeError(w, http.StatusBadRequest, "containment action must be quarantine_file, block_ip, or terminate_pid")
			return
		}
		if target == "" && len(body.TargetsByAgent) == 0 {
			writeError(w, http.StatusBadRequest, "containment target (or targets_by_agent) is required when action is specified")
			return
		}
	}
	tid := tenantID(r)

	// Load campaign before approval for both multi-host PID guard and CBF safety check.
	if targetStatus == "approved_for_containment" {
		existing, gErr := s.db.GetSentinelCampaign(tid, campaignID)
		if gErr != nil {
			if errors.Is(gErr, store.ErrSentinelCampaignNotFound) {
				writeError(w, http.StatusNotFound, "sentinel campaign not found")
			} else {
				writeError(w, http.StatusInternalServerError, "cannot verify containment safety barrier: campaign lookup failed")
			}
			return
		}

		// PIDs are host-local: refuse broadcasting one PID to multiple hosts.
		if action == sentinel.ActionTerminatePID && len(existing.AffectedAgents) > 1 && len(body.TargetsByAgent) == 0 {
			writeError(w, http.StatusBadRequest, "terminate_pid cannot broadcast one PID across multiple hosts; supply per-agent targets_by_agent")
			return
		}

		if body.OverrideBarrier {
			user := userFromContext(r)
			if user == nil || user.Role != auth.RoleAdmin {
				writeError(w, http.StatusForbidden, "override_barrier requires admin role")
				return
			}
			if strings.TrimSpace(body.Note) == "" {
				writeError(w, http.StatusBadRequest, "override_barrier requires a recorded reason in note")
				return
			}
			log.Printf("[!] sentinel control barrier OVERRIDDEN for campaign %s by %s: %s", campaignID, body.Operator, body.Note)
		} else {
			allAgents, aErr := s.db.ListAgents(tid)
			if aErr != nil {
				writeError(w, http.StatusInternalServerError, "cannot verify containment safety barrier: agent list failed")
				return
			}
			hostByID := make(map[string]string, len(allAgents))
			for _, ag := range allAgents {
				hostByID[ag.AgentID] = ag.Hostname
			}
			affectedHosts := make([]string, 0, len(existing.AffectedAgents))
			for _, aid := range existing.AffectedAgents {
				if h := hostByID[aid]; h != "" {
					affectedHosts = append(affectedHosts, h)
				}
			}
			verdict := sentinel.EvaluateContainmentBarrier(
				s.sentinelBarrier,
				existing.CorrelatedCampaign,
				len(allAgents),
				affectedHosts,
			)
			if !verdict.Allowed {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"error":              "containment blocked by control barrier safety envelope",
					"barrier_violations": verdict.Violations,
				})
				return
			}
		}
	}

	rec, err := s.db.DecideSentinelCampaign(tid, campaignID, targetStatus, body.Operator, body.Note)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrSentinelCampaignNotFound):
			writeError(w, http.StatusNotFound, "sentinel campaign not found")
		case errors.Is(err, store.ErrSentinelCampaignConflict):
			writeError(w, http.StatusConflict, "sentinel campaign already decided")
		default:
			writeError(w, http.StatusInternalServerError, "failed to record campaign decision")
		}
		return
	}

	// Update Byzantine agent trust weights and local semantic threat memory based on operator disposition.
	if s.sentinelSwarm != nil {
		playbook := ""
		if action != "" && target != "" {
			playbook = action + ":" + target
		}
		s.sentinelSwarm.RecordCampaignDisposition(
			tid,
			rec.CorrelatedCampaign,
			targetStatus == "approved_for_containment",
			body.Operator,
			playbook,
		)
	}

	var queuedTasks []string
	var containmentOrders []sentinel.ContainmentOrder
	if targetStatus == "approved_for_containment" {
		op := strings.TrimSpace(body.Operator)
		if op == "" {
			op = "operator"
		}
		for _, agentID := range rec.AffectedAgents {
			taskID := uuid.NewString()
			var tRow *store.AgentTask
			if action != "" {
				agentTarget := target
				if len(body.TargetsByAgent) > 0 {
					agentTarget = strings.TrimSpace(body.TargetsByAgent[agentID])
					if agentTarget == "" {
						continue
					}
				}
				order := sentinel.ContainmentOrder{
					OrderID:       "ord-" + taskID[:8],
					CampaignID:    rec.CampaignID,
					TenantID:      tid,
					AgentID:       agentID,
					Action:        action,
					Target:        agentTarget,
					ProcessName:   strings.TrimSpace(body.ProcessName),
					ProcessPath:   strings.TrimSpace(body.ProcessPath),
					LeaseSeconds:  body.LeaseSeconds,
					RollbackToken: "rb-" + taskID[:8],
					ApprovedBy:    op,
				}
				if s.sentinelUseEd25519 && s.sentinelAuthority != nil {
					s.sentinelAuthority.SignContainmentOrder(&order)
				} else {
					s.sentinelContainSigner.Sign(&order)
				}
				orderBytes, _ := json.Marshal(order)
				tRow = &store.AgentTask{
					TaskID:  taskID,
					AgentID: agentID,
					Command: "sentinel_contain",
					Params:  string(orderBytes),
					Status:  "pending",
				}
				containmentOrders = append(containmentOrders, order)
			} else {
				// Queue bounded verification sweeps on every affected host (never blind LLM shell).
				tRow = &store.AgentTask{
					TaskID:  taskID,
					AgentID: agentID,
					Command: "collect_now",
					Params:  "approved_campaign:" + rec.CampaignID,
					Status:  "pending",
				}
			}
			if ok, qErr := s.db.InsertAgentTaskForTenant(tRow, tid); qErr == nil && ok {
				pushTask(agentID, tRow)
				queuedTasks = append(queuedTasks, taskID)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"campaign":           rec,
		"queued_tasks":       queuedTasks,
		"containment_orders": containmentOrders,
	})
}

func (s *Server) handleRollbackSentinelCampaign(w http.ResponseWriter, r *http.Request) {
	campaignID := strings.TrimSpace(r.PathValue("id"))
	if campaignID == "" {
		writeError(w, http.StatusBadRequest, "campaign id is required")
		return
	}
	var body struct {
		AgentID       string `json:"agent_id"`
		RollbackToken string `json:"rollback_token"`
		Operator      string `json:"operator"`
	}
	if r.Body == nil || json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body) != nil {
		writeError(w, http.StatusBadRequest, "invalid rollback request payload")
		return
	}
	body.AgentID = strings.TrimSpace(body.AgentID)
	body.RollbackToken = strings.TrimSpace(body.RollbackToken)
	if body.AgentID == "" || body.RollbackToken == "" {
		writeError(w, http.StatusBadRequest, "agent_id and rollback_token are required")
		return
	}
	tid := tenantID(r)
	if _, err := s.db.GetSentinelCampaign(tid, campaignID); err != nil {
		writeError(w, http.StatusNotFound, "sentinel campaign not found")
		return
	}
	op := strings.TrimSpace(body.Operator)
	if op == "" {
		op = "operator"
	}
	taskID := uuid.NewString()
	order := sentinel.ContainmentOrder{
		OrderID:       "rbord-" + taskID[:8],
		CampaignID:    campaignID,
		TenantID:      tid,
		AgentID:       body.AgentID,
		Action:        sentinel.ActionRestoreFile,
		RollbackToken: body.RollbackToken,
		ApprovedBy:    op,
	}
	if s.sentinelUseEd25519 && s.sentinelAuthority != nil {
		s.sentinelAuthority.SignContainmentOrder(&order)
	} else {
		s.sentinelContainSigner.Sign(&order)
	}
	orderBytes, _ := json.Marshal(order)
	tRow := &store.AgentTask{
		TaskID:  taskID,
		AgentID: body.AgentID,
		Command: "sentinel_contain",
		Params:  string(orderBytes),
		Status:  "pending",
	}
	ok, err := s.db.InsertAgentTaskForTenant(tRow, tid)
	if err != nil || !ok {
		writeError(w, http.StatusNotFound, "target agent not found in tenant")
		return
	}
	pushTask(body.AgentID, tRow)
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":        taskID,
		"rollback_order": order,
	})
}

func (s *Server) handleSentinelAuthorityInfo(w http.ResponseWriter, r *http.Request) {
	if s.sentinelAuthority == nil {
		writeError(w, http.StatusServiceUnavailable, "sentinel authority unavailable")
		return
	}
	var blocked []string
	if s.sentinelBlocklist != nil {
		blocked = s.sentinelBlocklist.BlockedAgents()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authority_public_key_hex": hex.EncodeToString(s.sentinelAuthority.PublicKey()),
		"ed25519_enforced":         s.sentinelUseEd25519,
		"blocked_agents":           blocked,
	})
}

func (s *Server) handleAgentAttest(w http.ResponseWriter, r *http.Request) {
	if s.sentinelAttest == nil {
		writeError(w, http.StatusServiceUnavailable, "attestation verifier unavailable")
		return
	}
	var rep sentinel.AttestationReport
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "invalid attestation report payload")
		return
	}
	tamper, err := s.sentinelAttest.VerifyAndRecord(rep)
	if tamper {
		if s.sentinelSwarm != nil {
			s.sentinelSwarm.RecordAgentFeedback(rep.TenantID, []string{rep.AgentID}, false)
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"verified":        false,
			"tamper_detected": true,
			"error":           err.Error(),
		})
		return
	}
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"verified":        true,
		"tamper_detected": false,
		"agent_id":        rep.AgentID,
		"binary_sha256":   rep.BinarySHA256,
	})
}

func (s *Server) handleSentinelPeerAccuse(w http.ResponseWriter, r *http.Request) {
	if s.sentinelBlocklist == nil {
		writeError(w, http.StatusServiceUnavailable, "decentralized blocklist unavailable")
		return
	}
	var acc sentinel.PeerAccusation
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&acc); err != nil {
		writeError(w, http.StatusBadRequest, "invalid peer accusation payload")
		return
	}
	newlyBlocked, err := s.sentinelBlocklist.RecordAccusation(acc)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if newlyBlocked && s.sentinelSwarm != nil {
		// Quarantine rogue agent's trust weight across the coordinator immediately.
		for i := 0; i < 4; i++ {
			s.sentinelSwarm.RecordAgentFeedback(acc.TenantID, []string{acc.AccusedAgentID}, false)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted":          true,
		"newly_blocklisted": newlyBlocked,
		"blocked_agents":    s.sentinelBlocklist.BlockedAgents(),
	})
}

func (s *Server) handleAgentTasks(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "agent id is required")
		return
	}

	existing, err := s.db.GetAgentByAgentID(agentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to look up agent")
		return
	}
	if existing == nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	tasks, err := s.db.GetPendingAgentTasks(agentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get tasks")
		return
	}

	resp := agent.TaskPollResponse{Tasks: make([]agent.AgentTask, 0, len(tasks))}
	for _, t := range tasks {
		resp.Tasks = append(resp.Tasks, agent.AgentTask{
			TaskID:  t.TaskID,
			Command: t.Command,
			Params:  t.Params,
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

// allowedAgentCommands gates what can be dispatched to an agent.
var allowedAgentCommands = map[string]bool{
	"scan_ports": true, "collect_software": true, "collect_patches": true,
	"collect_services": true, "run_command": true, "collect_now": true, "ad_scan": true,
}

// handleDispatchAgentTask queues a command/scan for an agent, run from the
// central console. The agent picks it up on its next poll, runs it locally, and
// reports the result back — no inbound connection to the endpoint. Analyst-gated.
func (s *Server) handleDispatchAgentTask(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	// Tenant gate: an operator can only dispatch commands to agents in the
	// customer they're viewing — never another customer's endpoints.
	if s.agentInTenant(w, r, agentID) == nil {
		return
	}
	var body struct {
		Command string `json:"command"`
		Params  string `json:"params"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 10<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := decodeActionJSONBody(bytes.NewReader(raw), &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := rejectActionAliases(raw, []string{"command", "params"}); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !allowedAgentCommands[body.Command] {
		writeError(w, http.StatusBadRequest, "unknown command")
		return
	}
	task := &store.AgentTask{
		TaskID:    generateUUID(),
		AgentID:   agentID,
		Command:   body.Command,
		Params:    body.Params,
		CreatedBy: requestEmail(r),
	}
	if err := s.db.InsertAgentTask(task); err != nil {
		if errors.Is(err, store.ErrAgentTaskSize) {
			writeError(w, http.StatusBadRequest, "task exceeds bounded delivery budget")
		} else {
			writeError(w, http.StatusInternalServerError, "failed to queue task")
		}
		return
	}
	pushed := pushTask(agentID, task) // instant if the agent's WS is connected; else next poll
	writeJSON(w, http.StatusCreated, map[string]interface{}{"task_id": task.TaskID, "status": "pending", "pushed": pushed})
}

// handleAgentTaskHistory returns recent dispatched tasks for an agent with their
// results (read-only — does not claim pending tasks).
func (s *Server) handleAgentTaskHistory(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	if s.agentInTenant(w, r, agentID) == nil {
		return
	}
	tasks, err := s.db.ListAgentTasks(agentID, 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list tasks")
		return
	}
	writeJSON(w, http.StatusOK, tasks)
}

// handleAgentTaskResult records the outcome an agent reports for a dispatched
// task (captured output, exit code, error). Called by the agent.
func (s *Server) handleAgentTaskResult(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("taskId")
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "task id is required")
		return
	}
	// requireAgentCert has bound {id} to the caller's verified cert CN; scope the
	// update to that agent so it can't overwrite another agent's task result.
	agentID := r.PathValue("id")
	var body agent.TaskResultSubmission
	if err := decodeActionJSONBodyFields(http.MaxBytesReader(w, r.Body, 10<<20), &body, []string{"status", "result", "exit_code", "error"}); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.db.UpdateAgentTaskResult(taskID, agentID, body.Status, body.Result, body.ExitCode, body.Error); err != nil {
		switch {
		case errors.Is(err, store.ErrAgentTaskStatus):
			writeError(w, http.StatusBadRequest, "invalid terminal task status")
		case errors.Is(err, store.ErrAgentTaskNotFound):
			writeError(w, http.StatusNotFound, "task not found")
		case errors.Is(err, store.ErrAgentTaskConflict):
			writeError(w, http.StatusConflict, "task result conflicts with retained evidence")
		default:
			writeError(w, http.StatusInternalServerError, "failed to record result")
		}
		return
	}
	if strings.HasSuffix(r.URL.Path, "/result/v2") {
		writeJSON(w, http.StatusOK, agent.TaskResultResponse{Status: "recorded", TaskID: taskID, ContentSHA256: agent.TaskResultDigest(body)})
	} else {
		writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
	}
}

func generateUUID() string {
	return uuid.New().String()
}

func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating token: %w", err)
	}
	return hex.EncodeToString(b), nil
}
