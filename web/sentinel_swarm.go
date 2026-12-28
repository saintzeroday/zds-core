package web

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/agenthub"
	"github.com/saintzeroday/zds-core/sentinel"
	"github.com/saintzeroday/zds-core/store"
)

type sentinelSwarmPageData struct {
	Title               string
	Nav                 string
	Posture             string
	OnlineCount         int
	ActiveCampaignCount int
	Notice              string
	ErrorMsg            string
	Campaigns           []store.SentinelCampaignRecord
	Bulletins           []sentinel.SwarmThreatBulletin
	Receipts            []sentinel.ContainmentReceipt
	AttackGraph         sentinel.PolymorphicAttackGraph
}

func (s *Server) handleSentinelSwarm(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	bulletins, _ := s.db.ListSentinelBulletins(tid, 50)
	campaigns, _ := s.db.ListSentinelCampaigns(tid, 50)
	receipts, _ := s.db.ListSentinelContainmentReceipts(tid, 50)
	agents, _ := s.db.ListAgents(tid)

	online := 0
	for _, a := range agents {
		if agenthub.Default.Online(a.AgentID) {
			online++
		}
	}
	activeCamps := 0
	for _, c := range campaigns {
		if c.Status == "active_swarm_attack" {
			activeCamps++
		}
	}
	posture := sentinel.PostureNormal
	if activeCamps > 0 {
		posture = sentinel.PostureCampaign
	} else if len(bulletins) > 0 {
		posture = sentinel.PostureElevated
	}

	notice := ""
	switch r.URL.Query().Get("notice") {
	case "approved":
		notice = "Operator decision recorded and signed tasks dispatched to affected agents."
	case "rollback_queued":
		notice = "Signed rollback order dispatched over WebSocket to restore endpoint state."
	}
	errMsg := ""
	switch r.URL.Query().Get("error") {
	case "barrier_blocked":
		errMsg = "Containment blocked by Control Barrier Function safety envelope (blast radius or protected host shield)."
	case "invalid_action":
		errMsg = "Unsupported containment action, missing target, or single PID broadcast across multiple hosts."
	}

	// Reconstruct tenant's polymorphic kill-chain graph from recent persisted bulletins.
	kc := sentinel.NewKillChainEngine(24 * time.Hour)
	now := time.Now().UTC()
	for i := len(bulletins) - 1; i >= 0; i-- {
		b := bulletins[i]
		ts := now
		if parsed, err := time.Parse(time.RFC3339, b.IssuedAt); err == nil {
			ts = parsed
		}
		kc.Observe(tid, sentinel.TriageReport{
			AgentID:         b.OriginAgentID,
			Hostname:        b.OriginHostname,
			MITRETechniques: b.MITRETechniques,
		}, b.Indicators, ts)
	}
	graph := kc.Snapshot(tid, now)

	data := sentinelSwarmPageData{
		Title:               "Sentinel Swarm",
		Nav:                 "sentinel_swarm",
		Posture:             posture,
		OnlineCount:         online,
		ActiveCampaignCount: activeCamps,
		Notice:              notice,
		ErrorMsg:            errMsg,
		Campaigns:           campaigns,
		Bulletins:           bulletins,
		Receipts:            receipts,
		AttackGraph:         graph,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.render(w, r, "sentinel_swarm.html", data)
}

func (s *Server) handleWebApproveSentinelCampaign(w http.ResponseWriter, r *http.Request) {
	s.handleWebDecideSentinelCampaign(w, r, "approved_for_containment")
}

func (s *Server) handleWebDismissSentinelCampaign(w http.ResponseWriter, r *http.Request) {
	s.handleWebDecideSentinelCampaign(w, r, "dismissed")
}

func (s *Server) handleWebDecideSentinelCampaign(w http.ResponseWriter, r *http.Request, status string) {
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	campaignID := strings.TrimSpace(r.PathValue("id"))
	if campaignID == "" {
		http.Error(w, "campaign id required", http.StatusBadRequest)
		return
	}
	_ = r.ParseForm()
	action := strings.TrimSpace(r.FormValue("action"))
	target := strings.TrimSpace(r.FormValue("target"))
	if status == "approved_for_containment" && action != "" {
		if (action != sentinel.ActionQuarantineFile && action != sentinel.ActionBlockIP && action != sentinel.ActionTerminatePID) || target == "" {
			http.Redirect(w, r, "/edr/sentinel?error=invalid_action", http.StatusSeeOther)
			return
		}
	}

	tid := s.currentTenant(r)
	if status == "approved_for_containment" {
		existing, gErr := s.db.GetSentinelCampaign(tid, campaignID)
		if gErr != nil {
			http.Redirect(w, r, "/edr/sentinel?error=barrier_blocked", http.StatusSeeOther)
			return
		}
		if action == sentinel.ActionTerminatePID && len(existing.AffectedAgents) > 1 {
			http.Redirect(w, r, "/edr/sentinel?error=invalid_action", http.StatusSeeOther)
			return
		}
		allAgents, aErr := s.db.ListAgents(tid)
		if aErr != nil {
			http.Redirect(w, r, "/edr/sentinel?error=barrier_blocked", http.StatusSeeOther)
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
		barrierCfg := s.sentinelBarrier
		if barrierCfg.MaxFleetFraction <= 0 {
			barrierCfg = sentinel.DefaultBarrierConfig()
		}
		verdict := sentinel.EvaluateContainmentBarrier(
			barrierCfg,
			existing.CorrelatedCampaign,
			len(allAgents),
			affectedHosts,
		)
		if !verdict.Allowed {
			http.Redirect(w, r, "/edr/sentinel?error=barrier_blocked", http.StatusSeeOther)
			return
		}
	}

	rec, err := s.db.DecideSentinelCampaign(tid, campaignID, status, "web_operator", "approved via dashboard")
	if err == nil && status == "approved_for_containment" {
		var hmacSigner *sentinel.ContainmentSigner
		if s.sentinelAuthority == nil {
			hmacSigner = sentinel.NewContainmentSigner([]byte(os.Getenv("ZDS_SENTINEL_SWARM_SECRET")))
		}
		for _, agentID := range rec.AffectedAgents {
			taskID := uuid.NewString()
			var tRow *store.AgentTask
			if action != "" {
				order := sentinel.ContainmentOrder{
					OrderID:       "ord-" + taskID[:8],
					CampaignID:    rec.CampaignID,
					TenantID:      tid,
					AgentID:       agentID,
					Action:        action,
					Target:        target,
					RollbackToken: "rb-" + taskID[:8],
					ApprovedBy:    "web_operator",
				}
				if s.sentinelAuthority != nil {
					s.sentinelAuthority.SignContainmentOrder(&order)
				} else {
					hmacSigner.Sign(&order)
				}
				orderBytes, _ := json.Marshal(order)
				tRow = &store.AgentTask{
					TaskID:  taskID,
					AgentID: agentID,
					Command: "sentinel_contain",
					Params:  string(orderBytes),
					Status:  "pending",
				}
			} else {
				tRow = &store.AgentTask{
					TaskID:  taskID,
					AgentID: agentID,
					Command: "collect_now",
					Params:  "approved_campaign:" + rec.CampaignID,
					Status:  "pending",
				}
			}
			if ok, qErr := s.db.InsertAgentTaskForTenant(tRow, tid); qErr == nil && ok {
				if msg, mErr := json.Marshal(agent.AgentTask{TaskID: tRow.TaskID, Command: tRow.Command, Params: tRow.Params}); mErr == nil {
					agenthub.Default.Push(agentID, msg)
				}
			}
		}
		http.Redirect(w, r, "/edr/sentinel?notice=approved", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/edr/sentinel", http.StatusSeeOther)
}

func (s *Server) handleWebRollbackSentinelCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	campaignID := strings.TrimSpace(r.PathValue("id"))
	_ = r.ParseForm()
	agentID := strings.TrimSpace(r.FormValue("agent_id"))
	token := strings.TrimSpace(r.FormValue("rollback_token"))
	if campaignID == "" || agentID == "" || token == "" {
		http.Redirect(w, r, "/edr/sentinel?error=invalid_action", http.StatusSeeOther)
		return
	}
	tid := s.currentTenant(r)
	if _, err := s.db.GetSentinelCampaign(tid, campaignID); err != nil {
		http.Redirect(w, r, "/edr/sentinel", http.StatusSeeOther)
		return
	}
	taskID := uuid.NewString()
	order := sentinel.ContainmentOrder{
		OrderID:       "rbord-" + taskID[:8],
		CampaignID:    campaignID,
		TenantID:      tid,
		AgentID:       agentID,
		Action:        sentinel.ActionRestoreFile,
		RollbackToken: token,
		ApprovedBy:    "web_operator",
	}
	if s.sentinelAuthority != nil {
		s.sentinelAuthority.SignContainmentOrder(&order)
	} else {
		signer := sentinel.NewContainmentSigner([]byte(os.Getenv("ZDS_SENTINEL_SWARM_SECRET")))
		signer.Sign(&order)
	}
	orderBytes, _ := json.Marshal(order)
	tRow := &store.AgentTask{
		TaskID:  taskID,
		AgentID: agentID,
		Command: "sentinel_contain",
		Params:  string(orderBytes),
		Status:  "pending",
	}
	if ok, err := s.db.InsertAgentTaskForTenant(tRow, tid); err == nil && ok {
		if msg, mErr := json.Marshal(agent.AgentTask{TaskID: tRow.TaskID, Command: tRow.Command, Params: tRow.Params}); mErr == nil {
			agenthub.Default.Push(agentID, msg)
		}
	}
	http.Redirect(w, r, "/edr/sentinel?notice=rollback_queued", http.StatusSeeOther)
}
