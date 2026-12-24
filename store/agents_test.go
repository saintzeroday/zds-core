package store

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestInsertAndGetAgent(t *testing.T) {
	db := mustOpen(t)

	a := &model.Agent{
		AgentID:      "test-uuid-1234",
		TenantID:     1,
		Hostname:     "server-01",
		IPAddress:    "10.0.0.5",
		OSFamily:     "windows",
		OSVersion:    "10.0.19045",
		AgentVersion: "1.0.0",
		Status:       "active",
	}

	id, err := db.InsertAgent(a)
	if err != nil {
		t.Fatalf("InsertAgent() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertAgent() returned id 0, want non-zero")
	}

	got, err := db.GetAgentByAgentID("test-uuid-1234")
	if err != nil {
		t.Fatalf("GetAgentByAgentID() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetAgentByAgentID() = nil, want agent")
	}
	if got.Hostname != "server-01" {
		t.Errorf("Hostname = %q, want %q", got.Hostname, "server-01")
	}
	if got.IPAddress != "10.0.0.5" {
		t.Errorf("IPAddress = %q, want %q", got.IPAddress, "10.0.0.5")
	}
	if got.Status != "active" {
		t.Errorf("Status = %q, want %q", got.Status, "active")
	}
}

func TestGetAgentByAgentIDNotFound(t *testing.T) {
	db := mustOpen(t)

	got, err := db.GetAgentByAgentID("nonexistent")
	if err != nil {
		t.Fatalf("GetAgentByAgentID() error = %v", err)
	}
	if got != nil {
		t.Errorf("GetAgentByAgentID(nonexistent) = %v, want nil", got)
	}
}

func TestUpdateAgentHeartbeat(t *testing.T) {
	db := mustOpen(t)

	a := &model.Agent{
		AgentID:   "heartbeat-test",
		TenantID:  1,
		Hostname:  "hb-server",
		IPAddress: "10.0.0.10",
		Status:    "active",
	}
	db.InsertAgent(a)

	if err := db.UpdateAgentHeartbeat("heartbeat-test", "degraded"); err != nil {
		t.Fatalf("UpdateAgentHeartbeat() error = %v", err)
	}

	got, _ := db.GetAgentByAgentID("heartbeat-test")
	if got.Status != "degraded" {
		t.Errorf("Status after heartbeat = %q, want %q", got.Status, "degraded")
	}
	if got.LastHeartbeat.Before(time.Now().Add(-5 * time.Second)) {
		t.Error("LastHeartbeat was not updated")
	}
}

func TestListAgents(t *testing.T) {
	db := mustOpen(t)

	agents := []*model.Agent{
		{AgentID: "agent-1", TenantID: 1, Hostname: "server-a", IPAddress: "10.0.0.1", Status: "active"},
		{AgentID: "agent-2", TenantID: 1, Hostname: "server-b", IPAddress: "10.0.0.2", Status: "active"},
	}
	for _, a := range agents {
		if _, err := db.InsertAgent(a); err != nil {
			t.Fatalf("InsertAgent() error = %v", err)
		}
	}

	// List by tenant
	got, err := db.ListAgents(1)
	if err != nil {
		t.Fatalf("ListAgents(1) error = %v", err)
	}
	if len(got) != 2 {
		t.Errorf("ListAgents(1) returned %d agents, want 2", len(got))
	}

	// List all (tenantID=0)
	got, err = db.ListAgents(0)
	if err != nil {
		t.Fatalf("ListAgents(0) error = %v", err)
	}
	if len(got) != 2 {
		t.Errorf("ListAgents(0) returned %d agents, want 2", len(got))
	}
}

func TestDeregisterAgent(t *testing.T) {
	db := mustOpen(t)

	a := &model.Agent{
		AgentID:   "dereg-test",
		TenantID:  1,
		Hostname:  "dereg-server",
		IPAddress: "10.0.0.20",
		Status:    "active",
	}
	db.InsertAgent(a)

	if err := db.DeregisterAgent("dereg-test"); err != nil {
		t.Fatalf("DeregisterAgent() error = %v", err)
	}

	got, _ := db.GetAgentByAgentID("dereg-test")
	if got.Status != "deregistered" {
		t.Errorf("Status after deregister = %q, want %q", got.Status, "deregistered")
	}
}

func TestInsertAgentDefaultTenant(t *testing.T) {
	db := mustOpen(t)

	a := &model.Agent{
		AgentID:   "default-tenant-test",
		Hostname:  "no-tenant",
		IPAddress: "10.0.0.30",
		Status:    "active",
	}
	db.InsertAgent(a)

	got, _ := db.GetAgentByAgentID("default-tenant-test")
	if got.TenantID != 1 {
		t.Errorf("TenantID = %d, want 1", got.TenantID)
	}
}

func TestAgentTokenHashLookup(t *testing.T) {
	db := mustOpen(t)
	a := &model.Agent{AgentID: "agent-tok", TenantID: 1, Hostname: "h", IPAddress: "10.0.0.9", Status: "active", LastHeartbeat: time.Now()}
	if _, err := db.InsertAgent(a); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetAgentByTokenHash(""); err != nil || got != nil {
		t.Errorf("GetAgentByTokenHash(\"\") = %v, %v; want nil, nil", got, err)
	}
	if err := db.SetAgentTokenHash("agent-tok", "abc123"); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetAgentByTokenHash("abc123")
	if err != nil || got == nil || got.AgentID != "agent-tok" {
		t.Errorf("GetAgentByTokenHash(abc123) = %+v, %v; want agent-tok", got, err)
	}
	if got, _ := db.GetAgentByTokenHash("nope"); got != nil {
		t.Errorf("GetAgentByTokenHash(nope) = %+v, want nil", got)
	}
}
