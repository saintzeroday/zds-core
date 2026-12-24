package store

import (
	"github.com/saintzeroday/zds-core/model"
	"path/filepath"
	"testing"
	"time"
)

func TestTenantAgentMutationsRecheckOwnership(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other, err := db.InsertTenant(&model.Tenant{Name: "other synthetic", Slug: "other-synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertAgent(&model.Agent{AgentID: "synthetic-agent", TenantID: 1, Status: "active", LastHeartbeat: time.Now()}); err != nil {
		t.Fatal(err)
	}
	initial, err := db.GetAgentByAgentID("synthetic-agent")
	if err != nil || initial.TenantID != 1 {
		t.Fatalf("initial lookup: %v %v", initial, err)
	}
	if _, err := db.conn.Exec("UPDATE agents SET tenant_id=? WHERE agent_id=?", other, "synthetic-agent"); err != nil {
		t.Fatal(err)
	}
	task := &AgentTask{TaskID: "synthetic-task", AgentID: "synthetic-agent", Command: "scan_ports"}
	inserted, err := db.InsertAgentTaskForTenant(task, 1)
	if err != nil || inserted {
		t.Fatalf("inserted=%v err=%v", inserted, err)
	}
	updated, err := db.DeregisterAgentForTenant("synthetic-agent", 1)
	if err != nil || updated {
		t.Fatalf("updated=%v err=%v", updated, err)
	}
	tasks, err := db.ListAgentTasks("synthetic-agent", 10)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("tasks=%v err=%v", tasks, err)
	}
	current, err := db.GetAgentByAgentID("synthetic-agent")
	if err != nil || current.Status != "active" {
		t.Fatalf("agent=%v err=%v", current, err)
	}
	inserted, err = db.InsertAgentTaskForTenant(task, other)
	if err != nil || !inserted {
		t.Fatalf("own insert=%v err=%v", inserted, err)
	}
	updated, err = db.DeregisterAgentForTenant("synthetic-agent", other)
	if err != nil || !updated {
		t.Fatalf("own update=%v err=%v", updated, err)
	}
}
