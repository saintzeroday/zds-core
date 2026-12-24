package cmd

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
	"github.com/saintzeroday/zds-core/store"
)

func TestPipelineCLIPropagatesPriorStageStorageFailures(t *testing.T) {
	for _, test := range []struct {
		name, trigger, operation string
		portCalls                int
	}{
		{"discovery_run", "BEFORE INSERT ON scan_runs", "storing discovery scan", 0},
		{"discovery_asset", "BEFORE INSERT ON assets", "storing discovered asset", 0},
		{"port_run", "BEFORE INSERT ON scan_runs WHEN NEW.tool = 'portscan'", "storing port scan", 1},
		{"port_asset_update", "BEFORE UPDATE OF last_seen ON assets", "updating scanned asset", 1},
		{"port_finding", "BEFORE INSERT ON findings", "storing port finding", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			scopedCommandFixture(t, pipelineCmd, map[string]string{"context": "internal", "target": "192.0.2.1"})
			db, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			conn, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Exec("CREATE TRIGGER fail_pipeline " + test.trigger + " BEGIN SELECT RAISE(FAIL, 'synthetic-storage-failure'); END"); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			asset := model.Asset{Context: "internal", IPAddress: "192.0.2.1", FirstSeen: now, LastSeen: now}
			portCalls := 0
			runners := pipelineCommandScanners{
				discover: func(string, string, ...bool) (*model.ScanRun, []model.Asset, error) {
					return &model.ScanRun{Tool: "discovery", Status: "completed", StartTime: now, EndTime: now}, []model.Asset{asset}, nil
				},
				portscan: func(string, string, string, ...bool) (*model.ScanRun, []scanner.PortScanResult, error) {
					portCalls++
					return &model.ScanRun{Tool: "portscan", Status: "completed", StartTime: now, EndTime: now}, []scanner.PortScanResult{{Asset: asset, Findings: []model.Finding{{Scanner: "nmap", Title: "Synthetic service", Port: 443, Protocol: "tcp", Severity: "info", DiscoveredAt: now}}}}, nil
				},
			}
			if err := runPipelineCommand(pipelineCmd, nil, runners); err == nil || !strings.Contains(err.Error(), test.operation) {
				t.Fatalf("storage failure hidden: %v", err)
			}
			if portCalls != test.portCalls {
				t.Fatalf("later stage executed after failed persistence: %d", portCalls)
			}
		})
	}
}
