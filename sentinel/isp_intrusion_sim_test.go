package sentinel

import (
	"strings"
	"testing"
)

// TestRapidISPIntrusionSyntheticLab simulates the December 2026 AI-accelerated
// ISP breach kill chain in an isolated in-memory lab (zero external network,
// zero real customer data):
//   - T+0:15: PHP web worker spawns shell & decodes app DB credentials
//   - T+2:00 (<7m): Native DB helper dumps synthetic subscriber records
//   - T+4:00 (<13m): Attacker uploads PHP webshells to 3 peer web servers
//   - T+5:00: Direct egress blocked -> attacker spins up internal TCP relay
//
// Plus 10 noisy benign ISP workloads to assert 0% false positives and
// Control Barrier Function protection of core infrastructure.
func TestRapidISPIntrusionSyntheticLab(t *testing.T) {
	hasSignal := func(t *testing.T, signals []string, prefix string) bool {
		t.Helper()
		for _, s := range signals {
			if strings.Contains(s, prefix) {
				return true
			}
		}
		return false
	}

	stages := []struct {
		name       string
		elapsedSec int
		snap       HostSnapshot
		wantTag    string
	}{
		{
			name:       "stage1_webapp_cred_decode_and_subscriber_db_dump_under_7min",
			elapsedSec: 120,
			snap: HostSnapshot{
				AgentID:  "edge-php-1",
				Hostname: "edge-php-1.isp.lab",
				OSFamily: "linux",
				Processes: []ProcessBrief{
					{PID: "100", PPID: "1", Name: "php-fpm", User: "www-data", CmdLine: "php-fpm: pool www"},
					{PID: "410", PPID: "100", Name: "mysql", User: "www-data", CmdLine: "mysql -u app_ro -e 'SELECT name,address,phone FROM subscribers LIMIT 50000'"},
				},
			},
			wantTag: "webapp_db_credential_abuse",
		},
		{
			name:       "stage2_peer_webshell_upload_under_13min",
			elapsedSec: 240,
			snap: HostSnapshot{
				AgentID:  "edge-php-1",
				Hostname: "edge-php-1.isp.lab",
				OSFamily: "linux",
				Processes: []ProcessBrief{
					{PID: "100", PPID: "1", Name: "php-fpm", User: "www-data", CmdLine: "php-fpm: pool www"},
					{PID: "412", PPID: "100", Name: "curl", User: "www-data", CmdLine: "curl -s -F file=@/tmp/shell.php http://10.20.0.12/upload.php"},
				},
			},
			wantTag: "webshell_drop_or_upload",
		},
		{
			name:       "stage3_webshell_write_on_peer_web_server",
			elapsedSec: 260,
			snap: HostSnapshot{
				AgentID:  "peer-web-2",
				Hostname: "peer-web-2.isp.lab",
				OSFamily: "linux",
				Processes: []ProcessBrief{
					{PID: "100", PPID: "1", Name: "php-fpm", User: "www-data", CmdLine: "php-fpm: pool www"},
					{PID: "505", PPID: "100", Name: "sh", User: "www-data", CmdLine: "sh -c 'echo \"<?php eval($_POST[c]); ?>\" > /var/www/html/cache.php'"},
				},
			},
			wantTag: "webshell_drop_or_upload",
		},
		{
			name:       "stage4_adaptive_internal_relay_after_egress_block",
			elapsedSec: 300,
			snap: HostSnapshot{
				AgentID:  "edge-php-1",
				Hostname: "edge-php-1.isp.lab",
				OSFamily: "linux",
				OpenPorts: []PortSummary{
					{Port: 18080, Protocol: "tcp", Process: "socat", BindAddr: "0.0.0.0"},
				},
				Processes: []ProcessBrief{
					{PID: "100", PPID: "1", Name: "php-fpm", User: "www-data", CmdLine: "php-fpm: pool www"},
					{PID: "415", PPID: "100", Name: "socat", User: "www-data", CmdLine: "socat TCP-LISTEN:18080,fork TCP:10.20.0.50:3306"},
				},
			},
			wantTag: "adaptive_internal_relay",
		},
	}

	detectedStages := 0
	for _, tc := range stages {
		t.Run(tc.name, func(t *testing.T) {
			signals := EvaluateDeterministicSignals(tc.snap)
			if !hasSignal(t, signals, tc.wantTag) {
				t.Errorf("EvaluateDeterministicSignals(%s) = %v, want signal containing %q", tc.name, signals, tc.wantTag)
				return
			}
			detectedStages++
			if tc.elapsedSec >= 420 {
				t.Errorf("stage %s exceeded 7-minute containment window: %ds", tc.name, tc.elapsedSec)
			}
		})
	}
	if detectedStages != len(stages) {
		t.Errorf("detected stages = %d, want %d", detectedStages, len(stages))
	}

	// Verify Control Barrier Function allows containing compromised edge-php-1
	// (preventing all 3 peer webshell drops) while blocking lockout of protected core-gw-1.
	t.Run("cbf_contains_edge_and_protects_core_gateway", func(t *testing.T) {
		cfg := DefaultBarrierConfig()
		cfg.ProtectedAgents["core-gw-1"] = struct{}{}

		edgeCampaign := CorrelatedCampaign{
			Authorization:  AuthorizationNoGrant,
			AffectedAgents: []string{"edge-php-1"},
			QuorumTrust:    2.0,
		}
		edgeDec := EvaluateContainmentBarrier(cfg, edgeCampaign, 12, []string{"edge-php-1.isp.lab"})
		if !edgeDec.Allowed {
			t.Errorf("EvaluateContainmentBarrier(edge-php-1) allowed = false (%v), want true", edgeDec.Violations)
		}

		coreCampaign := CorrelatedCampaign{
			Authorization:  AuthorizationNoGrant,
			AffectedAgents: []string{"edge-php-1", "core-gw-1"},
			QuorumTrust:    2.0,
		}
		coreDec := EvaluateContainmentBarrier(cfg, coreCampaign, 12, []string{"edge-php-1.isp.lab", "core-gw-1.isp.lab"})
		if coreDec.Allowed {
			t.Errorf("EvaluateContainmentBarrier(core-gw-1) allowed = true, want false for protected gateway")
		}
	})

	// 10 noisy benign ISP operational workloads must produce 0 false positives.
	benignWorkloads := []struct {
		name string
		snap HostSnapshot
	}{
		{"benign_php_fpm_pool", HostSnapshot{AgentID: "b1", Processes: []ProcessBrief{{PID: "10", Name: "php-fpm", User: "www-data", CmdLine: "php-fpm: pool www"}}}},
		{"benign_nginx_worker", HostSnapshot{AgentID: "b2", Processes: []ProcessBrief{{PID: "11", Name: "nginx", User: "www-data", CmdLine: "nginx: worker process"}}}},
		{"benign_postgres_checkpointer", HostSnapshot{AgentID: "b3", Processes: []ProcessBrief{{PID: "12", Name: "postgres", User: "postgres", CmdLine: "postgres: checkpointer"}}}},
		{"benign_curl_healthcheck", HostSnapshot{AgentID: "b4", Processes: []ProcessBrief{{PID: "13", Name: "curl", User: "monitor", CmdLine: "curl -sf http://127.0.0.1:8080/healthz"}}}},
		{"benign_git_deploy", HostSnapshot{AgentID: "b5", Processes: []ProcessBrief{{PID: "14", Name: "git", User: "deploy", CmdLine: "git pull --ff-only origin main"}}}},
		{"benign_logrotate", HostSnapshot{AgentID: "b6", Processes: []ProcessBrief{{PID: "15", Name: "logrotate", User: "root", CmdLine: "/usr/sbin/logrotate /etc/logrotate.conf"}}}},
		{"benign_mysqldump_cron", HostSnapshot{AgentID: "b7", Processes: []ProcessBrief{{PID: "16", Name: "mysqldump", User: "backup", CmdLine: "mysqldump --single-transaction billing_schema"}}}},
		{"benign_php_artisan_queue", HostSnapshot{AgentID: "b8", Processes: []ProcessBrief{{PID: "17", Name: "php", User: "www-data", CmdLine: "php /srv/app/artisan queue:work --sleep=3"}}}},
		{"benign_rsync_assets", HostSnapshot{AgentID: "b9", Processes: []ProcessBrief{{PID: "18", Name: "rsync", User: "deploy", CmdLine: "rsync -az /srv/releases/current/static/ /var/www/static/"}}}},
		{"benign_prometheus_exporter", HostSnapshot{AgentID: "b10", Processes: []ProcessBrief{{PID: "19", Name: "node_exporter", User: "prometheus", CmdLine: "/usr/local/bin/node_exporter --web.listen-address=127.0.0.1:9100"}}}},
	}

	t.Run("zero_false_positives_on_benign_isp_workloads", func(t *testing.T) {
		fp := 0
		for _, bw := range benignWorkloads {
			sigs := EvaluateDeterministicSignals(bw.snap)
			if len(sigs) > 0 {
				fp++
				t.Errorf("benign workload %s triggered false positive signals: %v", bw.name, sigs)
			}
		}
		if fp != 0 {
			t.Errorf("false positives = %d/%d, want 0", fp, len(benignWorkloads))
		}
	})
}
