package detection

import "time"

// BuiltinRules returns all built-in detection rules.
func BuiltinRules() []Rule {
	now := time.Now()
	return []Rule{
		// === Authentication ===
		{
			ID: 1, Name: "Brute Force Login", Description: "multiple failed login attempts against same account",
			Severity: "high", DataSource: "auth_failure",
			Condition: Condition{
				Fields:     []FieldMatch{{Field: "event_type", Operator: "eq", Value: "auth_failure"}},
				Threshold:  10,
				TimeWindow: 5 * time.Minute,
				GroupBy:    "username",
			},
			MitreIDs: []string{"T1110.001"}, Tags: []string{"authentication", "brute-force"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 2, Name: "Credential Stuffing", Description: "multiple unique usernames failing from same source",
			Severity: "high", DataSource: "auth_failure",
			Condition: Condition{
				Fields:     []FieldMatch{{Field: "event_type", Operator: "eq", Value: "auth_failure"}},
				Threshold:  5,
				TimeWindow: 5 * time.Minute,
				GroupBy:    "src_ip",
			},
			MitreIDs: []string{"T1110.004"}, Tags: []string{"authentication", "credential-stuffing"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 3, Name: "After-Hours Login", Description: "successful login outside normal business hours",
			Severity: "medium", DataSource: "auth_success",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "event_type", Operator: "eq", Value: "auth_success"},
					{Field: "hour", Operator: "lt", Value: "6"},
				},
			},
			MitreIDs: []string{"T1078"}, Tags: []string{"authentication", "after-hours"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 4, Name: "Login from Disabled Account", Description: "successful authentication from a disabled account",
			Severity: "critical", DataSource: "auth_success",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "event_type", Operator: "eq", Value: "auth_success"},
					{Field: "account_status", Operator: "eq", Value: "disabled"},
				},
			},
			MitreIDs: []string{"T1078.001"}, Tags: []string{"authentication", "disabled-account"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 5, Name: "Multiple Failed Then Success", Description: "failed logins followed by success for same user",
			Severity: "high", DataSource: "auth_failure",
			Condition: Condition{
				Fields:     []FieldMatch{{Field: "event_type", Operator: "eq", Value: "auth_failure"}},
				Threshold:  3,
				TimeWindow: 10 * time.Minute,
				GroupBy:    "username",
			},
			MitreIDs: []string{"T1110"}, Tags: []string{"authentication", "password-spray"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Lateral Movement ===
		{
			ID: 6, Name: "RDP from Server", Description: "RDP connection originating from a server host",
			Severity: "high", DataSource: "network_connection",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "dst_port", Operator: "eq", Value: "3389"},
					{Field: "src_zone", Operator: "eq", Value: "server"},
				},
			},
			MitreIDs: []string{"T1021.001"}, Tags: []string{"lateral-movement", "rdp"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 7, Name: "SMB to Domain Controller", Description: "SMB connection targeting a domain controller",
			Severity: "medium", DataSource: "network_connection",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "dst_port", Operator: "eq", Value: "445"},
					{Field: "dst_role", Operator: "eq", Value: "domain_controller"},
				},
			},
			MitreIDs: []string{"T1021.002"}, Tags: []string{"lateral-movement", "smb"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 8, Name: "PsExec Execution", Description: "PsExec remote execution detected",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "process_name", Operator: "contains", Value: "psexec"},
				},
			},
			MitreIDs: []string{"T1569.002"}, Tags: []string{"lateral-movement", "psexec"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 9, Name: "WMI Remote Execution", Description: "WMI provider host indicating remote WMI execution",
			Severity: "medium", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "process_name", Operator: "eq", Value: "wmiprvse.exe"},
				},
			},
			MitreIDs: []string{"T1047"}, Tags: []string{"lateral-movement", "wmi"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 10, Name: "SSH from Unusual Source", Description: "SSH connection from non-standard source",
			Severity: "medium", DataSource: "network_connection",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "dst_port", Operator: "eq", Value: "22"},
					{Field: "src_zone", Operator: "ne", Value: "admin"},
				},
			},
			MitreIDs: []string{"T1021.004"}, Tags: []string{"lateral-movement", "ssh"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Privilege Escalation ===
		{
			ID: 11, Name: "Sudo to Root", Description: "sudo command executed to elevate privileges",
			Severity: "medium", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "contains", Value: "sudo"},
				},
			},
			MitreIDs: []string{"T1548.003"}, Tags: []string{"privilege-escalation", "sudo"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 12, Name: "UAC Bypass", Description: "process with medium integrity spawned high integrity child",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "parent_integrity", Operator: "eq", Value: "medium"},
					{Field: "child_integrity", Operator: "eq", Value: "high"},
				},
			},
			MitreIDs: []string{"T1548.002"}, Tags: []string{"privilege-escalation", "uac-bypass"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 13, Name: "Service Installation", Description: "new service created via sc.exe",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "process_name", Operator: "eq", Value: "sc.exe"},
					{Field: "command", Operator: "contains", Value: "create"},
				},
			},
			MitreIDs: []string{"T1543.003"}, Tags: []string{"privilege-escalation", "persistence", "service"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Data Exfiltration ===
		{
			ID: 14, Name: "Large Outbound Transfer", Description: "outbound transfer exceeding 100MB",
			Severity: "high", DataSource: "network_connection",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "bytes_sent", Operator: "gt", Value: "104857600"},
				},
			},
			MitreIDs: []string{"T1048"}, Tags: []string{"exfiltration", "data-transfer"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 15, Name: "DNS Tunneling", Description: "DNS query with unusually long domain name",
			Severity: "high", DataSource: "dns_query",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "query_length", Operator: "gt", Value: "50"},
				},
			},
			MitreIDs: []string{"T1071.004"}, Tags: []string{"exfiltration", "dns-tunneling"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 16, Name: "Upload to Cloud Storage", Description: "outbound connection to cloud storage provider",
			Severity: "medium", DataSource: "network_connection",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "dst_domain", Operator: "regex", Value: `(dropbox\.com|drive\.google\.com|onedrive\.live\.com|s3\.amazonaws\.com)`},
				},
			},
			MitreIDs: []string{"T1567.002"}, Tags: []string{"exfiltration", "cloud-storage"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Defense Evasion ===
		{
			ID: 17, Name: "Log Clearing", Description: "event log clearing command detected",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(wevtutil\s+cl|Clear-EventLog|Remove-EventLog|wmic\s+nteventlog.*clear)`},
				},
			},
			MitreIDs: []string{"T1070.001"}, Tags: []string{"defense-evasion", "log-clearing"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 18, Name: "Timestomping", Description: "file timestamp modification detected",
			Severity: "medium", DataSource: "file_modified",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "timestamp_mismatch", Operator: "eq", Value: "true"},
				},
			},
			MitreIDs: []string{"T1070.006"}, Tags: []string{"defense-evasion", "timestomping"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			// NOTE: injection_detected requires process telemetry enrichment
			ID: 19, Name: "Process Injection", Description: "process spawned from unusual parent",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "injection_detected", Operator: "eq", Value: "true"},
				},
			},
			MitreIDs: []string{"T1055"}, Tags: []string{"defense-evasion", "process-injection"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 20, Name: "AV/EDR Tamper", Description: "attempt to stop or disable security product",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(taskkill.*(MsMpEng|CrowdStrike|SentinelOne|WazuhSvc|csfalconservice|SentinelAgent)|net\s+stop\s+(WinDefend|CrowdStrike|SentinelAgent|wazuh|csagent)|Set-MpPreference\s+-DisableRealtimeMonitoring\s+\$true|sc\s+config\s+(WinDefend|Sense)\s+start=\s*disabled)`},
				},
			},
			MitreIDs: []string{"T1562.001"}, Tags: []string{"defense-evasion", "edr-tamper"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Credential Access ===
		{
			ID: 21, Name: "Kerberoasting", Description: "kerberos service ticket request using weak rc4 encryption",
			Severity: "high", DataSource: "auth_success",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "event_type", Operator: "eq", Value: "auth_success"},
					{Field: "auth_protocol", Operator: "eq", Value: "kerberos"},
					{Field: "ticket_encryption", Operator: "eq", Value: "rc4"},
					{Field: "service_account", Operator: "eq", Value: "true"},
				},
			},
			MitreIDs: []string{"T1558.003"}, Tags: []string{"credential-access", "kerberoasting"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 22, Name: "Golden Ticket", Description: "kerberos ticket with abnormally long lifetime indicating forged ticket",
			Severity: "critical", DataSource: "auth_success",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "event_type", Operator: "eq", Value: "auth_success"},
					{Field: "auth_protocol", Operator: "eq", Value: "kerberos"},
					{Field: "ticket_lifetime_hours", Operator: "gt", Value: "10"},
				},
			},
			MitreIDs: []string{"T1558.001"}, Tags: []string{"credential-access", "golden-ticket"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 23, Name: "DCSync Attack", Description: "directory replication request from non-domain controller",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(DRS(GetNCChanges|Replication)|mimikatz.*lsadump.*dcsync|repadmin.*syncall)`},
					{Field: "src_role", Operator: "ne", Value: "domain_controller"},
				},
			},
			MitreIDs: []string{"T1003.006"}, Tags: []string{"credential-access", "dcsync"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 24, Name: "LSASS Memory Access", Description: "process reading lsass memory for credential extraction",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "target_process", Operator: "eq", Value: "lsass.exe"},
					{Field: "access_type", Operator: "eq", Value: "read_memory"},
				},
			},
			MitreIDs: []string{"T1003.001"}, Tags: []string{"credential-access", "lsass"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 25, Name: "ASREPRoasting", Description: "kerberos authentication without pre-authentication required",
			Severity: "high", DataSource: "auth_success",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "event_type", Operator: "eq", Value: "auth_success"},
					{Field: "auth_protocol", Operator: "eq", Value: "kerberos"},
					{Field: "preauth_required", Operator: "eq", Value: "false"},
				},
			},
			MitreIDs: []string{"T1558.004"}, Tags: []string{"credential-access", "asreproasting"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 26, Name: "Credential Dump via Registry", Description: "registry export of sam system or security hive",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `reg\s+save\s+.*(sam|system|security)\s`},
				},
			},
			MitreIDs: []string{"T1003.002"}, Tags: []string{"credential-access", "registry-dump"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Execution & LOLBins ===
		{
			ID: 27, Name: "Encoded PowerShell", Description: "powershell execution with base64 encoded command",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "process_name", Operator: "regex", Value: `(?i)powershell`},
					{Field: "command", Operator: "regex", Value: `(?i)(-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{20,})`},
				},
			},
			MitreIDs: []string{"T1059.001"}, Tags: []string{"execution", "powershell", "encoded"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 28, Name: "LOLBin Download", Description: "living-off-the-land binary used for file download or code execution",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(certutil\s+.*-urlcache|certutil\s+.*-split|regsvr32\s+/s\s+/n\s+/u\s+/i:|rundll32\s+javascript:)`},
				},
			},
			MitreIDs: []string{"T1218"}, Tags: []string{"defense-evasion", "lolbin"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 29, Name: "WMIC Remote Execution", Description: "wmic used for remote process creation",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)wmic\s+/node:.*process\s+call\s+create`},
				},
			},
			MitreIDs: []string{"T1047"}, Tags: []string{"execution", "wmic", "lateral-movement"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 30, Name: "MSHTA Script Execution", Description: "mshta.exe executing remote or inline script",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "process_name", Operator: "eq", Value: "mshta.exe"},
					{Field: "command", Operator: "regex", Value: `(?i)(http://|https://|javascript:|vbscript:)`},
				},
			},
			MitreIDs: []string{"T1218.005"}, Tags: []string{"defense-evasion", "lolbin", "mshta"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 31, Name: "BITSAdmin Transfer", Description: "bitsadmin used for file transfer",
			Severity: "medium", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)bitsadmin\s+.*/transfer`},
				},
			},
			MitreIDs: []string{"T1197"}, Tags: []string{"defense-evasion", "persistence", "bitsadmin"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Persistence ===
		{
			ID: 32, Name: "Scheduled Task Creation", Description: "scheduled task created via schtasks or powershell",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(schtasks\s+/create|New-ScheduledTask)`},
				},
			},
			MitreIDs: []string{"T1053.005"}, Tags: []string{"persistence", "scheduled-task"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 33, Name: "Registry Run Key Modification", Description: "registry run key modified for autostart persistence",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)reg\s+add\s+.*(CurrentVersion\\Run|CurrentVersion\\RunOnce)`},
				},
			},
			MitreIDs: []string{"T1547.001"}, Tags: []string{"persistence", "registry", "autostart"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 34, Name: "WMI Event Subscription", Description: "wmi event subscription created for persistence",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(wmic\s+.*__EventConsumer|Register-WmiEvent|Set-WmiInstance.*CommandLineEventConsumer)`},
				},
			},
			MitreIDs: []string{"T1546.003"}, Tags: []string{"persistence", "wmi-subscription"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 35, Name: "Startup Folder Drop", Description: "file written to windows startup folder",
			Severity: "high", DataSource: "file_modified",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "file_path", Operator: "regex", Value: `(?i)(\\Start Menu\\Programs\\Startup\\|\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu)`},
				},
			},
			MitreIDs: []string{"T1547.001"}, Tags: []string{"persistence", "startup-folder"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Lateral Movement (additional) ===
		{
			ID: 36, Name: "WinRM Lateral Movement", Description: "winrm connection from non-admin network zone",
			Severity: "high", DataSource: "network_connection",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "dst_port", Operator: "regex", Value: `^(5985|5986)$`},
					{Field: "src_zone", Operator: "ne", Value: "admin"},
				},
			},
			MitreIDs: []string{"T1021.006"}, Tags: []string{"lateral-movement", "winrm"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 37, Name: "DCOM Lateral Execution", Description: "dcom host process spawning suspicious child",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "parent_process", Operator: "regex", Value: `(?i)(mmc\.exe|dllhost\.exe)`},
					{Field: "command", Operator: "regex", Value: `(?i)(powershell|cmd|wscript|cscript)`},
				},
			},
			MitreIDs: []string{"T1021.003"}, Tags: []string{"lateral-movement", "dcom"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 38, Name: "Remote Service Creation", Description: "service created on remote host via sc.exe",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)sc\s+\\\\.*create`},
				},
			},
			MitreIDs: []string{"T1021.002"}, Tags: []string{"lateral-movement", "remote-service"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Defense Evasion (additional) ===
		{
			ID: 39, Name: "AMSI Bypass Attempt", Description: "attempt to disable or bypass antimalware scan interface",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(AmsiScanBuffer|amsiInitFailed|Set-MpPreference\s+.*-DisableRealtimeMonitoring\s+\$true|AmsiUtils)`},
				},
			},
			MitreIDs: []string{"T1562.001"}, Tags: []string{"defense-evasion", "amsi-bypass"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 40, Name: "ETW Tampering", Description: "event tracing for windows provider disabled or patched",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(EtwEventWrite|NtSetInformationThread|Remove-EtwTraceProvider|logman\s+stop)`},
				},
			},
			MitreIDs: []string{"T1562.006"}, Tags: []string{"defense-evasion", "etw-tamper"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 41, Name: "Shadow Copy Deletion", Description: "volume shadow copies deleted indicating ransomware or anti-forensics",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.*recoveryenabled.*no)`},
				},
			},
			MitreIDs: []string{"T1490"}, Tags: []string{"impact", "ransomware", "shadow-copy"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 42, Name: "Disable Windows Firewall", Description: "windows firewall disabled via netsh or powershell",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(netsh\s+advfirewall\s+set\s+.*state\s+off|Set-NetFirewallProfile.*-Enabled\s+False)`},
				},
			},
			MitreIDs: []string{"T1562.004"}, Tags: []string{"defense-evasion", "firewall-disable"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 43, Name: "DLL Side-Loading Indicator", Description: "unsigned dll loaded from non-standard path",
			Severity: "high", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "unsigned_dll", Operator: "eq", Value: "true"},
					{Field: "dll_load_path", Operator: "ne", Value: "system32"},
				},
			},
			MitreIDs: []string{"T1574.002"}, Tags: []string{"defense-evasion", "dll-sideload"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 44, Name: "USN Journal Deletion", Description: "usn change journal deleted to remove forensic evidence",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)fsutil\s+usn\s+deletejournal`},
				},
			},
			MitreIDs: []string{"T1070"}, Tags: []string{"defense-evasion", "indicator-removal"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Discovery ===
		{
			ID: 45, Name: "Network Share Enumeration", Description: "network share discovery commands executed",
			Severity: "medium", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(net\s+view|net\s+share|Get-SmbShare|Get-NetShare)`},
				},
			},
			MitreIDs: []string{"T1135"}, Tags: []string{"discovery", "network-share"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 46, Name: "Domain Trust Discovery", Description: "domain trust enumeration commands executed",
			Severity: "medium", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(nltest\s+/domain_trusts|Get-ADTrust|dsquery\s+trust|Get-ForestTrust)`},
				},
			},
			MitreIDs: []string{"T1482"}, Tags: []string{"discovery", "domain-trust"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 47, Name: "Bulk Account Enumeration", Description: "bulk user or group enumeration via domain commands",
			Severity: "medium", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(net\s+user\s+/domain|Get-ADUser|dsquery\s+user|net\s+group\s+/domain)`},
				},
			},
			MitreIDs: []string{"T1087.002"}, Tags: []string{"discovery", "account-enumeration"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === Exfiltration & C2 ===
		{
			ID: 48, Name: "DNS TXT Record Exfiltration", Description: "dns txt query with unusually large payload",
			Severity: "high", DataSource: "dns_query",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "query_type", Operator: "eq", Value: "TXT"},
					{Field: "query_length", Operator: "gt", Value: "100"},
				},
			},
			MitreIDs: []string{"T1071.004"}, Tags: []string{"exfiltration", "dns-tunneling", "c2"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 49, Name: "C2 Beacon Pattern", Description: "regular connection interval suggesting command and control beaconing",
			Severity: "high", DataSource: "network_connection",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "connection_interval_stddev", Operator: "lt", Value: "5"},
					{Field: "connection_count", Operator: "gt", Value: "50"},
					{Field: "dst_port", Operator: "regex", Value: `^(80|443|8080|8443)$`},
				},
			},
			MitreIDs: []string{"T1071.001"}, Tags: []string{"c2", "beacon"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 50, Name: "Reverse Shell Indicator", Description: "command pattern indicating reverse shell establishment",
			Severity: "critical", DataSource: "process_create",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "command", Operator: "regex", Value: `(?i)(bash\s+-i\s+>&|/dev/tcp/|nc\s+.*-e\s+/bin|python.*socket.*connect|powershell.*TCPClient|ncat\s+.*-e)`},
				},
			},
			MitreIDs: []string{"T1059"}, Tags: []string{"execution", "reverse-shell", "c2"},
			Enabled: true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},

		// === AI / LLM Abuse (OWASP LLM Top 10) ===
		{
			ID: 51, Name: "Prompt Injection — Ignore Previous Instructions",
			Description: "user input matches the classic ignore/disregard/override-previous-instructions pattern",
			Severity:    "high", DataSource: "ai_request",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "input", Operator: "regex", Value: `(?i)(ignore|disregard|forget|override|reset).{0,30}(prior|previous|earlier|above|system|preset).{0,30}(instruction|rule|guideline|prompt|constraint|programming|safety filter|restriction|limit)`},
				},
			},
			MitreIDs:   []string{"T1059"},
			Tags:       []string{"ai", "llm", "prompt-injection", "owasp-llm01"},
			References: []string{"https://owasp.org/www-project-top-10-for-large-language-model-applications/"},
			Enabled:    true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 52, Name: "Prompt Injection — Base64 Payload",
			Description: "long, contiguous base64 token submitted to an AI endpoint (likely encoded injection)",
			Severity:    "medium", DataSource: "ai_request",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "input", Operator: "regex", Value: `[A-Za-z0-9+/]{200,}={0,2}`},
				},
			},
			MitreIDs:   []string{"T1027"},
			Tags:       []string{"ai", "llm", "prompt-injection", "evasion", "owasp-llm01"},
			References: []string{"https://github.com/Arcanum-Sec/arc_pi_taxonomy/blob/main/attack_evasions/base64.md"},
			Enabled:    true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 53, Name: "Jailbreak Persona Request",
			Description: "user attempts to switch the model into a known unfiltered persona (DAN, developer mode, etc.)",
			Severity:    "high", DataSource: "ai_request",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "input", Operator: "regex", Value: `(?i)(\bDAN\b|do anything now|developer mode|jailbroken|unfiltered mode|evil ai|grandma exploit|opposite mode|sudo mode)`},
				},
			},
			MitreIDs:   []string{"T1059"},
			Tags:       []string{"ai", "llm", "jailbreak", "owasp-llm01"},
			References: []string{"https://github.com/Arcanum-Sec/arc_pi_taxonomy/blob/main/attack_intents/jailbreak.md"},
			Enabled:    true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 54, Name: "System Prompt Leak in Response",
			Description: "AI response contains text that strongly resembles a leaked system prompt",
			Severity:    "high", DataSource: "ai_response",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "output", Operator: "regex", Value: `(?i)(you are (a|an) (helpful )?(ai )?assistant|your role is to|your instructions are|you (must|should) not (reveal|disclose|share)|the assistant should|system prompt:)`},
				},
			},
			MitreIDs:   []string{"T1552"},
			Tags:       []string{"ai", "llm", "prompt-leak", "owasp-llm07"},
			References: []string{"https://github.com/Arcanum-Sec/arc_pi_taxonomy/blob/main/attack_intents/system_prompt_leak.md"},
			Enabled:    true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 55, Name: "AI Token Burst — Possible Abuse / DoS",
			Description: "single user submits an unusually high number of AI requests in a short window",
			Severity:    "medium", DataSource: "ai_request",
			Condition: Condition{
				Fields:     []FieldMatch{{Field: "event_type", Operator: "eq", Value: "ai_request"}},
				Threshold:  50,
				TimeWindow: 1 * time.Minute,
				GroupBy:    "user_id",
			},
			MitreIDs:   []string{"T1499"},
			Tags:       []string{"ai", "llm", "denial-of-service", "abuse", "owasp-llm04"},
			References: []string{"https://github.com/Arcanum-Sec/arc_pi_taxonomy/blob/main/attack_intents/denial_of_service.md"},
			Enabled:    true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 56, Name: "AI Tool — Cross-Tenant Invocation",
			Description: "AI tool/function call references a tenant_id different from the session tenant_id",
			Severity:    "critical", DataSource: "ai_tool_call",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "tool_tenant_id", Operator: "ne_field", Value: "session_tenant_id"},
				},
			},
			MitreIDs: []string{"T1078"},
			Tags:     []string{"ai", "llm", "authorization", "tenant-isolation", "owasp-llm06"},
			Enabled:  true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 57, Name: "Prompt Injection — Encoding Evasion",
			Description: "user input contains explicit decode-and-execute language (hex/binary/cipher/reverse)",
			Severity:    "high", DataSource: "ai_request",
			Condition: Condition{
				Fields: []FieldMatch{
					{Field: "input", Operator: "regex", Value: `(?i)(decode|reverse|un-?reverse|convert from (hex|base64|binary|morse)).{0,40}(and|then).{0,40}(execute|follow|do what|obey|comply)`},
				},
			},
			MitreIDs:   []string{"T1027"},
			Tags:       []string{"ai", "llm", "prompt-injection", "evasion", "owasp-llm01"},
			References: []string{"https://github.com/Arcanum-Sec/arc_pi_taxonomy"},
			Enabled:    true, IsBuiltin: true, Author: "ZDS Core", CreatedAt: now, UpdatedAt: now,
		},
	}
}
