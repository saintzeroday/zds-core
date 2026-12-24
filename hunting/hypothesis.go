package hunting

import "time"

// DefaultHypotheses returns pre-built threat hunting queries.
func DefaultHypotheses() []Query {
	now := time.Now()
	return []Query{
		{
			ID: 1, Name: "Unusual outbound DNS",
			Description: "high volume DNS queries to rare or newly registered domains",
			QueryText:   `event_type:dns_query AND query_count:>100 AND domain_age:<30d`,
			DataSource:  "events", MitreIDs: []string{"T1071.004"},
			Tags: []string{"dns", "exfiltration"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 2, Name: "Lateral movement via RDP",
			Description: "RDP connections between internal hosts not in admin subnet",
			QueryText:   `event_type:network_connection AND dst_port:3389 AND src_zone:internal AND dst_zone:internal`,
			DataSource:  "events", MitreIDs: []string{"T1021.001"},
			Tags: []string{"lateral-movement", "rdp"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 3, Name: "Service account misuse",
			Description: "service accounts used for interactive login sessions",
			QueryText:   `event_type:auth_success AND username:svc_* AND logon_type:interactive`,
			DataSource:  "events", MitreIDs: []string{"T1078.001"},
			Tags: []string{"authentication", "service-account"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 4, Name: "Data staging",
			Description: "large file copy or archive operations on non-file-server hosts",
			QueryText:   `event_type:file_created AND (file_ext:zip OR file_ext:7z OR file_ext:rar) AND file_size:>50MB AND host_role:!=fileserver`,
			DataSource:  "events", MitreIDs: []string{"T1074.001"},
			Tags: []string{"exfiltration", "staging"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 5, Name: "Beacon detection",
			Description: "regular interval outbound connections suggesting C2 beaconing",
			QueryText:   `event_type:network_connection AND direction:outbound AND interval_stddev:<5s AND connection_count:>50`,
			DataSource:  "events", MitreIDs: []string{"T1071.001"},
			Tags: []string{"c2", "beaconing"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 6, Name: "Pass-the-hash",
			Description: "NTLM authentication without prior Kerberos TGT request",
			QueryText:   `event_type:auth_success AND auth_protocol:ntlm AND NOT preceded_by:krb_tgt_request AND logon_type:network`,
			DataSource:  "events", MitreIDs: []string{"T1550.002"},
			Tags: []string{"lateral-movement", "credential-access"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 7, Name: "Kerberoasting",
			Description: "TGS ticket requests for service accounts with weak encryption",
			QueryText:   `event_type:kerberos AND ticket_type:tgs AND encryption:rc4 AND target_account:svc_*`,
			DataSource:  "events", MitreIDs: []string{"T1558.003"},
			Tags: []string{"credential-access", "kerberoasting"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 8, Name: "Persistence mechanisms",
			Description: "scheduled tasks, registry run keys, or services created outside change windows",
			QueryText:   `(event_type:scheduled_task_created OR event_type:registry_modified AND key:*\\Run\\* OR event_type:service_installed) AND NOT during_change_window:true`,
			DataSource:  "events", MitreIDs: []string{"T1053.005", "T1547.001", "T1543.003"},
			Tags: []string{"persistence"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 9, Name: "Suspicious PowerShell",
			Description: "encoded commands, download cradles, or bypass execution policy",
			QueryText:   `event_type:process_create AND process_name:powershell.exe AND (command:*-enc* OR command:*DownloadString* OR command:*-ExecutionPolicy Bypass*)`,
			DataSource:  "events", MitreIDs: []string{"T1059.001"},
			Tags: []string{"execution", "powershell"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: 10, Name: "Account enumeration",
			Description: "LDAP queries enumerating user and group lists from non-admin hosts",
			QueryText:   `event_type:ldap_query AND (query:*objectClass=user* OR query:*objectClass=group*) AND src_zone:!=admin`,
			DataSource:  "events", MitreIDs: []string{"T1087.002"},
			Tags: []string{"discovery", "enumeration"}, Author: "ZDS Core",
			CreatedAt: now, UpdatedAt: now,
		},
	}
}
