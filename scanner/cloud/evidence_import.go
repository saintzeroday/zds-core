package cloud

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

// M365EvidenceExport is an offline snapshot from one tenant and collection run.
// Complete is an operator attestation of unfiltered, fully paginated collection;
// it is not a signature, and cannot establish that an export is current.
type M365EvidenceExport struct {
	SchemaVersion int                            `json:"schema_version"`
	TenantID      string                         `json:"tenant_id"`
	CollectedAt   string                         `json:"collected_at"`
	Datasets      map[string]M365EvidenceDataset `json:"datasets"`
}

type M365EvidenceDataset struct {
	Source   string          `json:"source"`
	Complete bool            `json:"complete"`
	Data     json.RawMessage `json:"data"`
}

// ImportM365Evidence normalizes bounded raw management exports. Missing,
// incomplete or unsupported datasets retain not_assessed checks. Nothing in
// this path authenticates, executes PowerShell, or accesses a tenant.
func ImportM365Evidence(input io.Reader) (*M365Config, error) {
	return importM365Evidence(input, maxGraphCollectionBytes)
}

func importM365Evidence(input io.Reader, maxBytes int64) (*M365Config, error) {
	if maxBytes <= 0 || maxBytes > maxGraphCollectionBytes {
		return nil, fmt.Errorf("invalid m365 evidence byte budget")
	}
	data, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read m365 evidence: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("m365 evidence exceeds byte budget")
	}
	var snapshot M365EvidenceExport
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&snapshot) != nil {
		return nil, fmt.Errorf("invalid m365 evidence envelope")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("trailing m365 evidence data")
	}
	if snapshot.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported m365 evidence schema version")
	}
	if _, err := uuid.Parse(snapshot.TenantID); err != nil {
		return nil, fmt.Errorf("invalid m365 evidence tenant id")
	}
	if _, err := time.Parse(time.RFC3339, snapshot.CollectedAt); err != nil {
		return nil, fmt.Errorf("invalid m365 evidence collection timestamp")
	}
	if len(snapshot.Datasets) == 0 {
		return nil, fmt.Errorf("m365 evidence has no datasets")
	}
	sources := map[string]string{
		"users": "graph-v1.0", "conditional_access": "graph-v1.0", "directory_role_assignments": "graph-v1.0", "role_group_members": "graph-v1.0", "registration_details": "graph-v1.0", "security_defaults": "graph-v1.0", "sharepoint_settings": "graph-v1.0",
		"per_user_mfa":     "graph-beta-snapshot",
		"accepted_domains": "exchange-online-powershell", "dkim": "exchange-online-powershell", "transport_rules": "exchange-online-powershell", "anti_phish_policies": "exchange-online-powershell", "anti_phish_rules": "exchange-online-powershell", "safe_attachment_policies": "exchange-online-powershell", "safe_attachment_rules": "exchange-online-powershell", "audit_log": "exchange-online-powershell",
		"teams_federation": "microsoftteams-powershell", "teams_client": "microsoftteams-powershell",
	}
	for name, dataset := range snapshot.Datasets {
		expected, ok := sources[name]
		if !ok {
			return nil, fmt.Errorf("unsupported m365 evidence dataset")
		}
		if dataset.Source != expected {
			return nil, fmt.Errorf("m365 evidence dataset %s has incorrect source", name)
		}
	}
	config := &M365Config{TenantID: snapshot.TenantID, EvidenceCollectedAt: snapshot.CollectedAt, Collected: make(map[string]bool)}
	apply := func(name string, normalize func() error) {
		if err := normalize(); err != nil {
			config.CollectionErrors = append(config.CollectionErrors, fmt.Sprintf("%s: %v", name, err))
			return
		}
		config.Collected[name] = true
	}
	apply("users", func() error {
		var rows []graphUser
		if err := evidenceRows(snapshot, "users", &rows); err != nil {
			return err
		}
		users, err := normalizeUsers(rows)
		if err == nil {
			config.Users = users
		}
		return err
	})
	apply("conditional_access", func() error {
		var rows []json.RawMessage
		if err := evidenceRows(snapshot, "conditional_access", &rows); err != nil {
			return err
		}
		policies, err := normalizeConditionalAccess(rows)
		if err == nil {
			config.ConditionalAccessPolicies = policies
		}
		return err
	})
	apply("security_defaults", func() error {
		var row struct {
			IsEnabled *bool `json:"isEnabled"`
		}
		if err := evidenceObject(snapshot, "security_defaults", &row); err != nil {
			return err
		}
		if row.IsEnabled == nil {
			return fmt.Errorf("missing security defaults state")
		}
		config.SecurityDefaults.IsEnabled = *row.IsEnabled
		return nil
	})
	apply("sharepoint", func() error {
		var row struct {
			SharingCapability string `json:"sharingCapability"`
		}
		if err := evidenceObject(snapshot, "sharepoint_settings", &row); err != nil {
			return err
		}
		p := SharingPolicy{SiteURL: "tenant-wide"}
		switch row.SharingCapability {
		case "disabled":
		case "externalUserSharingOnly", "existingExternalUserSharingOnly":
			p.ExternalSharingEnabled = true
		case "externalUserAndGuestSharing":
			p.ExternalSharingEnabled = true
			p.AnonymousLinksAllowed = true
		default:
			return fmt.Errorf("unsupported sharepoint sharing capability")
		}
		config.SharingPolicies = []SharingPolicy{p}
		return nil
	})
	apply("directory_roles", func() error {
		if !config.Collected["users"] {
			return fmt.Errorf("complete user inventory required")
		}
		var rows []graphRoleAssignment
		if err := evidenceRows(snapshot, "directory_role_assignments", &rows); err != nil {
			return err
		}
		groups := make(map[string][]graphPrincipal)
		for _, row := range rows {
			if row.Principal.Type == "#microsoft.graph.group" {
				if err := evidenceObject(snapshot, "role_group_members", &groups); err != nil {
					return err
				}
				break
			}
		}
		if len(groups) > 1000 {
			return fmt.Errorf("role group evidence exceeds budget")
		}
		for _, members := range groups {
			if len(members) > maxGraphRecords {
				return fmt.Errorf("role group members exceed budget")
			}
		}
		users, err := normalizeDirectoryRoles(config.Users, rows, groups)
		if err == nil {
			config.Users = users
		}
		return err
	})
	apply("sspr", func() error {
		var rows []graphRegistration
		if err := evidenceRows(snapshot, "registration_details", &rows); err != nil {
			return err
		}
		return normalizeRegistration(config, rows)
	})
	if _, ok := snapshot.Datasets["per_user_mfa"]; ok {
		apply("per_user_mfa", func() error { return importPerUserMFA(snapshot, config) })
	}
	deriveAdminMFA(config)
	apply("dkim", func() error { return importDKIM(snapshot, config) })
	apply("transport_rules", func() error { return importTransport(snapshot, config) })
	apply("mail_flow", func() error { return importForwarding(snapshot, config) })
	apply("anti_phish", func() error { return importAntiPhish(snapshot, config) })
	apply("safe_attachments", func() error { return importSafeAttachments(snapshot, config) })
	apply("audit_log", func() error {
		var row struct {
			Enabled *bool `json:"UnifiedAuditLogIngestionEnabled"`
		}
		if err := evidenceObject(snapshot, "audit_log", &row); err != nil {
			return err
		}
		if row.Enabled == nil {
			return fmt.Errorf("missing unified audit ingestion state")
		}
		config.AuditLogEnabled = *row.Enabled
		return nil
	})
	apply("teams", func() error { return importTeams(snapshot, config) })
	return config, nil
}

func evidenceData(snapshot M365EvidenceExport, name string) ([]byte, error) {
	dataset, ok := snapshot.Datasets[name]
	if !ok || !dataset.Complete {
		return nil, fmt.Errorf("complete %s export required", name)
	}
	data := bytes.TrimSpace(dataset.Data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil, fmt.Errorf("missing %s export data", name)
	}
	return data, nil
}

func evidenceRows[T any](snapshot M365EvidenceExport, name string, out *[]T) error {
	data, err := evidenceData(snapshot, name)
	if err != nil {
		return err
	}
	if data[0] != '[' || json.Unmarshal(data, out) != nil {
		return fmt.Errorf("invalid %s export array", name)
	}
	if len(*out) > maxGraphRecords {
		return fmt.Errorf("%s export exceeds record budget", name)
	}
	return nil
}

func evidenceObject(snapshot M365EvidenceExport, name string, out any) error {
	data, err := evidenceData(snapshot, name)
	if err != nil {
		return err
	}
	if data[0] != '{' || json.Unmarshal(data, out) != nil {
		return fmt.Errorf("invalid %s export object", name)
	}
	return nil
}

func importPerUserMFA(snapshot M365EvidenceExport, config *M365Config) error {
	if !config.Collected["users"] || !config.Collected["directory_roles"] {
		return fmt.Errorf("complete user and active role inventory required")
	}
	var rows map[string]struct {
		State string `json:"perUserMfaState"`
	}
	if err := evidenceObject(snapshot, "per_user_mfa", &rows); err != nil {
		return err
	}
	users := append([]M365User(nil), config.Users...)
	for i := range users {
		if !users[i].IsGlobalAdmin || !users[i].AccountEnabled {
			continue
		}
		row, ok := rows[users[i].ID]
		if !ok {
			return fmt.Errorf("per-user mfa evidence omits active administrator")
		}
		if !stringIn(row.State, []string{"disabled", "enabled", "enforced"}) {
			return fmt.Errorf("unsupported per-user mfa state")
		}
		users[i].PerUserMFAState = row.State
	}
	config.Users = users
	return nil
}

func exportDomain(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || strings.ContainsAny(s, " /@:*\\") || !strings.Contains(s, ".") {
		return "", fmt.Errorf("invalid exported domain")
	}
	return s, nil
}
