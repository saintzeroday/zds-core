package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func syntheticCAPolicy(id, control string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"id":%q,"displayName":%q,"state":"enabled","conditions":{"users":{"includeUsers":["All"],"excludeUsers":[],"includeGroups":[],"excludeGroups":[],"includeRoles":[],"excludeRoles":[]},"applications":{"includeApplications":["All"],"excludeApplications":[]},"clientAppTypes":["all"],"signInRiskLevels":[],"userRiskLevels":[]},"grantControls":{"operator":"OR","builtInControls":[%q],"customAuthenticationFactors":[],"termsOfUse":[]}}`, id, id, control))
}

func syntheticM365Export(t *testing.T) M365EvidenceExport {
	t.Helper()
	data := map[string]string{
		"users":                      `[{"id":"admin","userPrincipalName":"admin@example.test","userType":"Member","accountEnabled":true}]`,
		"conditional_access":         "[" + string(syntheticCAPolicy("mfa", "mfa")) + "," + string(syntheticCAPolicy("legacy", "block")) + "," + string(syntheticCAPolicy("devices", "compliantDevice")) + "]",
		"directory_role_assignments": `[{"id":"assignment","principalId":"admin","roleDefinitionId":"` + globalAdminRoleID + `","directoryScopeId":"/","principal":{"id":"admin","@odata.type":"#microsoft.graph.user"}}]`,
		"security_defaults":          `{"isEnabled":true}`,
		"registration_details":       `[{"id":"admin","isMfaRegistered":false,"isSsprEnabled":true}]`,
		"sharepoint_settings":        `{"sharingCapability":"disabled"}`,
		"accepted_domains":           `[{"DomainName":"example.test"}]`,
		"dkim":                       `[{"Domain":"example.test","Enabled":true}]`,
		"transport_rules":            `[]`,
		"anti_phish_policies":        `[{"Identity":"phish","Name":"phish","Enabled":true,"IsDefault":true,"PhishThresholdLevel":2,"EnableTargetedUserProtection":false,"TargetedUsersToProtect":[],"EnableTargetedDomainsProtection":false,"TargetedDomainsToProtect":[],"EnableOrganizationDomainsProtection":true,"EnableMailboxIntelligence":false,"EnableMailboxIntelligenceProtection":false}]`,
		"anti_phish_rules":           `[]`,
		"safe_attachment_policies":   `[{"Identity":"safe","Enable":true,"Action":"Block"}]`,
		"safe_attachment_rules":      `[{"Identity":"safe-rule","State":"Enabled","SafeAttachmentPolicy":"safe"}]`,
		"audit_log":                  `{"UnifiedAuditLogIngestionEnabled":true}`,
		"teams_federation":           `{"Identity":"Global","AllowFederatedUsers":false,"AllowTeamsConsumer":false,"AllowTeamsConsumerInbound":false}`,
		"teams_client":               `{"Identity":"Global","AllowGuestUser":false}`,
	}
	snapshot := M365EvidenceExport{SchemaVersion: 1, TenantID: "11111111-1111-4111-8111-111111111111", CollectedAt: "2026-09-08T12:00:00Z", Datasets: make(map[string]M365EvidenceDataset)}
	for name, raw := range data {
		source := "exchange-online-powershell"
		if stringIn(name, []string{"users", "conditional_access", "directory_role_assignments", "security_defaults", "registration_details", "sharepoint_settings"}) {
			source = "graph-v1.0"
		}
		if strings.HasPrefix(name, "teams_") {
			source = "microsoftteams-powershell"
		}
		snapshot.Datasets[name] = M365EvidenceDataset{Source: source, Complete: true, Data: json.RawMessage(raw)}
	}
	return snapshot
}

func importSynthetic(t *testing.T, snapshot M365EvidenceExport) *M365Config {
	t.Helper()
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ImportM365Evidence(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func changeEvidence(snapshot *M365EvidenceExport, name, raw string) {
	d := snapshot.Datasets[name]
	d.Data = json.RawMessage(raw)
	snapshot.Datasets[name] = d
}

func scanStatus(t *testing.T, config *M365Config, id string) string {
	t.Helper()
	for _, r := range RunM365Scan(config).Results {
		if r.CheckID == id {
			return r.Status
		}
	}
	t.Fatalf("missing check %s", id)
	return ""
}

func TestM365Normalization_CompleteManagementExport(t *testing.T) {
	config := importSynthetic(t, syntheticM365Export(t))
	scan := RunM365Scan(config)
	if scan.PassedChecks != 18 || scan.NotAssessedChecks != 0 || scan.OverallScore != 100 {
		t.Fatalf("assessment %+v; collection errors %v", scan, config.CollectionErrors)
	}
	if config.TenantID == "" || config.EvidenceCollectedAt == "" || scan.TenantID != config.TenantID || scan.EvidenceCollectedAt != config.EvidenceCollectedAt {
		t.Error("snapshot provenance lost")
	}
	if config.Users[0].MFARegistered == nil || *config.Users[0].MFARegistered || !config.Users[0].MFAEnabled {
		t.Error("registration and policy enforcement were conflated")
	}
}

func TestM365Normalization_ConditionalAccessScopeAndGrantSemantics(t *testing.T) {
	base := string(syntheticCAPolicy("policy", "mfa"))
	for _, tc := range []struct{ name, raw, want string }{
		{"all users", base, "pass"},
		{"excluded user", strings.Replace(base, `"excludeUsers":[]`, `"excludeUsers":["breakglass"]`, 1), "fail"},
		{"excluded group", strings.Replace(base, `"excludeGroups":[]`, `"excludeGroups":["group"]`, 1), "fail"},
		{"excluded app", strings.Replace(base, `"excludeApplications":[]`, `"excludeApplications":["app"]`, 1), "fail"},
		{"browser only", strings.Replace(base, `"clientAppTypes":["all"]`, `"clientAppTypes":["browser"]`, 1), "fail"},
		{"risk only", strings.Replace(base, `"userRiskLevels":[]`, `"userRiskLevels":["high"]`, 1), "fail"},
		{"or alternative", strings.Replace(base, `"builtInControls":["mfa"]`, `"builtInControls":["mfa","compliantDevice"]`, 1), "fail"},
		{"and requirement", strings.Replace(strings.Replace(base, `"builtInControls":["mfa"]`, `"builtInControls":["mfa","compliantDevice"]`, 1), `"operator":"OR"`, `"operator":"AND"`, 1), "pass"},
		{"report only", strings.Replace(base, `"state":"enabled"`, `"state":"enabledForReportingButNotEnforced"`, 1), "fail"},
		{"strength MFA", strings.Replace(base, `"builtInControls":["mfa"]`, `"builtInControls":[],"authenticationStrength":{"requirementsSatisfied":"mfa"}`, 1), "pass"},
		{"single factor strength", strings.Replace(base, `"builtInControls":["mfa"]`, `"builtInControls":[],"authenticationStrength":{"requirementsSatisfied":"none"}`, 1), "fail"},
		{"unexpanded strength", strings.Replace(base, `"builtInControls":["mfa"]`, `"builtInControls":[],"authenticationStrength":{"id":"strength"}`, 1), "not_assessed"},
		{"unknown future condition", strings.Replace(base, `"userRiskLevels":[]`, `"userRiskLevels":[],"futureScope":{"enabled":true}`, 1), "not_assessed"},
		{"unknown operator", strings.Replace(base, `"operator":"OR"`, `"operator":"XOR"`, 1), "not_assessed"},
		{"missing exclusions", strings.Replace(base, `"excludeUsers":[],`, "", 1), "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := syntheticM365Export(t)
			changeEvidence(&snapshot, "conditional_access", "["+tc.raw+"]")
			config := importSynthetic(t, snapshot)
			if got := scanStatus(t, config, "MFA-001"); got != tc.want {
				t.Fatalf("status=%s want=%s errors=%v", got, tc.want, config.CollectionErrors)
			}
		})
	}
}

func TestM365Normalization_RegistrationNeverProvesMFA(t *testing.T) {
	snapshot := syntheticM365Export(t)
	changeEvidence(&snapshot, "conditional_access", `[]`)
	changeEvidence(&snapshot, "security_defaults", `{"isEnabled":false}`)
	changeEvidence(&snapshot, "registration_details", `[{"id":"admin","isMfaRegistered":true,"isSsprEnabled":true}]`)
	if got := scanStatus(t, importSynthetic(t, snapshot), "IAM-002"); got != "not_assessed" {
		t.Fatalf("registration produced %s", got)
	}
	for _, state := range []string{"disabled", "enabled", "enforced"} {
		snapshot.Datasets["per_user_mfa"] = M365EvidenceDataset{Source: "graph-beta-snapshot", Complete: true, Data: json.RawMessage(`{"admin":{"perUserMfaState":"` + state + `"}}`)}
		want := "not_assessed"
		if state == "enforced" {
			want = "pass"
		}
		if got := scanStatus(t, importSynthetic(t, snapshot), "IAM-002"); got != want {
			t.Errorf("state=%s status=%s", state, got)
		}
	}
}

func TestM365Normalization_IncompleteAndUnsafeManagementEvidence(t *testing.T) {
	for _, tc := range []struct{ name, dataset, raw, check, want string }{
		{"missing account state", "users", `[{"id":"admin","userType":"Member"}]`, "IAM-001", "not_assessed"},
		{"missing sspr user", "registration_details", `[]`, "IAM-004", "not_assessed"},
		{"sspr disallowed", "registration_details", `[{"id":"admin","isSsprEnabled":false}]`, "IAM-004", "fail"},
		{"missing domain dkim", "dkim", `[]`, "EMAIL-001", "not_assessed"},
		{"audit field absent", "audit_log", `{}`, "EMAIL-006", "not_assessed"},
		{"audit false", "audit_log", `{"UnifiedAuditLogIngestionEnabled":false}`, "EMAIL-006", "fail"},
		{"safe rule disabled", "safe_attachment_rules", `[{"Identity":"rule","State":"Disabled","SafeAttachmentPolicy":"safe"}]`, "EMAIL-004", "fail"},
		{"safe rule missing policy", "safe_attachment_rules", `[{"Identity":"rule","State":"Enabled","SafeAttachmentPolicy":"missing"}]`, "EMAIL-004", "not_assessed"},
		{"teams missing field", "teams_client", `{"Identity":"Global"}`, "TEAMS-002", "not_assessed"},
		{"teams consumer access", "teams_federation", `{"Identity":"Global","AllowFederatedUsers":false,"AllowTeamsConsumer":true,"AllowTeamsConsumerInbound":false}`, "TEAMS-001", "fail"},
		{"transport mode audit", "transport_rules", `[{"Identity":"rule","Name":"audit","State":"Enabled","Mode":"Audit","SetSCL":-1,"RedirectMessageTo":["external@outside.test"]}]`, "EMAIL-005", "pass"},
		{"transport spam bypass", "transport_rules", `[{"Identity":"rule","Name":"bypass","State":"Enabled","Mode":"Enforce","SetSCL":-1,"RedirectMessageTo":[]}]`, "EMAIL-005", "fail"},
		{"external redirect", "transport_rules", `[{"Identity":"rule","Name":"redirect","State":"Enabled","Mode":"Enforce","SetSCL":null,"RedirectMessageTo":["external@outside.test"]}]`, "EMAIL-002", "fail"},
		{"unresolved recipient", "transport_rules", `[{"Identity":"rule","Name":"redirect","State":"Enabled","Mode":"Enforce","SetSCL":null,"RedirectMessageTo":["mail-contact-alias"]}]`, "EMAIL-002", "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := syntheticM365Export(t)
			changeEvidence(&snapshot, tc.dataset, tc.raw)
			config := importSynthetic(t, snapshot)
			if got := scanStatus(t, config, tc.check); got != tc.want {
				t.Fatalf("status=%s want=%s errors=%v", got, tc.want, config.CollectionErrors)
			}
		})
	}
}

func TestM365Normalization_RoleGroupsAndDuplicateAssignments(t *testing.T) {
	snapshot := syntheticM365Export(t)
	changeEvidence(&snapshot, "directory_role_assignments", `[{"id":"assignment","principalId":"group","roleDefinitionId":"`+globalAdminRoleID+`","directoryScopeId":"/","principal":{"id":"group","@odata.type":"#microsoft.graph.group"}}]`)
	if got := scanStatus(t, importSynthetic(t, snapshot), "IAM-001"); got != "not_assessed" {
		t.Fatal("missing membership certified")
	}
	snapshot.Datasets["role_group_members"] = M365EvidenceDataset{Source: "graph-v1.0", Complete: true, Data: json.RawMessage(`{"group":[{"id":"admin","@odata.type":"#microsoft.graph.user"},{"id":"admin","@odata.type":"#microsoft.graph.user"}]}`)}
	config := importSynthetic(t, snapshot)
	if !config.Users[0].IsGlobalAdmin || len(config.Users[0].AssignedRoles) != 1 || scanStatus(t, config, "IAM-001") != "pass" {
		t.Fatalf("group mapping=%+v errors=%v", config.Users, config.CollectionErrors)
	}
	changeEvidence(&snapshot, "role_group_members", `{"group":[{"id":"unlisted","@odata.type":"#microsoft.graph.user"}]}`)
	if got := scanStatus(t, importSynthetic(t, snapshot), "IAM-001"); got != "not_assessed" {
		t.Fatal("missing assigned user certified")
	}
}

func TestM365Normalization_GraphOrchestration(t *testing.T) {
	snapshot := syntheticM365Export(t)
	paths := map[string]string{"/v1.0/users": "users", "/v1.0/identity/conditionalAccess/policies": "conditional_access", "/v1.0/roleManagement/directory/roleAssignments": "directory_role_assignments", "/v1.0/reports/authenticationMethods/userRegistrationDetails": "registration_details", "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy": "security_defaults", "/v1.0/admin/sharepoint/settings": "sharepoint_settings"}
	client := NewGraphClient("synthetic-tenant", "client", "synthetic-secret")
	client.accessToken = "synthetic-token"
	client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) {
		name, ok := paths[req.URL.Path]
		if !ok {
			t.Fatalf("unexpected endpoint %s", req.URL.Path)
		}
		body := string(snapshot.Datasets[name].Data)
		if strings.HasPrefix(body, "[") {
			body = `{"value":` + body + `}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	config, err := CollectM365Config(client)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"MFA-001", "MFA-002", "MFA-003", "IAM-001", "IAM-002", "IAM-003", "IAM-004", "IAM-005", "SHARE-001", "SHARE-002"} {
		if got := scanStatus(t, config, id); got != "pass" {
			t.Errorf("%s=%s errors=%v", id, got, config.CollectionErrors)
		}
	}
	if scanStatus(t, config, "EMAIL-006") != "not_assessed" {
		t.Error("Graph invented Exchange coverage")
	}
}

func TestM365Normalization_ImportEnvelopeAndCoverage(t *testing.T) {
	for _, mutate := range []func(*M365EvidenceExport){func(s *M365EvidenceExport) { s.SchemaVersion = 2 }, func(s *M365EvidenceExport) { s.TenantID = "not-a-uuid" }, func(s *M365EvidenceExport) { s.CollectedAt = "yesterday" }, func(s *M365EvidenceExport) {
		d := s.Datasets["audit_log"]
		d.Source = "security-compliance-powershell"
		s.Datasets["audit_log"] = d
	}} {
		snapshot := syntheticM365Export(t)
		mutate(&snapshot)
		data, _ := json.Marshal(snapshot)
		if config, err := ImportM365Evidence(bytes.NewReader(data)); err == nil || config != nil {
			t.Fatal("invalid envelope accepted")
		}
	}
	snapshot := syntheticM365Export(t)
	d := snapshot.Datasets["audit_log"]
	d.Complete = false
	snapshot.Datasets["audit_log"] = d
	config := importSynthetic(t, snapshot)
	if scanStatus(t, config, "EMAIL-006") != "not_assessed" || RunM365Scan(config).OverallScore != -1 {
		t.Fatal("partial evidence scored")
	}
	data, _ := json.Marshal(snapshot)
	data = append(data, []byte(` {}`)...)
	if _, err := ImportM365Evidence(bytes.NewReader(data)); err == nil {
		t.Fatal("trailing document accepted")
	}
}

func TestM365Normalization_SmallImportByteBudget(t *testing.T) {
	data, err := json.Marshal(syntheticM365Export(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := importM365Evidence(bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{0, -1, int64(len(data) - 1)} {
		if config, err := importM365Evidence(bytes.NewReader(data), limit); err == nil || config != nil {
			t.Errorf("limit %d accepted", limit)
		}
	}
}

func TestM365Normalization_LiveRoleGroupPaginationAndFailure(t *testing.T) {
	for _, failSecond := range []bool{false, true} {
		t.Run(fmt.Sprint(failSecond), func(t *testing.T) {
			config := &M365Config{Collected: map[string]bool{"users": true}, Users: []M365User{{ID: "admin", AccountEnabled: true, UserType: "Member"}}}
			client := NewGraphClient("tenant", "client", "synthetic-secret")
			client.accessToken = "synthetic-token"
			client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) {
				status, body := 200, ""
				switch {
				case req.URL.Path == "/v1.0/roleManagement/directory/roleAssignments":
					if req.URL.Query().Get("$expand") != "principal" {
						t.Error("principal type not requested")
					}
					body = `{"value":[{"id":"role","principalId":"group","roleDefinitionId":"` + globalAdminRoleID + `","directoryScopeId":"/","principal":{"id":"group","@odata.type":"#microsoft.graph.group"}}]}`
				case req.URL.Path == "/v1.0/groups/group/transitiveMembers" && req.URL.RawQuery == "":
					body = `{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/groups/group/transitiveMembers?page=2"}`
				case req.URL.Path == "/v1.0/groups/group/transitiveMembers":
					body = `{"value":[{"id":"admin","@odata.type":"#microsoft.graph.user"}]}`
					if failSecond {
						status = 403
						body = `{"error":"synthetic-secret"}`
					}
				default:
					t.Fatalf("unexpected path %s", req.URL.Path)
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			err := collectDirectoryRolesContext(context.Background(), client, config)
			if (err != nil) != failSecond || config.Users[0].IsGlobalAdmin == failSecond {
				t.Fatalf("error=%v users=%+v", err, config.Users)
			}
			if err != nil && strings.Contains(err.Error(), "synthetic-secret") {
				t.Error("raw failure leaked")
			}
		})
	}
}

func TestM365Normalization_LiveAuthenticationStrengthResolution(t *testing.T) {
	const strengthID = "11111111-1111-4111-8111-111111111111"
	for _, deny := range []bool{false, true} {
		client := NewGraphClient("tenant", "client", "synthetic-secret")
		client.accessToken = "synthetic-token"
		requests := 0
		client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) {
			status, body := 200, ""
			if req.URL.Path == "/v1.0/identity/conditionalAccess/policies" {
				p := strings.Replace(string(syntheticCAPolicy("mfa", "mfa")), `"builtInControls":["mfa"]`, `"builtInControls":[],"authenticationStrength":{"id":"`+strengthID+`"}`, 1)
				body = `{"value":[` + p + `]}`
			} else if req.URL.Path == "/v1.0/policies/authenticationStrengthPolicies/"+strengthID {
				requests++
				body = `{"id":"` + strengthID + `","requirementsSatisfied":"mfa"}`
				if deny {
					status = 403
					body = `{}`
				}
			} else {
				t.Fatalf("unexpected strength endpoint %s", req.URL.Path)
			}
			return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
		})
		config := &M365Config{}
		err := collectConditionalAccessContext(context.Background(), client, config)
		if requests != 1 || (err != nil) != deny {
			t.Fatalf("requests=%d error=%v", requests, err)
		}
		if !deny && (len(config.ConditionalAccessPolicies) != 1 || !config.ConditionalAccessPolicies[0].RequireMFA) {
			t.Error("resolved strength did not normalize")
		}
		if deny && len(config.ConditionalAccessPolicies) != 0 {
			t.Error("partial policy published")
		}
	}
}

func TestM365Normalization_CompliantDeviceNeedsTargets(t *testing.T) {
	base := string(syntheticCAPolicy("device", "compliantDevice"))
	for _, tc := range []struct{ name, raw, want string }{
		{"all targets", base, "pass"},
		{"no users", strings.Replace(base, `"includeUsers":["All"]`, `"includeUsers":["None"]`, 1), "fail"},
		{"empty users", strings.Replace(base, `"includeUsers":["All"]`, `"includeUsers":[]`, 1), "fail"},
		{"empty resources", strings.Replace(base, `"includeApplications":["All"]`, `"includeApplications":[]`, 1), "fail"},
		{"no resources", strings.Replace(base, `"includeApplications":["All"]`, `"includeApplications":["None"]`, 1), "fail"},
		{"excluded users", strings.Replace(base, `"excludeUsers":[]`, `"excludeUsers":["All"]`, 1), "not_assessed"},
		{"excluded resources", strings.Replace(base, `"excludeApplications":[]`, `"excludeApplications":["All"]`, 1), "not_assessed"},
		{"group condition", strings.Replace(base, `"includeGroups":[]`, `"includeGroups":["group"]`, 1), "not_assessed"},
		{"conditional risk", strings.Replace(base, `"userRiskLevels":[]`, `"userRiskLevels":["high"]`, 1), "not_assessed"},
		{"report only", strings.Replace(base, `"state":"enabled"`, `"state":"enabledForReportingButNotEnforced"`, 1), "fail"},
		{"optional device", strings.Replace(base, `"builtInControls":["compliantDevice"]`, `"builtInControls":["compliantDevice","mfa"]`, 1), "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := syntheticM365Export(t)
			changeEvidence(&snapshot, "conditional_access", "["+tc.raw+"]")
			if got := scanStatus(t, importSynthetic(t, snapshot), "IAM-005"); got != tc.want {
				t.Fatalf("status=%s want %s", got, tc.want)
			}
		})
	}
}

func TestM365Normalization_CurrentTeamsFederationFlags(t *testing.T) {
	for _, tc := range []struct{ name, raw, want string }{
		{"inbound consumer", `{"Identity":"Global","AllowFederatedUsers":false,"AllowTeamsConsumer":false,"AllowTeamsConsumerInbound":true}`, "fail"},
		{"missing inbound", `{"Identity":"Global","AllowFederatedUsers":false,"AllowTeamsConsumer":false}`, "not_assessed"},
		{"retired public users ignored", `{"Identity":"Global","AllowFederatedUsers":false,"AllowTeamsConsumer":false,"AllowTeamsConsumerInbound":false,"AllowPublicUsers":true}`, "pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := syntheticM365Export(t)
			changeEvidence(&snapshot, "teams_federation", tc.raw)
			if got := scanStatus(t, importSynthetic(t, snapshot), "TEAMS-001"); got != tc.want {
				t.Fatalf("status=%s want %s", got, tc.want)
			}
		})
	}
}
