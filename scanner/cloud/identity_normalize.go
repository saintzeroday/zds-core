package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

const globalAdminRoleID = "62e90394-69f5-4237-9190-012177145e10"

type graphUser struct {
	ID                string `json:"id"`
	DisplayName       string `json:"displayName"`
	UserPrincipalName string `json:"userPrincipalName"`
	UserType          string `json:"userType"`
	AccountEnabled    *bool  `json:"accountEnabled"`
}

func normalizeUsers(raw []graphUser) ([]M365User, error) {
	out := make([]M365User, 0, len(raw))
	seen := make(map[string]bool)
	for _, u := range raw {
		if u.ID == "" || seen[u.ID] || u.AccountEnabled == nil || (u.UserType != "Member" && u.UserType != "Guest") {
			return nil, fmt.Errorf("incomplete or duplicate user inventory")
		}
		seen[u.ID] = true
		out = append(out, M365User{ID: u.ID, DisplayName: u.DisplayName, UserPrincipalName: u.UserPrincipalName, UserType: u.UserType, AccountEnabled: *u.AccountEnabled})
	}
	return out, nil
}

// normalizeConditionalAccess consumes the nested v1.0 Graph contract, not the
// flattened assessment model. Unknown active conditions fail coverage closed.
func normalizeConditionalAccess(raw []json.RawMessage) ([]ConditionalAccessPolicy, error) {
	policies := make([]ConditionalAccessPolicy, 0, len(raw))
	seen := make(map[string]bool)
	for _, data := range raw {
		var p struct {
			ID          string                     `json:"id"`
			DisplayName string                     `json:"displayName"`
			State       string                     `json:"state"`
			Conditions  map[string]json.RawMessage `json:"conditions"`
			Grant       *struct {
				Operator string   `json:"operator"`
				BuiltIn  []string `json:"builtInControls"`
				Custom   []string `json:"customAuthenticationFactors"`
				Terms    []string `json:"termsOfUse"`
				Strength *struct {
					Requirements string `json:"requirementsSatisfied"`
				} `json:"authenticationStrength"`
			} `json:"grantControls"`
		}
		if json.Unmarshal(data, &p) != nil || p.ID == "" || seen[p.ID] {
			return nil, fmt.Errorf("invalid or duplicate conditional access policy")
		}
		seen[p.ID] = true
		n := ConditionalAccessPolicy{ID: p.ID, DisplayName: p.DisplayName, State: p.State}
		switch p.State {
		case "disabled", "enabledForReportingButNotEnforced":
			policies = append(policies, n)
			continue
		case "enabled":
		default:
			return nil, fmt.Errorf("unsupported conditional access state")
		}
		var users struct {
			IncludeUsers  []string        `json:"includeUsers"`
			ExcludeUsers  []string        `json:"excludeUsers"`
			IncludeGroups []string        `json:"includeGroups"`
			ExcludeGroups []string        `json:"excludeGroups"`
			IncludeRoles  []string        `json:"includeRoles"`
			ExcludeRoles  []string        `json:"excludeRoles"`
			IncludeGuests json.RawMessage `json:"includeGuestsOrExternalUsers"`
			ExcludeGuests json.RawMessage `json:"excludeGuestsOrExternalUsers"`
		}
		var apps struct {
			Include []string        `json:"includeApplications"`
			Exclude []string        `json:"excludeApplications"`
			Actions []string        `json:"includeUserActions"`
			Context []string        `json:"includeAuthenticationContextClassReferences"`
			Filter  json.RawMessage `json:"applicationFilter"`
		}
		if json.Unmarshal(p.Conditions["users"], &users) != nil || users.IncludeUsers == nil || users.ExcludeUsers == nil || users.ExcludeGroups == nil || users.ExcludeRoles == nil ||
			json.Unmarshal(p.Conditions["applications"], &apps) != nil || apps.Include == nil || apps.Exclude == nil ||
			json.Unmarshal(p.Conditions["clientAppTypes"], &n.ClientAppTypes) != nil || len(n.ClientAppTypes) == 0 {
			return nil, fmt.Errorf("incomplete conditional access scope")
		}
		if unknownScopeFields(p.Conditions["users"], []string{"includeUsers", "excludeUsers", "includeGroups", "excludeGroups", "includeRoles", "excludeRoles", "includeGuestsOrExternalUsers", "excludeGuestsOrExternalUsers"}) || unknownScopeFields(p.Conditions["applications"], []string{"includeApplications", "excludeApplications", "includeUserActions", "includeAuthenticationContextClassReferences", "applicationFilter"}) {
			return nil, fmt.Errorf("unsupported conditional access scope field")
		}
		n.IncludeUsers, n.ExcludeUsers = users.IncludeUsers, users.ExcludeUsers
		n.IncludeRoles, n.ExcludeRoles, n.ExcludeGroups = users.IncludeRoles, users.ExcludeRoles, users.ExcludeGroups
		n.IncludeApplications, n.ExcludeApplications = apps.Include, apps.Exclude
		n.ScopeLimited = len(users.IncludeGroups) > 0 || meaningfulJSON(users.IncludeGuests) || meaningfulJSON(users.ExcludeGuests) || len(apps.Actions) > 0 || len(apps.Context) > 0 || meaningfulJSON(apps.Filter)
		for key, value := range p.Conditions {
			switch key {
			case "users", "applications", "clientAppTypes", "@odata.type":
			case "signInRiskLevels", "userRiskLevels", "servicePrincipalRiskLevels", "platforms", "locations", "devices", "authenticationFlows", "insiderRiskLevels":
				if meaningfulJSON(value) {
					n.ScopeLimited = true
				}
			default:
				if meaningfulJSON(value) {
					return nil, fmt.Errorf("unsupported conditional access condition")
				}
			}
		}
		for _, clientType := range n.ClientAppTypes {
			if !stringIn(clientType, []string{"all", "browser", "mobileAppsAndDesktopClients", "exchangeActiveSync", "easSupported", "other"}) {
				return nil, fmt.Errorf("unsupported conditional access client type")
			}
		}
		if p.Grant != nil {
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(data, &fields)
			if unknownScopeFields(fields["grantControls"], []string{"operator", "builtInControls", "customAuthenticationFactors", "termsOfUse", "authenticationStrength"}) {
				return nil, fmt.Errorf("unsupported conditional access grant field")
			}
			g := p.Grant
			if g.Operator != "AND" && g.Operator != "OR" {
				return nil, fmt.Errorf("unsupported conditional access grant operator")
			}
			n.GrantControls = g.BuiltIn
			count := len(g.BuiltIn) + len(g.Custom) + len(g.Terms)
			strengthMFA := false
			if g.Strength != nil {
				count++
				switch g.Strength.Requirements {
				case "mfa":
					strengthMFA = true
				case "none":
				default:
					return nil, fmt.Errorf("missing or unsupported authentication strength requirements")
				}
			}
			for _, control := range g.BuiltIn {
				if !stringIn(control, []string{"block", "mfa", "compliantDevice", "domainJoinedDevice", "approvedApplication", "compliantApplication", "passwordChange", "riskRemediation"}) {
					return nil, fmt.Errorf("unsupported conditional access grant control")
				}
			}
			mandatory := g.Operator == "AND" || count == 1
			n.RequireMFA = mandatory && (strengthMFA || stringIn("mfa", g.BuiltIn))
			n.RequireCompliantDevice = mandatory && stringIn("compliantDevice", g.BuiltIn)
			n.BlocksAccess = len(g.BuiltIn) == 1 && g.BuiltIn[0] == "block" && count == 1
		}
		n.BlockLegacyAuth = n.BlocksAccess && broadPolicy(n) && (stringIn("all", n.ClientAppTypes) || (stringIn("exchangeActiveSync", n.ClientAppTypes) && stringIn("other", n.ClientAppTypes)))
		policies = append(policies, n)
	}
	return policies, nil
}

func meaningfulJSON(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	return len(b) > 0 && !bytes.Equal(b, []byte("null")) && !bytes.Equal(b, []byte("[]"))
}

func unknownScopeFields(raw json.RawMessage, known []string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return true
	}
	for name, value := range fields {
		if !strings.Contains(name, "@odata.") && !stringIn(name, known) && meaningfulJSON(value) {
			return true
		}
	}
	return false
}

func stringIn(s string, values []string) bool {
	for _, value := range values {
		if s == value {
			return true
		}
	}
	return false
}

func broadResources(p ConditionalAccessPolicy) bool {
	return !p.ScopeLimited && containsAllApps(p.IncludeApplications) && len(p.ExcludeApplications) == 0 && len(p.ExcludeGroups) == 0 && len(p.ExcludeRoles) == 0 && len(p.ExcludeUsers) == 0
}

func broadPolicy(p ConditionalAccessPolicy) bool {
	return broadResources(p) && containsAll(p.IncludeUsers)
}

func allClients(p ConditionalAccessPolicy) bool {
	// Empty retains the existing explicitly normalized offline model contract.
	return len(p.ClientAppTypes) == 0 || stringIn("all", p.ClientAppTypes)
}

func collectConditionalAccessContext(ctx context.Context, client *GraphClient, config *M365Config) error {
	var raw []json.RawMessage
	if err := collectListContext(ctx, client, "identity/conditionalAccess/policies", "conditional access", &raw); err != nil {
		return err
	}
	// A relationship may contain only its identifier. Fetch its actual MFA
	// requirement before interpreting it; names and built-in IDs are not proof.
	strengths := make(map[string]json.RawMessage)
	totalBytes := 0
	for i, data := range raw {
		var policy map[string]json.RawMessage
		if json.Unmarshal(data, &policy) != nil {
			return fmt.Errorf("invalid conditional access policy")
		}
		var state string
		if json.Unmarshal(policy["state"], &state) != nil || state != "enabled" {
			continue
		}
		var grant map[string]json.RawMessage
		if json.Unmarshal(policy["grantControls"], &grant) != nil || !meaningfulJSON(grant["authenticationStrength"]) {
			continue
		}
		var strength struct {
			ID           string `json:"id"`
			Requirements string `json:"requirementsSatisfied"`
		}
		if json.Unmarshal(grant["authenticationStrength"], &strength) != nil {
			return fmt.Errorf("invalid authentication strength")
		}
		if strength.Requirements != "" {
			continue
		}
		if _, err := uuid.Parse(strength.ID); err != nil {
			return fmt.Errorf("invalid authentication strength identifier")
		}
		resolved, ok := strengths[strength.ID]
		if !ok {
			if len(strengths) >= 1000 {
				return fmt.Errorf("authentication strength requests exceed budget")
			}
			body, err := client.GetContext(ctx, client.resolve("policies/authenticationStrengthPolicies/"+url.PathEscape(strength.ID)))
			if err != nil {
				return err
			}
			totalBytes += len(body)
			if totalBytes > maxGraphCollectionBytes {
				return fmt.Errorf("authentication strength responses exceed byte budget")
			}
			var fetched struct {
				ID           string `json:"id"`
				Requirements string `json:"requirementsSatisfied"`
			}
			if json.Unmarshal(body, &fetched) != nil || fetched.ID != strength.ID || !stringIn(fetched.Requirements, []string{"none", "mfa"}) {
				return fmt.Errorf("incomplete authentication strength response")
			}
			resolved = body
			strengths[strength.ID] = body
		}
		grant["authenticationStrength"] = resolved
		policy["grantControls"], _ = json.Marshal(grant)
		raw[i], _ = json.Marshal(policy)
	}
	policies, err := normalizeConditionalAccess(raw)
	if err == nil {
		config.ConditionalAccessPolicies = policies
	}
	return err
}

type graphRoleAssignment struct {
	ID               string         `json:"id"`
	PrincipalID      string         `json:"principalId"`
	RoleDefinitionID string         `json:"roleDefinitionId"`
	DirectoryScopeID string         `json:"directoryScopeId"`
	Principal        graphPrincipal `json:"principal"`
}

type graphPrincipal struct {
	ID   string `json:"id"`
	Type string `json:"@odata.type"`
}

func normalizeDirectoryRoles(users []M365User, assignments []graphRoleAssignment, groups map[string][]graphPrincipal) ([]M365User, error) {
	out := append([]M365User(nil), users...)
	byID := make(map[string]int)
	for i := range out {
		byID[out[i].ID] = i
		out[i].IsGlobalAdmin = false
		out[i].AssignedRoles = nil
	}
	seen := make(map[string]bool)
	for _, a := range assignments {
		if a.ID == "" || seen[a.ID] || a.PrincipalID == "" || a.Principal.ID != a.PrincipalID || a.RoleDefinitionID == "" || a.DirectoryScopeID == "" {
			return nil, fmt.Errorf("incomplete or duplicate directory role assignment")
		}
		seen[a.ID] = true
		principals := []graphPrincipal{a.Principal}
		if a.Principal.Type == "#microsoft.graph.group" {
			var ok bool
			principals, ok = groups[a.PrincipalID]
			if !ok || principals == nil {
				return nil, fmt.Errorf("role group membership not collected")
			}
		}
		for _, principal := range principals {
			if principal.ID == "" {
				return nil, fmt.Errorf("incomplete directory role principal")
			}
			switch principal.Type {
			case "#microsoft.graph.user":
				i, ok := byID[principal.ID]
				if !ok {
					return nil, fmt.Errorf("role-assigned user missing from user inventory")
				}
				if !stringIn(a.RoleDefinitionID, out[i].AssignedRoles) {
					out[i].AssignedRoles = append(out[i].AssignedRoles, a.RoleDefinitionID)
				}
				if a.RoleDefinitionID == globalAdminRoleID {
					if a.DirectoryScopeID != "/" {
						return nil, fmt.Errorf("unsupported scoped global administrator assignment")
					}
					out[i].IsGlobalAdmin = true
				}
			case "#microsoft.graph.servicePrincipal", "#microsoft.graph.group":
				// Group entries in a transitive result are accompanied by their users.
			default:
				return nil, fmt.Errorf("unsupported directory role principal type")
			}
		}
	}
	return out, nil
}

func collectDirectoryRolesContext(ctx context.Context, client *GraphClient, config *M365Config) error {
	if !config.Collected["users"] {
		return fmt.Errorf("complete user inventory required")
	}
	var assignments []graphRoleAssignment
	if err := collectListContext(ctx, client, "roleManagement/directory/roleAssignments?$expand=principal", "directory role assignments", &assignments); err != nil {
		return err
	}
	groups := make(map[string][]graphPrincipal)
	totalMembers := 0
	for _, a := range assignments {
		if a.Principal.Type != "#microsoft.graph.group" {
			continue
		}
		if _, ok := groups[a.PrincipalID]; ok {
			continue
		}
		if len(groups) >= 1000 {
			return fmt.Errorf("role group collection exceeded request budget")
		}
		var members []graphPrincipal
		if err := collectListContext(ctx, client, "groups/"+url.PathEscape(a.PrincipalID)+"/transitiveMembers", "role group members", &members); err != nil {
			return err
		}
		totalMembers += len(members)
		if totalMembers > maxGraphRecords {
			return fmt.Errorf("role group members exceed combined record budget")
		}
		groups[a.PrincipalID] = append([]graphPrincipal{}, members...)
	}
	users, err := normalizeDirectoryRoles(config.Users, assignments, groups)
	if err == nil {
		config.Users = users
	}
	return err
}

type graphRegistration struct {
	ID            string `json:"id"`
	MFARegistered *bool  `json:"isMfaRegistered"`
	SSPREnabled   *bool  `json:"isSsprEnabled"`
}

func normalizeRegistration(config *M365Config, rows []graphRegistration) error {
	if !config.Collected["users"] {
		return fmt.Errorf("complete user inventory required")
	}
	byID := make(map[string]graphRegistration)
	for _, row := range rows {
		if row.ID == "" || row.SSPREnabled == nil {
			return fmt.Errorf("incomplete registration report")
		}
		if _, ok := byID[row.ID]; ok {
			return fmt.Errorf("duplicate registration report user")
		}
		byID[row.ID] = row
	}
	users := append([]M365User(nil), config.Users...)
	allEnabled, active := true, 0
	for i := range users {
		row, ok := byID[users[i].ID]
		if users[i].AccountEnabled && strings.EqualFold(users[i].UserType, "Member") {
			if !ok {
				return fmt.Errorf("registration report omits active member")
			}
			active++
			allEnabled = allEnabled && *row.SSPREnabled
		}
		if ok {
			users[i].MFARegistered = row.MFARegistered
			users[i].SSPREnabled = row.SSPREnabled
		}
	}
	if active == 0 {
		return fmt.Errorf("no active members available for sspr assessment")
	}
	config.Users = users
	config.SSPREnabled = allEnabled
	return nil
}

func collectRegistrationContext(ctx context.Context, client *GraphClient, config *M365Config) error {
	var rows []graphRegistration
	if err := collectListContext(ctx, client, "reports/authenticationMethods/userRegistrationDetails", "registration report", &rows); err != nil {
		return err
	}
	return normalizeRegistration(config, rows)
}

// Registration does not establish MFA enforcement. Mark this dataset complete
// only when every active administrator has a provable policy requirement.
func deriveAdminMFA(config *M365Config) {
	if !config.Collected["users"] || !config.Collected["directory_roles"] {
		return
	}
	complete := true
	for i := range config.Users {
		u := &config.Users[i]
		if !u.IsGlobalAdmin || !u.AccountEnabled {
			continue
		}
		u.MFAEnabled = (config.Collected["security_defaults"] && config.SecurityDefaults.IsEnabled) || (config.Collected["per_user_mfa"] && u.PerUserMFAState == "enforced")
		if config.Collected["conditional_access"] {
			for _, p := range config.ConditionalAccessPolicies {
				if p.State == "enabled" && p.RequireMFA && broadResources(p) && allClients(p) && (containsAll(p.IncludeUsers) || stringIn(u.ID, p.IncludeUsers) || stringIn(globalAdminRoleID, p.IncludeRoles)) {
					u.MFAEnabled = true
				}
			}
		}
		complete = complete && u.MFAEnabled
	}
	config.Collected["mfa_enforcement"] = complete
}
