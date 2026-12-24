package cloud

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"
)

func importDomains(snapshot M365EvidenceExport) (map[string]bool, error) {
	var rows []struct {
		DomainName string `json:"DomainName"`
	}
	if err := evidenceRows(snapshot, "accepted_domains", &rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("accepted domain inventory is empty")
	}
	domains := make(map[string]bool)
	for _, row := range rows {
		domain, err := exportDomain(row.DomainName)
		if err != nil {
			return nil, err
		}
		if domains[domain] {
			return nil, fmt.Errorf("duplicate accepted domain")
		}
		domains[domain] = true
	}
	return domains, nil
}

func importDKIM(snapshot M365EvidenceExport, config *M365Config) error {
	domains, err := importDomains(snapshot)
	if err != nil {
		return err
	}
	var rows []struct {
		Domain  string `json:"Domain"`
		Enabled *bool  `json:"Enabled"`
	}
	if err := evidenceRows(snapshot, "dkim", &rows); err != nil {
		return err
	}
	seen := make(map[string]bool)
	var policies []DKIMConfig
	for _, row := range rows {
		domain, err := exportDomain(row.Domain)
		if err != nil {
			return err
		}
		if row.Enabled == nil || seen[domain] {
			return fmt.Errorf("incomplete or duplicate dkim export")
		}
		seen[domain] = true
		if domains[domain] {
			policies = append(policies, DKIMConfig{Domain: domain, Enabled: *row.Enabled})
		}
	}
	for domain := range domains {
		if !seen[domain] {
			return fmt.Errorf("dkim export omits an accepted domain")
		}
	}
	config.DKIMConfigs = policies
	return nil
}

type exchangeTransport struct {
	Identity          string   `json:"Identity"`
	Name              string   `json:"Name"`
	State             string   `json:"State"`
	Mode              string   `json:"Mode"`
	SetSCL            *int     `json:"SetSCL"`
	RedirectMessageTo []string `json:"RedirectMessageTo"`
}

func transportRows(snapshot M365EvidenceExport) ([]exchangeTransport, error) {
	var raw []json.RawMessage
	if err := evidenceRows(snapshot, "transport_rules", &raw); err != nil {
		return nil, err
	}
	var rows []exchangeTransport
	seen := make(map[string]bool)
	for _, data := range raw {
		var row exchangeTransport
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &row) != nil || json.Unmarshal(data, &fields) != nil || row.Identity == "" || seen[row.Identity] || row.Name == "" || !stringIn(row.State, []string{"Enabled", "Disabled"}) || !stringIn(row.Mode, []string{"Enforce", "Audit", "AuditAndNotify"}) {
			return nil, fmt.Errorf("incomplete or duplicate transport rule")
		}
		if _, ok := fields["SetSCL"]; !ok {
			return nil, fmt.Errorf("transport rule omits SetSCL action")
		}
		if row.SetSCL != nil && (*row.SetSCL < -1 || *row.SetSCL > 9) {
			return nil, fmt.Errorf("invalid transport rule spam confidence level")
		}
		seen[row.Identity] = true
		rows = append(rows, row)
	}
	return rows, nil
}

func importTransport(snapshot M365EvidenceExport, config *M365Config) error {
	rows, err := transportRows(snapshot)
	if err != nil {
		return err
	}
	var rules []MailFlowRule
	for _, row := range rows {
		state := row.State
		if row.Mode != "Enforce" {
			state = "Disabled"
		}
		rules = append(rules, MailFlowRule{ID: row.Identity, Name: row.Name, State: state, BypassSpamFilter: row.SetSCL != nil && *row.SetSCL == -1})
	}
	config.MailFlowRules = rules
	return nil
}

func importForwarding(snapshot M365EvidenceExport, config *M365Config) error {
	if !config.Collected["transport_rules"] {
		return fmt.Errorf("complete transport rule export required")
	}
	domains, err := importDomains(snapshot)
	if err != nil {
		return err
	}
	rows, err := transportRows(snapshot)
	if err != nil {
		return err
	}
	rules := append([]MailFlowRule(nil), config.MailFlowRules...)
	for i, row := range rows {
		if row.RedirectMessageTo == nil {
			return fmt.Errorf("transport rule omits resolved redirect recipients")
		}
		for _, recipient := range row.RedirectMessageTo {
			address, err := mail.ParseAddress(recipient)
			if err != nil || address.Address != recipient {
				return fmt.Errorf("redirect recipient requires resolved smtp address")
			}
			at := strings.LastIndexByte(address.Address, '@')
			if at < 0 {
				return fmt.Errorf("redirect recipient has no domain")
			}
			domain, err := exportDomain(address.Address[at+1:])
			if err != nil {
				return err
			}
			if !domains[domain] {
				rules[i].AllowExternalForward = true
			}
		}
	}
	config.MailFlowRules = rules
	return nil
}

type exchangePolicyRule struct {
	Identity             string `json:"Identity"`
	State                string `json:"State"`
	AntiPhishPolicy      string `json:"AntiPhishPolicy"`
	SafeAttachmentPolicy string `json:"SafeAttachmentPolicy"`
}

func policyRules(snapshot M365EvidenceExport, name string) (map[string]bool, error) {
	var rows []exchangePolicyRule
	if err := evidenceRows(snapshot, name, &rows); err != nil {
		return nil, err
	}
	enabled := make(map[string]bool)
	seen := make(map[string]bool)
	for _, row := range rows {
		ref := row.AntiPhishPolicy
		if name == "safe_attachment_rules" {
			ref = row.SafeAttachmentPolicy
		}
		if row.Identity == "" || seen[row.Identity] || ref == "" || !stringIn(row.State, []string{"Enabled", "Disabled"}) {
			return nil, fmt.Errorf("incomplete or duplicate management policy rule")
		}
		seen[row.Identity] = true
		enabled[ref] = enabled[ref] || row.State == "Enabled"
	}
	return enabled, nil
}

func importAntiPhish(snapshot M365EvidenceExport, config *M365Config) error {
	rules, err := policyRules(snapshot, "anti_phish_rules")
	if err != nil {
		return err
	}
	var rows []struct {
		Identity                            string   `json:"Identity"`
		Name                                string   `json:"Name"`
		IsDefault                           *bool    `json:"IsDefault"`
		PhishThresholdLevel                 *int     `json:"PhishThresholdLevel"`
		EnableTargetedUserProtection        *bool    `json:"EnableTargetedUserProtection"`
		TargetedUsersToProtect              []string `json:"TargetedUsersToProtect"`
		EnableTargetedDomainsProtection     *bool    `json:"EnableTargetedDomainsProtection"`
		TargetedDomainsToProtect            []string `json:"TargetedDomainsToProtect"`
		EnableOrganizationDomainsProtection *bool    `json:"EnableOrganizationDomainsProtection"`
		EnableMailboxIntelligence           *bool    `json:"EnableMailboxIntelligence"`
		EnableMailboxIntelligenceProtection *bool    `json:"EnableMailboxIntelligenceProtection"`
	}
	if err := evidenceRows(snapshot, "anti_phish_policies", &rows); err != nil {
		return err
	}
	seen := make(map[string]bool)
	var policies []AntiPhishPolicy
	for _, p := range rows {
		if p.Identity == "" || seen[p.Identity] || p.Name == "" || p.IsDefault == nil || p.PhishThresholdLevel == nil || *p.PhishThresholdLevel < 1 || *p.PhishThresholdLevel > 4 || p.EnableTargetedUserProtection == nil || p.EnableTargetedDomainsProtection == nil || p.EnableOrganizationDomainsProtection == nil || p.EnableMailboxIntelligence == nil || p.EnableMailboxIntelligenceProtection == nil || p.TargetedUsersToProtect == nil || p.TargetedDomainsToProtect == nil {
			return fmt.Errorf("incomplete or duplicate anti-phishing policy")
		}
		seen[p.Identity] = true
		protected := (*p.EnableTargetedUserProtection && len(p.TargetedUsersToProtect) > 0) || (*p.EnableTargetedDomainsProtection && len(p.TargetedDomainsToProtect) > 0) || *p.EnableOrganizationDomainsProtection || (*p.EnableMailboxIntelligence && *p.EnableMailboxIntelligenceProtection)
		// Policy Enabled is reserved; rule State controls custom policies.
		// The default policy is always enabled.
		policies = append(policies, AntiPhishPolicy{ID: p.Identity, Name: p.Name, Enabled: *p.IsDefault || rules[p.Identity], PhishThresholdLevel: *p.PhishThresholdLevel, ImpersonationProtection: protected})
	}
	for ref := range rules {
		if !seen[ref] {
			return fmt.Errorf("anti-phishing rule references missing policy")
		}
	}
	config.AntiPhishPolicies = policies
	return nil
}

func importSafeAttachments(snapshot M365EvidenceExport, config *M365Config) error {
	rules, err := policyRules(snapshot, "safe_attachment_rules")
	if err != nil {
		return err
	}
	var rows []struct {
		Identity string `json:"Identity"`
		Enable   *bool  `json:"Enable"`
		Action   string `json:"Action"`
	}
	if err := evidenceRows(snapshot, "safe_attachment_policies", &rows); err != nil {
		return err
	}
	seen := make(map[string]bool)
	enabled := false
	for _, p := range rows {
		if p.Identity == "" || seen[p.Identity] || p.Enable == nil || !stringIn(p.Action, []string{"Allow", "Block", "Replace", "DynamicDelivery"}) {
			return fmt.Errorf("incomplete or unsupported safe attachments policy")
		}
		seen[p.Identity] = true
		if *p.Enable && p.Action != "Allow" && rules[p.Identity] {
			enabled = true
		}
	}
	for ref := range rules {
		if !seen[ref] {
			return fmt.Errorf("safe attachments rule references missing policy")
		}
	}
	config.SafeAttachmentsEnabled = enabled
	return nil
}

func importTeams(snapshot M365EvidenceExport, config *M365Config) error {
	var federation struct {
		Identity                  string `json:"Identity"`
		AllowFederatedUsers       *bool  `json:"AllowFederatedUsers"`
		AllowTeamsConsumer        *bool  `json:"AllowTeamsConsumer"`
		AllowTeamsConsumerInbound *bool  `json:"AllowTeamsConsumerInbound"`
	}
	var client struct {
		Identity       string `json:"Identity"`
		AllowGuestUser *bool  `json:"AllowGuestUser"`
	}
	if err := evidenceObject(snapshot, "teams_federation", &federation); err != nil {
		return err
	}
	if err := evidenceObject(snapshot, "teams_client", &client); err != nil {
		return err
	}
	if !strings.EqualFold(federation.Identity, "Global") || !strings.EqualFold(client.Identity, "Global") || federation.AllowFederatedUsers == nil || federation.AllowTeamsConsumer == nil || federation.AllowTeamsConsumerInbound == nil || client.AllowGuestUser == nil {
		return fmt.Errorf("incomplete global teams configuration")
	}
	p := TeamsPolicy{ID: "Global", DisplayName: "tenant-wide", AllowExternalAccess: *federation.AllowFederatedUsers || *federation.AllowTeamsConsumer || *federation.AllowTeamsConsumerInbound, AllowGuestAccess: *client.AllowGuestUser}
	if config.Collected["conditional_access"] {
		for _, ca := range config.ConditionalAccessPolicies {
			if ca.State == "enabled" && broadResources(ca) && allClients(ca) && (containsAll(ca.IncludeUsers) || stringIn("GuestsOrExternalUsers", ca.IncludeUsers)) && (ca.RequireMFA || ca.RequireCompliantDevice || ca.BlocksAccess) {
				p.GuestAccessRestricted = true
			}
		}
	}
	config.TeamsPolicies = []TeamsPolicy{p}
	return nil
}
