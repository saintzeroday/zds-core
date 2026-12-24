package cloud

// M365Config holds all collected Microsoft 365 configuration data.
type M365Config struct {
	TenantID            string `json:"tenant_id,omitempty"`
	EvidenceCollectedAt string `json:"evidence_collected_at,omitempty"`
	// Collected attests that normalized evidence is complete for a dataset.
	// Missing evidence is never interpreted as a disabled feature or passing check.
	Collected                 map[string]bool           `json:"collected"`
	CollectionErrors          []string                  `json:"collection_errors,omitempty"`
	ConditionalAccessPolicies []ConditionalAccessPolicy `json:"conditional_access_policies"`
	Users                     []M365User                `json:"users"`
	MailFlowRules             []MailFlowRule            `json:"mail_flow_rules"`
	SharingPolicies           []SharingPolicy           `json:"sharing_policies"`
	TeamsPolicies             []TeamsPolicy             `json:"teams_policies"`
	SecurityDefaults          SecurityDefaultsConfig    `json:"security_defaults"`
	DKIMConfigs               []DKIMConfig              `json:"dkim_configs"`
	AntiPhishPolicies         []AntiPhishPolicy         `json:"anti_phish_policies"`
	AuditLogEnabled           bool                      `json:"audit_log_enabled"`
	SafeAttachmentsEnabled    bool                      `json:"safe_attachments_enabled"`
	SSPREnabled               bool                      `json:"sspr_enabled"`
}

// ConditionalAccessPolicy represents an Azure AD conditional access policy.
type ConditionalAccessPolicy struct {
	ID                     string   `json:"id"`
	DisplayName            string   `json:"displayName"`
	State                  string   `json:"state"`
	GrantControls          []string `json:"grantControls"`
	IncludeUsers           []string `json:"includeUsers"`
	ExcludeUsers           []string `json:"excludeUsers"`
	IncludeRoles           []string `json:"includeRoles,omitempty"`
	ExcludeGroups          []string `json:"excludeGroups,omitempty"`
	ExcludeRoles           []string `json:"excludeRoles,omitempty"`
	IncludeApplications    []string `json:"includeApplications"`
	ExcludeApplications    []string `json:"excludeApplications,omitempty"`
	ClientAppTypes         []string `json:"clientAppTypes,omitempty"`
	ScopeLimited           bool     `json:"scopeLimited,omitempty"`
	BlocksAccess           bool     `json:"blocksAccess,omitempty"`
	BlockLegacyAuth        bool     `json:"blockLegacyAuth"`
	RequireMFA             bool     `json:"requireMfa"`
	RequireCompliantDevice bool     `json:"requireCompliantDevice"`
}

// M365User represents an M365 user with security-relevant attributes.
type M365User struct {
	ID                string   `json:"id"`
	DisplayName       string   `json:"displayName"`
	UserPrincipalName string   `json:"userPrincipalName"`
	UserType          string   `json:"userType"`
	AccountEnabled    bool     `json:"accountEnabled"`
	MFAEnabled        bool     `json:"mfaEnabled"`
	MFARegistered     *bool    `json:"mfaRegistered,omitempty"`
	PerUserMFAState   string   `json:"perUserMfaState,omitempty"`
	SSPREnabled       *bool    `json:"ssprEnabled,omitempty"`
	IsGlobalAdmin     bool     `json:"isGlobalAdmin"`
	AssignedRoles     []string `json:"assignedRoles"`
}

// MailFlowRule represents an Exchange mail flow (transport) rule.
type MailFlowRule struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	State                string `json:"state"`
	BypassSpamFilter     bool   `json:"bypassSpamFilter"`
	AllowExternalForward bool   `json:"allowExternalForward"`
}

// SharingPolicy represents SharePoint sharing configuration.
type SharingPolicy struct {
	SiteURL                string `json:"siteUrl"`
	ExternalSharingEnabled bool   `json:"externalSharingEnabled"`
	AnonymousLinksAllowed  bool   `json:"anonymousLinksAllowed"`
}

// TeamsPolicy represents Microsoft Teams external access configuration.
type TeamsPolicy struct {
	ID                    string `json:"id"`
	DisplayName           string `json:"displayName"`
	AllowExternalAccess   bool   `json:"allowExternalAccess"`
	AllowGuestAccess      bool   `json:"allowGuestAccess"`
	GuestAccessRestricted bool   `json:"guestAccessRestricted"`
}

// SecurityDefaultsConfig represents Azure AD security defaults.
type SecurityDefaultsConfig struct {
	IsEnabled bool `json:"isEnabled"`
}

// DKIMConfig represents DKIM configuration for a domain.
type DKIMConfig struct {
	Domain  string `json:"domain"`
	Enabled bool   `json:"enabled"`
}

// AntiPhishPolicy represents an anti-phishing policy.
type AntiPhishPolicy struct {
	ID                      string `json:"id"`
	Name                    string `json:"name"`
	Enabled                 bool   `json:"enabled"`
	PhishThresholdLevel     int    `json:"phishThresholdLevel"`
	ImpersonationProtection bool   `json:"impersonationProtection"`
}
