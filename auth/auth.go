// Package auth provides authentication and authorization primitives for ZDS
// Core: the User and Session types, role-based access control, bcrypt password
// hashing, and self-contained JWT signing/verification.
//
// This package is pure (no DB or HTTP) — it defines the types and the crypto,
// while persistence and middleware live in the store and server packages that
// call it. Key entry points:
//
//   - auth.go: User/Session/Permission types and the static role→permission map;
//     HasPermission is the single RBAC decision function.
//   - password.go: HashPassword/CheckPassword (bcrypt, cost 12),
//     ValidatePasswordStrength, and random API-key/session-token generators.
//   - jwt.go: GenerateJWT/ValidateJWT using HMAC-SHA256. ValidateJWT recomputes
//     the HMAC over the header.payload and constant-time compares it, never
//     trusting the token's own "alg" field — so the classic alg-confusion /
//     "alg:none" forgeries fail by construction.
//
// Where to look if it breaks: a denied action that should be allowed is a
// rolePermissions table issue (auth.go); a rejected valid token is almost always
// a secret mismatch between signer and verifier (jwt.go).
package auth

import (
	"sort"
	"time"
)

// Role constants.
const (
	RoleAdmin   = "admin"
	RoleAnalyst = "analyst"
	RoleViewer  = "viewer"
	RoleAPIOnly = "api_only"
)

// Status constants.
const (
	StatusActive   = "active"
	StatusLocked   = "locked"
	StatusDisabled = "disabled"
)

// Resource constants.
const (
	ResourceAssets       = "assets"
	ResourceFindings     = "findings"
	ResourceIncidents    = "incidents"
	ResourceWorkflows    = "workflows"
	ResourceSettings     = "settings"
	ResourceUsers        = "users"
	ResourceReports      = "reports"
	ResourceEvents       = "events"
	ResourceEDR          = "edr"
	ResourcePatches      = "patches"
	ResourceAudit        = "audit"
	ResourceThreatIntel  = "threat_intel"
	ResourceIntegrations = "integrations"
	ResourceEASM         = "easm"
	ResourceITDR         = "itdr"
)

// Action constants.
const (
	ActionRead   = "read"
	ActionCreate = "create"
	ActionUpdate = "update"
	ActionDelete = "delete"
	ActionManage = "manage"
)

// User represents an authenticated user in the system.
type User struct {
	ID           int64
	TenantID     int64
	Email        string
	PasswordHash string
	DisplayName  string
	Role         string
	Status       string
	FailedLogins int
	LockedUntil  *time.Time
	LastLogin    *time.Time
	MFASecret    string
	MFAEnabled   bool
	APIKey       string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Permission represents a resource-action pair.
type Permission struct {
	Resource string
	Action   string
}

// Session represents an active user session.
type Session struct {
	ID        string
	UserID    int64
	TenantID  int64
	TokenHash string
	IPAddress string
	UserAgent string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// allResources is the complete list of resources in the system.
var allResources = []string{
	ResourceAssets, ResourceFindings, ResourceIncidents, ResourceWorkflows,
	ResourceSettings, ResourceUsers, ResourceReports, ResourceEvents,
	ResourceEDR, ResourcePatches, ResourceAudit, ResourceThreatIntel,
	ResourceIntegrations, ResourceEASM, ResourceITDR,
}

// rolePermissions maps each role to its allowed permissions.
var rolePermissions = map[string][]Permission{
	RoleAdmin: func() []Permission {
		perms := make([]Permission, 0, len(allResources))
		for _, r := range allResources {
			perms = append(perms, Permission{Resource: r, Action: ActionManage})
		}
		return perms
	}(),
	RoleAnalyst: {
		{ResourceAssets, ActionRead},
		{ResourceFindings, ActionRead},
		{ResourceFindings, ActionCreate},
		{ResourceFindings, ActionUpdate},
		{ResourceFindings, ActionDelete},
		{ResourceIncidents, ActionRead},
		{ResourceIncidents, ActionCreate},
		{ResourceIncidents, ActionUpdate},
		{ResourceIncidents, ActionDelete},
		{ResourceWorkflows, ActionRead},
		{ResourceWorkflows, ActionUpdate},
		{ResourceSettings, ActionRead},
		{ResourceReports, ActionRead},
		{ResourceEvents, ActionRead},
		{ResourceEvents, ActionCreate},
		{ResourceEvents, ActionUpdate},
		{ResourceEvents, ActionDelete},
		{ResourceEDR, ActionRead},
		{ResourceEDR, ActionCreate},
		{ResourceEDR, ActionUpdate},
		{ResourceEDR, ActionDelete},
		{ResourceThreatIntel, ActionRead},
		{ResourceThreatIntel, ActionCreate},
		{ResourceThreatIntel, ActionUpdate},
		{ResourceThreatIntel, ActionDelete},
		{ResourcePatches, ActionRead},
		{ResourcePatches, ActionCreate},
		{ResourcePatches, ActionUpdate},
		{ResourcePatches, ActionDelete},
		{ResourceEASM, ActionRead},
		{ResourceEASM, ActionCreate},
		{ResourceEASM, ActionUpdate},
		{ResourceEASM, ActionDelete},
		{ResourceITDR, ActionRead},
		{ResourceITDR, ActionCreate},
		{ResourceITDR, ActionUpdate},
		{ResourceITDR, ActionDelete},
		{ResourceIntegrations, ActionRead},
		{ResourceIntegrations, ActionCreate},
		{ResourceIntegrations, ActionUpdate},
		{ResourceIntegrations, ActionDelete},
		{ResourceAudit, ActionRead},
		{ResourceAudit, ActionCreate},
		{ResourceAudit, ActionUpdate},
		{ResourceAudit, ActionDelete},
	},
	RoleViewer: func() []Permission {
		perms := make([]Permission, 0, len(allResources))
		for _, r := range allResources {
			perms = append(perms, Permission{Resource: r, Action: ActionRead})
		}
		return perms
	}(),
	RoleAPIOnly: func() []Permission {
		perms := make([]Permission, 0, len(allResources))
		for _, r := range allResources {
			perms = append(perms, Permission{Resource: r, Action: ActionRead})
		}
		return perms
	}(),
}

// HasPermission checks whether the given role has permission to perform the
// specified action on the specified resource.
func HasPermission(role, resource, action string) bool {
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	for _, p := range perms {
		if p.Resource != resource {
			continue
		}
		if p.Action == ActionManage {
			return true
		}
		if p.Action == action {
			return true
		}
	}
	return false
}

// ValidRoles returns a sorted list of valid role strings.
func ValidRoles() []string {
	roles := make([]string, 0, len(rolePermissions))
	for r := range rolePermissions {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	return roles
}
