package model

import "time"

// PatchPolicy defines auto-approval and scheduling rules.
type PatchPolicy struct {
	ID                int64     `json:"id"`
	TenantID          int64     `json:"tenant_id"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	OSFilter          string    `json:"os_filter"`           // "windows", "linux", "darwin", "all"
	CategoryFilter    string    `json:"category_filter"`     // "os", "third_party", "all"
	SeverityFilter    string    `json:"severity_filter"`     // "critical", "high", "all"
	AutoApprove       bool      `json:"auto_approve"`
	ApprovalDelayDays int       `json:"approval_delay_days"` // days to wait before auto-approve
	MaintenanceWindow string    `json:"maintenance_window"`  // cron expression for when patches can be applied
	RebootPolicy      string    `json:"reboot_policy"`       // "never", "if_required", "always"
	Enabled           bool      `json:"enabled"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// PatchEntry represents a known available patch/update.
type PatchEntry struct {
	ID               int64      `json:"id"`
	TenantID         int64      `json:"tenant_id"`
	PackageName      string     `json:"package_name"`      // e.g. "Google Chrome", "openssl"
	Vendor           string     `json:"vendor"`
	CurrentVersion   string     `json:"current_version"`   // installed version
	AvailableVersion string     `json:"available_version"` // latest available
	OS               string     `json:"os"`                // "windows", "linux", "darwin"
	Category         string     `json:"category"`          // "os", "third_party", "driver", "firmware"
	Severity         string     `json:"severity"`          // "critical", "high", "medium", "low", "info"
	CVEs             string     `json:"cves"`              // comma-separated CVE IDs fixed by this patch
	KBArticle        string     `json:"kb_article"`        // Windows KB number
	ReleaseDate      string     `json:"release_date"`
	RebootRequired   bool       `json:"reboot_required"`
	Status           string     `json:"status"` // "available", "approved", "deployed", "installed", "failed", "excluded"
	ApprovedAt       *time.Time `json:"approved_at,omitempty"`
	ApprovedBy       string     `json:"approved_by"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// PatchDeployment tracks a patch pushed to a specific asset.
type PatchDeployment struct {
	ID           int64      `json:"id"`
	TenantID     int64      `json:"tenant_id"`
	PatchID      int64      `json:"patch_id"`
	AssetID      int64      `json:"asset_id"`
	AgentID      string     `json:"agent_id"`  // ZDS agent UUID
	Status       string     `json:"status"`    // "pending", "downloading", "installing", "installed", "failed", "cancelled"
	ErrorMsg     string     `json:"error_msg"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
	RebootNeeded bool       `json:"reboot_needed"`
	PreSnapshot  string     `json:"pre_snapshot"`  // hash of pre-patch state
	PostSnapshot string     `json:"post_snapshot"` // hash of post-patch state
	CreatedAt    time.Time  `json:"created_at"`
}

// PatchStats holds aggregate patch statistics.
type PatchStats struct {
	TotalPatches      int `json:"total_patches"`
	PendingApproval   int `json:"pending_approval"`
	Approved          int `json:"approved"`
	Deployed          int `json:"deployed"`
	Installed         int `json:"installed"`
	Failed            int `json:"failed"`
	CriticalPending   int `json:"critical_pending"`
	AssetsNeedPatches int `json:"assets_need_patches"`
	FullyPatched      int `json:"fully_patched"`
}
