package datasec

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/saintzeroday/zds-core/internal/textutil"
)

// HashFile computes the SHA-256 hash of a file's contents.
func HashFile(path string) (string, error) {
	return textutil.FileSHA256(path)
}

// DefaultFIMPolicy returns the default set of monitored paths for the current
// operating system. Returning OS-appropriate paths avoids monitoring files that
// can never exist on the host (e.g. /etc/passwd on Windows), which would
// otherwise generate constant "missing" noise.
func DefaultFIMPolicy() FIMPolicy {
	if runtime.GOOS == "windows" {
		return FIMPolicy{
			Paths: []FIMPath{
				{
					Path:        `C:\Windows\System32\config\`,
					Recursive:   false,
					Criticality: "critical",
				},
				{
					Path:        `C:\Windows\System32\drivers\etc\hosts`,
					Recursive:   false,
					Criticality: "critical",
				},
				{
					Path:        `C:\Windows\System32\drivers\etc\`,
					Recursive:   false,
					Criticality: "high",
				},
				{
					Path:        `C:\Windows\System32\Tasks\`,
					Recursive:   true,
					Criticality: "high",
				},
			},
		}
	}
	// Unix-like (Linux, macOS).
	return FIMPolicy{
		Paths: []FIMPath{
			{
				Path:        "/etc/passwd",
				Recursive:   false,
				Criticality: "critical",
			},
			{
				Path:        "/etc/shadow",
				Recursive:   false,
				Criticality: "critical",
			},
			{
				Path:        "/etc/sudoers",
				Recursive:   false,
				Criticality: "critical",
			},
			{
				Path:        "/etc/ssh/sshd_config",
				Recursive:   false,
				Criticality: "critical",
			},
			{
				Path:        "/etc/",
				Recursive:   true,
				Criticality: "high",
				Excludes:    []string{"*.swp"},
			},
		},
	}
}

// ClassifyFIMSeverity returns a severity level based on the path and action
// matched against the provided FIM policy.
func ClassifyFIMSeverity(path string, action string, policy FIMPolicy) string {
	bestSeverity := ""

	for _, p := range policy.Paths {
		if matchesPolicy(path, p) {
			switch p.Criticality {
			case "critical":
				return "critical"
			case "high":
				if bestSeverity != "critical" {
					bestSeverity = "high"
				}
			case "medium":
				if bestSeverity == "" || bestSeverity == "low" {
					bestSeverity = "medium"
				}
			case "low":
				if bestSeverity == "" {
					bestSeverity = "low"
				}
			}
		}
	}

	if bestSeverity == "" {
		bestSeverity = "medium"
	}

	// Deleted files in critical paths bump to critical.
	if action == "deleted" && bestSeverity == "high" {
		bestSeverity = "critical"
	}

	return bestSeverity
}

// matchesPolicy checks if a file path matches a policy path entry.
func matchesPolicy(filePath string, p FIMPath) bool {
	cleanFile := filepath.Clean(filePath)
	cleanPolicy := filepath.Clean(p.Path)

	// Exact match.
	if cleanFile == cleanPolicy {
		return true
	}

	// For recursive policies, check if file is under the policy directory.
	if p.Recursive {
		dir := cleanPolicy
		if !strings.HasSuffix(dir, string(filepath.Separator)) {
			dir += string(filepath.Separator)
		}
		if strings.HasPrefix(cleanFile, dir) {
			return true
		}
	}

	// For directory policies (non-recursive), check direct children.
	if strings.HasSuffix(p.Path, "/") || strings.HasSuffix(p.Path, `\`) {
		dir := cleanPolicy
		if filepath.Dir(cleanFile) == dir {
			return true
		}
	}

	return false
}
