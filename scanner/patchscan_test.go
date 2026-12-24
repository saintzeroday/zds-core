package scanner

import "testing"

func TestParseMissingUpdates(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    int
		wantErr bool
	}{
		{
			name:  "array of updates",
			input: `[{"Title":"Update A","KBArticleID":"KB123","Severity":"Critical","Categories":"Security Updates","CVEs":"CVE-2026-1234","Reboot":true,"Size":1024,"ReleaseDate":"2026-05-01","IsDownloaded":false},{"Title":"Update B","KBArticleID":"KB456","Severity":"Important","Categories":"Updates","CVEs":"","Reboot":false,"Size":512,"ReleaseDate":"2026-04-01","IsDownloaded":true}]`,
			want:  2,
		},
		{
			name:  "single update (not array)",
			input: `{"Title":"Update A","KBArticleID":"KB789","Severity":"Moderate","Categories":"Security Updates","CVEs":"","Reboot":false,"Size":256,"ReleaseDate":"2026-03-01","IsDownloaded":false}`,
			want:  1,
		},
		{
			name:  "empty array",
			input: `[]`,
			want:  0,
		},
		{
			name:  "empty string",
			input: ``,
			want:  0,
		},
		{
			name:  "null",
			input: `null`,
			want:  0,
		},
		{
			name:    "invalid json",
			input:   `{not json}`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseMissingUpdates([]byte(tt.input))
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseMissingUpdates() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if len(got) != tt.want {
				t.Errorf("ParseMissingUpdates() = %d updates, want %d", len(got), tt.want)
			}
		})
	}
}

func TestParseInstalledUpdates(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    int
		wantErr bool
	}{
		{
			name:  "array of hotfixes",
			input: `[{"HotFixID":"KB5004330","Description":"Update","InstalledOn":"2021-08-07"},{"HotFixID":"KB5005039","Description":"Security Update","InstalledOn":"2021-08-07"}]`,
			want:  2,
		},
		{
			name:  "single hotfix",
			input: `{"HotFixID":"KB5004330","Description":"Update","InstalledOn":"2021-08-07"}`,
			want:  1,
		},
		{
			name:  "empty",
			input: ``,
			want:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseInstalledUpdates([]byte(tt.input))
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseInstalledUpdates() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if len(got) != tt.want {
				t.Errorf("ParseInstalledUpdates() = %d updates, want %d", len(got), tt.want)
			}
		})
	}
}

func TestMissingUpdatesToPatchEntries(t *testing.T) {
	updates := []MissingUpdate{
		{Title: "Critical Security Update", KBArticleID: "KB123", Severity: "Critical", Categories: "Security Updates", CVEs: "CVE-2026-1234", Reboot: true},
		{Title: "Important Update", KBArticleID: "KB456", Severity: "Important", Categories: "Updates", CVEs: "", Reboot: false},
		{Title: "Moderate Fix", KBArticleID: "KB789", Severity: "Moderate", Categories: "Security Updates,Critical Updates", CVEs: "CVE-2026-5678,CVE-2026-9012", Reboot: true},
		{Title: "Low Priority", KBArticleID: "KB000", Severity: "Low", Categories: "Driver Updates", CVEs: "", Reboot: false},
		{Title: "Unspecified", KBArticleID: "KB111", Severity: "Unspecified", Categories: "Other", CVEs: "", Reboot: false},
	}

	entries := MissingUpdatesToPatchEntries(updates, 1)
	if len(entries) != 5 {
		t.Fatalf("MissingUpdatesToPatchEntries() = %d entries, want 5", len(entries))
	}

	// Check severity mapping
	sevs := []string{"critical", "high", "medium", "low", "info"}
	for i, want := range sevs {
		if entries[i].Severity != want {
			t.Errorf("entries[%d].Severity = %q, want %q", i, entries[i].Severity, want)
		}
	}

	// Check category mapping
	if entries[3].Category != "driver" {
		t.Errorf("entries[3].Category = %q, want %q", entries[3].Category, "driver")
	}
	if entries[0].Category != "os" {
		t.Errorf("entries[0].Category = %q, want %q", entries[0].Category, "os")
	}

	// Check fields
	if entries[0].KBArticle != "KB123" {
		t.Errorf("entries[0].KBArticle = %q, want %q", entries[0].KBArticle, "KB123")
	}
	if entries[0].Vendor != "Microsoft" {
		t.Errorf("entries[0].Vendor = %q, want %q", entries[0].Vendor, "Microsoft")
	}
	if entries[0].OS != "windows" {
		t.Errorf("entries[0].OS = %q, want %q", entries[0].OS, "windows")
	}
	if !entries[0].RebootRequired {
		t.Error("entries[0].RebootRequired = false, want true")
	}
	if entries[0].Status != "available" {
		t.Errorf("entries[0].Status = %q, want %q", entries[0].Status, "available")
	}
}

func TestParseInstallResult(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		status string
	}{
		{
			name:   "installed",
			input:  `{"Status":"installed","ResultCode":2,"RebootRequired":true,"Message":"Installed 1 update(s)"}`,
			status: "installed",
		},
		{
			name:   "not found",
			input:  `{"Status":"not_found","ResultCode":0,"RebootRequired":false,"Message":"KB999 not found in pending updates"}`,
			status: "not_found",
		},
		{
			name:   "failed",
			input:  `{"Status":"failed","ResultCode":4,"RebootRequired":false,"Message":"Install task did not produce result"}`,
			status: "failed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseInstallResult([]byte(tt.input))
			if err != nil {
				t.Fatalf("ParseInstallResult() error = %v", err)
			}
			if got.Status != tt.status {
				t.Errorf("ParseInstallResult().Status = %q, want %q", got.Status, tt.status)
			}
		})
	}
}

func TestMapMsrcSeverity(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"Critical", "critical"},
		{"Important", "high"},
		{"Moderate", "medium"},
		{"Low", "low"},
		{"Unspecified", "info"},
		{"", "info"},
		{"CRITICAL", "critical"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := mapMsrcSeverity(tt.input); got != tt.want {
				t.Errorf("mapMsrcSeverity(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
