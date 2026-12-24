package feed

import (
	"os"
	"testing"
)

func TestParseEOLProduct(t *testing.T) {
	data := []byte(`[
		{"cycle": "122", "releaseDate": "2024-02-20", "eol": "2024-05-21", "latest": "122.0.6261.128", "lts": false},
		{"cycle": "121", "releaseDate": "2024-01-23", "eol": "2024-02-20", "latest": "121.0.6167.184", "lts": false}
	]`)

	cycles, err := ParseEOLProduct(data)
	if err != nil {
		t.Fatalf("ParseEOLProduct() error = %v", err)
	}
	if len(cycles) != 2 {
		t.Fatalf("ParseEOLProduct() returned %d, want 2", len(cycles))
	}
	if cycles[0].Cycle != "122" {
		t.Errorf("Cycle = %q, want %q", cycles[0].Cycle, "122")
	}
	if cycles[0].EOL != "2024-05-21" {
		t.Errorf("EOL = %q, want %q", cycles[0].EOL, "2024-05-21")
	}
}

func TestParseEOLProduct_BoolEOL(t *testing.T) {
	data := []byte(`[
		{"cycle": "133", "eol": false, "lts": false},
		{"cycle": "100", "eol": true, "lts": false}
	]`)

	cycles, err := ParseEOLProduct(data)
	if err != nil {
		t.Fatalf("ParseEOLProduct() error = %v", err)
	}
	if cycles[0].EOL != "" {
		t.Errorf("cycle 133 EOL = %q, want empty (not EOL)", cycles[0].EOL)
	}
	if cycles[1].EOL != "true" {
		t.Errorf("cycle 100 EOL = %q, want %q", cycles[1].EOL, "true")
	}
}

func TestParseEOLProduct_ExtendedSupport(t *testing.T) {
	data := []byte(`[
		{"cycle": "2022", "eol": "2026-10-13", "extendedSupport": "2031-10-14", "lts": true}
	]`)

	cycles, _ := ParseEOLProduct(data)
	if cycles[0].ExtendedSupport != "2031-10-14" {
		t.Errorf("ExtendedSupport = %q, want %q", cycles[0].ExtendedSupport, "2031-10-14")
	}
}

func TestParseEOLBundle(t *testing.T) {
	data, err := os.ReadFile("../fixtures/eol_products.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	bundle, err := ParseEOLBundle(data)
	if err != nil {
		t.Fatalf("ParseEOLBundle() error = %v", err)
	}
	if len(bundle) != 4 {
		t.Fatalf("ParseEOLBundle() returned %d products, want 4", len(bundle))
	}
	if len(bundle["google-chrome"]) != 3 {
		t.Errorf("google-chrome cycles = %d, want 3", len(bundle["google-chrome"]))
	}
	if len(bundle["windows-server"]) != 3 {
		t.Errorf("windows-server cycles = %d, want 3", len(bundle["windows-server"]))
	}
}

func TestMapProductSlug(t *testing.T) {
	tests := []struct {
		name     string
		wantSlug string
		wantStrat string
	}{
		{"Google Chrome", "google-chrome", "major"},
		{"Mozilla Firefox", "firefox", "major"},
		{"Microsoft Windows Server 2022 Standard", "windows-server", "year"},
		{"Windows Server 2019", "windows-server", "year"},
		{"Python", "python", "major.minor"},
		{"OpenSSH", "openssh", "major.minor"},
		{"Unknown Software", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			slug, strat := MapProductSlug(tt.name)
			if slug != tt.wantSlug {
				t.Errorf("MapProductSlug(%q) slug = %q, want %q", tt.name, slug, tt.wantSlug)
			}
			if strat != tt.wantStrat {
				t.Errorf("MapProductSlug(%q) strategy = %q, want %q", tt.name, strat, tt.wantStrat)
			}
		})
	}
}

func TestExtractCycle(t *testing.T) {
	tests := []struct {
		version  string
		strategy string
		want     string
	}{
		{"122.0.6261.112", "major", "122"},
		{"121.0.6167.184", "major", "121"},
		{"3.12.9", "major.minor", "3.12"},
		{"3.8.20", "major.minor", "3.8"},
		{"Microsoft Windows Server 2022 Standard", "year", "2022"},
		{"2019 Datacenter", "year", "2019"},
		{"8.0.36", "major.minor", "8.0"},
		{"16", "major", "16"},
		{"", "major", ""},
	}

	for _, tt := range tests {
		t.Run(tt.version+"_"+tt.strategy, func(t *testing.T) {
			got := ExtractCycle(tt.version, tt.strategy)
			if got != tt.want {
				t.Errorf("ExtractCycle(%q, %q) = %q, want %q", tt.version, tt.strategy, got, tt.want)
			}
		})
	}
}

func TestMatchCycle(t *testing.T) {
	cycles := []EOLCycle{
		{Cycle: "122", EOL: "2024-05-21"},
		{Cycle: "121", EOL: "2024-02-20"},
		{Cycle: "120", EOL: "2024-01-23"},
	}

	got := MatchCycle("121", cycles)
	if got == nil {
		t.Fatal("MatchCycle(121) = nil, want cycle")
	}
	if got.EOL != "2024-02-20" {
		t.Errorf("EOL = %q, want %q", got.EOL, "2024-02-20")
	}

	got = MatchCycle("999", cycles)
	if got != nil {
		t.Errorf("MatchCycle(999) = %v, want nil", got)
	}
}

func TestFetchEOLBundle_File(t *testing.T) {
	bundle, source, err := FetchEOLBundle("../fixtures/eol_products.json", nil)
	if err != nil {
		t.Fatalf("FetchEOLBundle() error = %v", err)
	}
	if len(bundle) != 4 {
		t.Errorf("FetchEOLBundle() returned %d products, want 4", len(bundle))
	}
	if source != "../fixtures/eol_products.json" {
		t.Errorf("source = %q, want file path", source)
	}
}

func TestFetchEOLBundle_FileNotFound(t *testing.T) {
	_, _, err := FetchEOLBundle("/nonexistent/path.json", nil)
	if err == nil {
		t.Error("FetchEOLBundle(nonexistent) error = nil, want error")
	}
}

func TestParseEOLBundle_InvalidJSON(t *testing.T) {
	_, err := ParseEOLBundle([]byte(`not json`))
	if err == nil {
		t.Error("ParseEOLBundle(invalid) error = nil, want error")
	}
}
