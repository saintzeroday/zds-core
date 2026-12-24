package feed

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const epssSafetyCSV = "cve,epss,percentile\nCVE-2026-1234,0.25,0.5\n"

func TestEPSSSafety_InvalidRows(t *testing.T) {
	rows := []string{
		"CVE-2026-1234,NaN,0.5", "CVE-2026-1234,0.5,NaN",
		"CVE-2026-1234,Inf,0.5", "CVE-2026-1234,0.5,-Inf",
		"CVE-2026-1234,-0.01,0.5", "CVE-2026-1234,1.01,0.5",
		"CVE-2026-1234,0.5,-0.01", "CVE-2026-1234,0.5,1.01",
		"CVE-2026-1234,invalid,0.5", "CVE-2026-1234,0.5,invalid",
		"CVE-BAD,0.5,0.5", "CVE-2026-123,0.5,0.5",
		"CVE-2026-1234suffix,0.5,0.5", "cve-2026-1234,0.5,0.5",
		"CVE-2026-1234,0.5", "CVE-2026-1234,0.5,0.5,extra",
	}
	for _, row := range rows {
		t.Run(row, func(t *testing.T) {
			records, err := ParseEPSSCSV([]byte(row + "\n" + epssSafetyCSV))
			if err != nil || len(records) != 1 {
				t.Fatalf("parse = %d records, %v, want one valid record", len(records), err)
			}
			if records[0].Score != 0.25 || records[0].Percentile != 0.5 {
				t.Errorf("record = %+v, want valid fixture", records[0])
			}
		})
	}
	t.Run("boundaries and whitespace", func(t *testing.T) {
		records, err := ParseEPSSCSV([]byte("CVE-2026-1234, 0 , 1 \nCVE-2026-12345,1,0\n"))
		if err != nil || len(records) != 2 {
			t.Fatalf("parse = %d records, %v", len(records), err)
		}
	})
	t.Run("broken csv discards partial results", func(t *testing.T) {
		records, err := ParseEPSSCSV([]byte(epssSafetyCSV + "\"unterminated"))
		if err == nil || records != nil {
			t.Errorf("parse = %d records, %v, want failure without partial records", len(records), err)
		}
	})
}

func TestEPSSSafety_RecordAndByteLimits(t *testing.T) {
	data := "CVE-2026-1234,0.5,0.5\nCVE-2026-1235,0.5,0.5\n"
	records, err := parseEPSSCSV(strings.NewReader(data), 2)
	if err != nil || len(records) != 2 {
		t.Fatalf("at cap = %d records, %v", len(records), err)
	}
	records, err = parseEPSSCSV(strings.NewReader(data), 1)
	if err == nil || records != nil {
		t.Errorf("over cap = %d records, %v, want error without partial results", len(records), err)
	}
	records, err = ParseEPSSCSV(make([]byte, maxFeedBodyBytes+1))
	if err == nil || records != nil {
		t.Errorf("over byte cap = %d records, %v, want error", len(records), err)
	}
}

func epssSafetyGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func TestEPSSSafety_LocalGzip(t *testing.T) {
	valid := epssSafetyGzip(t, []byte(epssSafetyCSV))
	corrupt := append([]byte(nil), valid...)
	corrupt[len(corrupt)-8] ^= 0xff // CRC corruption after otherwise valid CSV
	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{"scores.csv", []byte(epssSafetyCSV), false},
		{"scores.csv.gz", valid, false},
		{"magic-without-extension", valid, false},
		{"truncated.csv.gz", valid[:len(valid)-4], true},
		{"corrupt.csv.gz", corrupt, true},
		{"invalid.csv.gz", []byte("not gzip"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.name)
			if err := os.WriteFile(path, tt.data, 0600); err != nil {
				t.Fatal(err)
			}
			records, source, err := FetchEPSS(path)
			if (err != nil) != tt.wantErr {
				t.Fatalf("fetch error = %v, want error %v", err, tt.wantErr)
			}
			if tt.wantErr {
				if records != nil {
					t.Error("failed fetch returned partial records")
				}
			} else if len(records) != 1 || source != path {
				t.Errorf("fetch = %d records, source %q, want one record from fixture", len(records), source)
			}
		})
	}
}

func TestEPSSSafety_LocalFileLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.csv")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	err = f.Truncate(maxFeedBodyBytes + 1)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	records, _, err := FetchEPSS(path)
	if err == nil || records != nil {
		t.Errorf("fetch = %d records, %v, want bounded-read failure", len(records), err)
	}
}

func TestEPSSSafety_GzipExpansionLimit(t *testing.T) {
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	chunk := bytes.Repeat([]byte{' '}, 32<<10)
	for written := 0; written <= maxFeedBodyBytes; written += len(chunk) {
		if _, err := w.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bomb.csv.gz")
	if err := os.WriteFile(path, compressed.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	records, _, err := FetchEPSS(path)
	if err == nil || records != nil || !strings.Contains(err.Error(), "byte cap") {
		t.Errorf("gzip expansion = %d records, %v, want byte-cap failure", len(records), err)
	}
}

type epssSafetyTransport func(*http.Request) (*http.Response, error)

func (f epssSafetyTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type epssSafetyZeros struct{}

func (epssSafetyZeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestEPSSSafety_NetworkBodyLimits(t *testing.T) {
	valid := epssSafetyGzip(t, []byte(epssSafetyCSV))
	tests := []struct {
		name      string
		body      func() io.Reader
		wantError string
	}{
		{"compressed cap", func() io.Reader { return io.LimitReader(epssSafetyZeros{}, maxFeedBodyBytes+1) }, "byte cap"},
		{"truncated gzip", func() io.Reader { return bytes.NewReader(valid[:len(valid)-4]) }, "unexpected EOF"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previous := epssClient
			client := *epssClient
			client.Transport = epssSafetyTransport(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(tt.body()), Request: req}, nil
			})
			epssClient = &client
			t.Cleanup(func() { epssClient = previous })
			records, _, err := FetchEPSS("")
			if err == nil || records != nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("fetch = %d records, %v, want %q failure without partial records", len(records), err, tt.wantError)
			}
		})
	}
}

func TestEPSSSafety_RedirectPolicy(t *testing.T) {
	valid := epssSafetyGzip(t, []byte(epssSafetyCSV))
	tests := []struct {
		name, location string
		wantErr        bool
		wantRequests   int
	}{
		{"relative dated file", "epss_scores-2026-09-08.csv.gz", false, 2},
		{"exact https host", "https://epss.empiricalsecurity.com/dated.csv.gz", false, 2},
		{"unapproved host", "https://example.invalid/dated.csv.gz", true, 1},
		{"suffix lookalike", "https://epss.empiricalsecurity.com.example.invalid/file", true, 1},
		{"http downgrade", "http://epss.empiricalsecurity.com/file", true, 1},
		{"alternate port", "https://epss.empiricalsecurity.com:8443/file", true, 1},
		{"userinfo", "https://synthetic:fixture@epss.empiricalsecurity.com/file", true, 1},
		{"redirect loop", epssURL, true, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previous := epssClient
			client := *epssClient
			requests := 0
			client.Transport = epssSafetyTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Header.Get("Authorization") != "" || req.Header.Get("apiKey") != "" || req.Header.Get("Cookie") != "" {
					return nil, fmt.Errorf("credentials reached EPSS transport")
				}
				if requests == 1 || tt.name == "redirect loop" {
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {tt.location}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(valid)), Request: req}, nil
			})
			epssClient = &client
			t.Cleanup(func() { epssClient = previous })
			records, source, err := FetchEPSS("")
			if (err != nil) != tt.wantErr {
				t.Fatalf("fetch error = %v, want error %v", err, tt.wantErr)
			}
			if requests != tt.wantRequests {
				t.Errorf("requests = %d, want %d", requests, tt.wantRequests)
			}
			if !tt.wantErr && (len(records) != 1 || source != epssURL) {
				t.Errorf("fetch = %d records from %q, want fixture and canonical source", len(records), source)
			}
			if tt.wantErr && records != nil {
				t.Error("refused redirect returned records")
			}
		})
	}
}

func TestEPSSSafety_RedirectClearsHeaders(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://epss.empiricalsecurity.com/dated.csv.gz", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "synthetic")
	req.Header.Set("apiKey", "synthetic")
	req.Header.Set("Cookie", "synthetic")
	req.Header.Set("Referer", "https://example.invalid/")
	if err := epssClient.CheckRedirect(req, []*http.Request{req}); err != nil {
		t.Fatal(err)
	}
	if len(req.Header) != 0 {
		t.Errorf("redirect retained headers: %v", req.Header)
	}
	if err := feedClient.CheckRedirect(req, []*http.Request{req}); err != http.ErrUseLastResponse {
		t.Errorf("shared client redirect policy = %v, want unchanged refusal", err)
	}
}
