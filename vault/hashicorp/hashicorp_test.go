package hashicorp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/saintzeroday/zds-core/vault"
)

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		cfg     vault.VaultConfig
		wantErr bool
	}{
		{
			name:    "valid config",
			cfg:     vault.VaultConfig{Address: "https://vault.example.com", Token: "s.abc123"},
			wantErr: false,
		},
		{
			name:    "missing address",
			cfg:     vault.VaultConfig{Token: "s.abc123"},
			wantErr: true,
		},
		{
			name:    "missing token",
			cfg:     vault.VaultConfig{Address: "https://vault.example.com"},
			wantErr: true,
		},
		{
			name:    "insecure tls",
			cfg:     vault.VaultConfig{Address: "https://vault.local", Token: "t", InsecureTLS: true},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(tt.cfg)
			if tt.wantErr {
				if err == nil {
					t.Error("New() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			if p.Name() != "hashicorp" {
				t.Errorf("Name() = %q, want %q", p.Name(), "hashicorp")
			}
		})
	}
}

func TestGetCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "test-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/v1/secret/data/creds/dc01" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		resp := kvResponse{}
		resp.Data.Data = map[string]interface{}{
			"username":   "admin",
			"password":   "P@ss123",
			"domain":     "CORP.LOCAL",
			"expires_at": "2026-12-31T00:00:00Z",
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		token:   "test-token",
		mount:   "secret",
		client:  srv.Client(),
	}

	cred, err := p.GetCredential("creds/dc01")
	if err != nil {
		t.Fatalf("GetCredential() error = %v", err)
	}
	if cred.Username != "admin" {
		t.Errorf("Username = %q, want %q", cred.Username, "admin")
	}
	if cred.Password != "P@ss123" {
		t.Errorf("Password = %q, want %q", cred.Password, "P@ss123")
	}
	if cred.Domain != "CORP.LOCAL" {
		t.Errorf("Domain = %q, want %q", cred.Domain, "CORP.LOCAL")
	}
	if cred.Source != "hashicorp" {
		t.Errorf("Source = %q, want %q", cred.Source, "hashicorp")
	}
	if cred.ExpiresAt.Year() != 2026 {
		t.Errorf("ExpiresAt.Year() = %d, want 2026", cred.ExpiresAt.Year())
	}
}

func TestGetCredentialNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("not found"))
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		token:   "t",
		mount:   "secret",
		client:  srv.Client(),
	}

	_, err := p.GetCredential("missing/path")
	if err == nil {
		t.Error("GetCredential() error = nil, want error for 404")
	}
}

func TestGetCredentialForbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("permission denied"))
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		token:   "bad-token",
		mount:   "secret",
		client:  srv.Client(),
	}

	_, err := p.GetCredential("creds/dc01")
	if err == nil {
		t.Error("GetCredential() error = nil, want error for 403")
	}
}

func TestListCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "LIST" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("X-Vault-Token") != "test-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		resp := listResponse{}
		resp.Data.Keys = []string{"dc01", "dc02", "web01"}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		token:   "test-token",
		mount:   "secret",
		client:  srv.Client(),
	}

	keys, err := p.ListCredentials("creds/")
	if err != nil {
		t.Fatalf("ListCredentials() error = %v", err)
	}
	if len(keys) != 3 {
		t.Fatalf("ListCredentials() len = %d, want 3", len(keys))
	}
	if keys[0] != "dc01" {
		t.Errorf("keys[0] = %q, want %q", keys[0], "dc01")
	}
}

func TestListCredentials404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		token:   "t",
		mount:   "secret",
		client:  srv.Client(),
	}

	keys, err := p.ListCredentials("empty/")
	if err != nil {
		t.Fatalf("ListCredentials() error = %v", err)
	}
	if keys != nil {
		t.Errorf("ListCredentials() = %v, want nil for 404", keys)
	}
}

func TestNamespaceHeader(t *testing.T) {
	var gotNamespace string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotNamespace = r.Header.Get("X-Vault-Namespace")
		resp := kvResponse{}
		resp.Data.Data = map[string]interface{}{"username": "u", "password": "p"}
		json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := &Provider{
		address:   srv.URL,
		token:     "t",
		namespace: "team/security",
		mount:     "secret",
		client:    srv.Client(),
	}

	_, err := p.GetCredential("creds/test")
	if err != nil {
		t.Fatalf("GetCredential() error = %v", err)
	}
	if gotNamespace != "team/security" {
		t.Errorf("X-Vault-Namespace = %q, want %q", gotNamespace, "team/security")
	}
}
