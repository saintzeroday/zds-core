package cyberark

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
			cfg:     vault.VaultConfig{Address: "https://cyberark.corp.local", Token: "ZDS-App"},
			wantErr: false,
		},
		{
			name:    "missing address",
			cfg:     vault.VaultConfig{Token: "ZDS-App"},
			wantErr: true,
		},
		{
			name:    "missing app id",
			cfg:     vault.VaultConfig{Address: "https://cyberark.corp.local"},
			wantErr: true,
		},
		{
			name:    "insecure tls",
			cfg:     vault.VaultConfig{Address: "https://cyberark.local", Token: "app", InsecureTLS: true},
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
			if p.Name() != "cyberark" {
				t.Errorf("Name() = %q, want %q", p.Name(), "cyberark")
			}
		})
	}
}

func TestGetCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/AIMWebService/api/Accounts") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		if q.Get("AppID") != "ZDS-App" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if q.Get("Safe") != "WinCreds" || q.Get("Object") != "DC01-Admin" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		resp := ccpResponse{
			Content:  "S3cur3P@ss!",
			UserName: "administrator",
			Address:  "CORP.LOCAL",
			Safe:     "WinCreds",
			Name:     "DC01-Admin",
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		appID:   "ZDS-App",
		client:  srv.Client(),
	}

	cred, err := p.GetCredential("WinCreds/DC01-Admin")
	if err != nil {
		t.Fatalf("GetCredential() error = %v", err)
	}
	if cred.Username != "administrator" {
		t.Errorf("Username = %q, want %q", cred.Username, "administrator")
	}
	if cred.Password != "S3cur3P@ss!" {
		t.Errorf("Password = %q, want %q", cred.Password, "S3cur3P@ss!")
	}
	if cred.Domain != "CORP.LOCAL" {
		t.Errorf("Domain = %q, want %q", cred.Domain, "CORP.LOCAL")
	}
	if cred.Source != "cyberark" {
		t.Errorf("Source = %q, want %q", cred.Source, "cyberark")
	}
}

func TestGetCredentialBadPath(t *testing.T) {
	p := &Provider{
		address: "https://cyberark.local",
		appID:   "app",
		client:  http.DefaultClient,
	}

	_, err := p.GetCredential("no-slash")
	if err == nil {
		t.Error("GetCredential() error = nil, want error for bad path format")
	}
}

func TestGetCredentialForbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("access denied"))
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		appID:   "bad-app",
		client:  srv.Client(),
	}

	_, err := p.GetCredential("Safe/Object")
	if err == nil {
		t.Error("GetCredential() error = nil, want error for 403")
	}
}

func TestGetCredentialNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("account not found"))
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		appID:   "app",
		client:  srv.Client(),
	}

	_, err := p.GetCredential("Safe/Missing")
	if err == nil {
		t.Error("GetCredential() error = nil, want error for 404")
	}
}

func TestListCredentialsNotSupported(t *testing.T) {
	p := &Provider{
		address: "https://cyberark.local",
		appID:   "app",
	}

	_, err := p.ListCredentials("prefix")
	if err == nil {
		t.Error("ListCredentials() error = nil, want error for unsupported")
	}
}

func TestGetCredentialURLEncoding(t *testing.T) {
	var gotURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL.RawQuery
		resp := ccpResponse{Content: "pass", UserName: "user"}
		json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := &Provider{
		address: srv.URL,
		appID:   "App With Spaces",
		client:  srv.Client(),
	}

	_, err := p.GetCredential("My Safe/My Object")
	if err != nil {
		t.Fatalf("GetCredential() error = %v", err)
	}
	if !strings.Contains(gotURL, "App+With+Spaces") {
		t.Errorf("URL query = %q, want AppID to be URL-encoded", gotURL)
	}
	if !strings.Contains(gotURL, "My+Safe") {
		t.Errorf("URL query = %q, want Safe to be URL-encoded", gotURL)
	}
}
