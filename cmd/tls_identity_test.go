package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/api"
)

func TestServerCertPersistsAcrossRestarts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	hosts := []string{"localhost", "127.0.0.1"}

	cert1, key1, created, _, err := loadOrCreateServerCert(dir, hosts, false)
	if err != nil || !created {
		t.Fatalf("first loadOrCreateServerCert() created=%v err=%v; want new identity", created, err)
	}
	cert2, key2, created, warnings, err := loadOrCreateServerCert(dir, hosts, false)
	if err != nil || created {
		t.Fatalf("second loadOrCreateServerCert() created=%v err=%v; want reuse", created, err)
	}
	if !bytes.Equal(cert1, cert2) || !bytes.Equal(key1, key2) {
		t.Error("identity changed between runs, want identical cert and key")
	}
	if api.CertPinFromPEM(cert1) != api.CertPinFromPEM(cert2) {
		t.Error("pin changed between runs")
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, "server.key"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("server.key mode = %o, want 600", fi.Mode().Perm())
		}
	}
}

func TestServerCertRegenerateChangesPin(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	cert1, _, _, _, err := loadOrCreateServerCert(dir, []string{"localhost"}, false)
	if err != nil {
		t.Fatal(err)
	}
	cert2, _, created, _, err := loadOrCreateServerCert(dir, []string{"localhost"}, true)
	if err != nil || !created {
		t.Fatalf("regenerate created=%v err=%v; want new identity", created, err)
	}
	if api.CertPinFromPEM(cert1) == api.CertPinFromPEM(cert2) {
		t.Error("regenerate kept the same pin, want a new one")
	}
}

func TestServerCertWarnsOnMissingHost(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	if _, _, _, _, err := loadOrCreateServerCert(dir, []string{"localhost"}, false); err != nil {
		t.Fatal(err)
	}
	_, _, created, warnings, err := loadOrCreateServerCert(dir, []string{"localhost", "zds.example.com"}, false)
	if err != nil || created {
		t.Fatalf("created=%v err=%v; want existing identity kept", created, err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "zds.example.com") {
		t.Errorf("warnings = %v, want one about zds.example.com", warnings)
	}
}

func TestServerCertRejectsCorruptIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	if _, _, _, _, err := loadOrCreateServerCert(dir, []string{"localhost"}, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := loadOrCreateServerCert(dir, []string{"localhost"}, false); err == nil {
		t.Error("loadOrCreateServerCert() with corrupt key error = nil, want error")
	}
}
