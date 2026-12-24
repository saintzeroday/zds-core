package api

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestMTLSClientCertIdentity proves per-agent cert identity: an agent presenting
// its issued cert reaches its own endpoint, is rejected on another agent's
// endpoint (CN mismatch), is rejected with no cert, and a cert from a different
// CA fails the handshake outright.
func TestMTLSClientCertIdentity(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateCA() error = %v", err)
	}
	certPEM, keyPEM, fp, err := ca.IssueClientCert("agent-123")
	if err != nil {
		t.Fatalf("IssueClientCert() error = %v", err)
	}
	if fp == "" {
		t.Error("IssueClientCert() returned empty fingerprint")
	}
	agentCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair() error = %v", err)
	}

	s := &Server{ca: ca}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/agents/{id}/x", s.requireAgentCert(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientCAs: ca.Pool(), ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	defer srv.Close()

	// Helper: a FRESH client per call (no connection reuse) that trusts the test
	// server, optionally presenting a client cert.
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	clientWith := func(cert *tls.Certificate) *http.Client {
		tlsc := &tls.Config{RootCAs: pool}
		if cert != nil {
			tlsc.Certificates = []tls.Certificate{*cert}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsc, DisableKeepAlives: true}}
	}

	// Own endpoint with valid cert -> 200.
	resp, err := clientWith(&agentCert).Get(srv.URL + "/api/v1/agents/agent-123/x")
	if err != nil {
		t.Fatalf("valid cert own endpoint: error = %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("valid cert own endpoint: status = %d, want 200", resp.StatusCode)
	}

	// Another agent's endpoint with this cert -> 403 (CN mismatch).
	resp, err = clientWith(&agentCert).Get(srv.URL + "/api/v1/agents/agent-999/x")
	if err != nil {
		t.Fatalf("cert mismatch: error = %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cert mismatch: status = %d, want 403", resp.StatusCode)
	}

	// No client cert -> 403 (mTLS requires one).
	resp, err = clientWith(nil).Get(srv.URL + "/api/v1/agents/agent-123/x")
	if err != nil {
		t.Fatalf("no cert: error = %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("no cert: status = %d, want 403", resp.StatusCode)
	}

	// Cert from a different CA -> TLS handshake fails (untrusted).
	otherCA, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatalf("second LoadOrCreateCA() error = %v", err)
	}
	oc, ok, _, err := otherCA.IssueClientCert("agent-123")
	if err != nil {
		t.Fatalf("other CA IssueClientCert() error = %v", err)
	}
	foreign, err := tls.X509KeyPair(oc, ok)
	if err != nil {
		t.Fatalf("foreign X509KeyPair() error = %v", err)
	}
	if _, err := clientWith(&foreign).Get(srv.URL + "/api/v1/agents/agent-123/x"); err == nil {
		t.Error("foreign CA cert: expected handshake failure, got nil error")
	}
}
