package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/saintzeroday/zds-core/api"
)

func TestNormalizePin(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"AABBCC", "aabbcc"},
		{"sha256:AABBCC", "aabbcc"},
		{"  sha256:aabbcc  ", "aabbcc"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := normalizePin(tt.input); got != tt.want {
			t.Errorf("normalizePin(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

// TestServerCertPinning proves the MITM defense: an agent that pins the server's
// real cert connects, and one given the wrong pin is rejected at the TLS layer.
func TestServerCertPinning(t *testing.T) {
	certPEM, keyPEM, err := api.GenerateSelfSignedCert("127.0.0.1", "localhost")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert() error = %v", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair() error = %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	sum := sha256.Sum256(cert.Certificate[0])
	correctPin := hex.EncodeToString(sum[:])
	wrongPin := "0000000000000000000000000000000000000000000000000000000000000000"

	// Correct pin -> connection succeeds.
	resp, err := agentHTTPClient(false, correctPin, nil).Get(srv.URL)
	if err != nil {
		t.Fatalf("correct pin: unexpected error = %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("correct pin: status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	// Wrong pin -> connection rejected (MITM defense).
	if _, err := agentHTTPClient(false, wrongPin, nil).Get(srv.URL); err == nil {
		t.Error("wrong pin: expected connection to be rejected, got nil error")
	}

	// The server's advertised pin matches what the agent computes.
	if api.CertPinFromPEM(certPEM) != correctPin {
		t.Errorf("CertPinFromPEM = %q, want %q", api.CertPinFromPEM(certPEM), correctPin)
	}
}
