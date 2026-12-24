package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

// normalizePin strips an optional "sha256:" prefix and lowercases a hex pin.
func normalizePin(pin string) string {
	pin = strings.TrimSpace(pin)
	pin = strings.TrimPrefix(pin, "sha256:")
	return strings.ToLower(pin)
}

// agentTLSConfig builds the agent's TLS config. When a server pin is set, the
// agent verifies the server's leaf certificate SHA-256 matches the pin — a MITM
// presenting a forged cert won't match, so the connection is rejected. Pinning
// works with self-signed server certs (trust is by pin, not CA chain), so the
// insecure path is never needed once a pin is bound. Falls back to system CA
// verification, or InsecureSkipVerify only when explicitly opted in without a pin.
func agentTLSConfig(insecure bool, pin string, clientCert *tls.Certificate) *tls.Config {
	pin = normalizePin(pin)
	var cfg *tls.Config
	switch {
	case pin != "":
		cfg = &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // verified by pin in VerifyPeerCertificate (stricter than CA-chain trust)
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("server presented no certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				got := hex.EncodeToString(sum[:])
				if got != pin {
					return fmt.Errorf("server cert pin mismatch: got %s, want %s", got, pin)
				}
				return nil
			},
		}
	case insecure:
		cfg = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // user opt-in for self-signed without a pin
	default:
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS13
	// Present our enrollment-issued client cert (mTLS) so the server identifies
	// this agent by certificate, not by the shared key.
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	return cfg
}

// agentHTTPClient returns an *http.Client wired with agentTLSConfig.
func agentHTTPClient(insecure bool, pin string, clientCert *tls.Certificate) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: agentTLSConfig(insecure, pin, clientCert)}}
}
