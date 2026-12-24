package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// CA is the per-server certificate authority used to issue each agent its own
// client certificate at enrollment. The agent then presents that cert on every
// connection, so the server identifies agents cryptographically (not by a shared
// key) and a stolen enrollment key can't impersonate the fleet. One-way trust:
// the CA signs agent certs; agents never sign anything.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
}

// LoadOrCreateCA loads the CA cert/key from dir (ca-cert.pem / ca-key.pem) or
// generates and persists a new one. The key is written 0600.
func LoadOrCreateCA(dir string) (*CA, error) {
	certPath := filepath.Join(dir, "ca-cert.pem")
	keyPath := filepath.Join(dir, "ca-key.pem")

	if cb, err := os.ReadFile(certPath); err == nil {
		kb, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("reading CA key: %w", err)
		}
		cblock, _ := pem.Decode(cb)
		kblock, _ := pem.Decode(kb)
		if cblock == nil || kblock == nil {
			return nil, fmt.Errorf("malformed CA PEM in %s", dir)
		}
		cert, err := x509.ParseCertificate(cblock.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing CA cert: %w", err)
		}
		key, err := x509.ParseECPrivateKey(kblock.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing CA key: %w", err)
		}
		return &CA{cert: cert, key: key, certPEM: cb}, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "zds-core agent CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key, certPEM: certPEM}, nil
}

// IssueClientCert mints a client certificate with the given common name (the
// agent ID) signed by the CA. Returns the cert and key as PEM, plus the cert's
// SHA-256 fingerprint to bind at enrollment.
func (c *CA) IssueClientCert(commonName string) (certPEM, keyPEM []byte, fingerprint string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, nil, "", err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, "", err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	return certPEM, keyPEM, CertPinSHA256(der), nil
}

// Pool returns a cert pool containing the CA cert, for verifying agent client
// certificates during the TLS handshake.
func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

// CertPEM returns the CA certificate in PEM form (handed to agents at enrollment).
func (c *CA) CertPEM() []byte { return c.certPEM }

// WithMTLS enables per-agent client-certificate identity. Use with WithTLS: the
// server issues each agent a client cert at enrollment and verifies it on every
// connection.
func WithMTLS(ca *CA) Option { return func(s *Server) { s.ca = ca } }

// MTLSEnabled reports whether per-agent client-cert identity is active.
func (s *Server) MTLSEnabled() bool { return s.ca != nil }

// verifiedAgentCN returns the common name from the peer's verified client
// certificate, or "" if none was presented/verified.
func verifiedAgentCN(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	return r.TLS.VerifiedChains[0][0].Subject.CommonName
}

// agentCertMatches reports whether the request's verified client-cert CN matches
// agentID. Used by endpoints that take the agent id from the REQUEST BODY (e.g.
// heartbeat, results) rather than the path — requireAgentCert only guards the
// path {id}, so without this an agent with a valid cert could report under a
// different agent's id (and thus a different tenant). When mTLS is off (no CA) it
// is a passthrough; API-key auth still applies upstream.
func (s *Server) agentCertMatches(r *http.Request, agentID string) bool {
	// A token-authenticated agent may only act as itself, mTLS or not.
	if id, ok := tokenAgentID(r); ok && id != agentID {
		return false
	}
	if s.ca == nil {
		return true
	}
	cn := verifiedAgentCN(r)
	return cn != "" && cn == agentID
}

// requireAgentCert wraps an agent endpoint so that, when mTLS is enabled, the
// caller must present a CA-signed client cert whose CN matches the agent ID in
// the path ({id}). An untrusted cert is already rejected at the TLS handshake;
// this rejects "no cert" and "valid cert, wrong agent". When mTLS is off it is a
// passthrough (backward compatible — API-key auth still applies upstream).
func (s *Server) requireAgentCert(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.ca == nil {
			next(w, r)
			return
		}
		cn := verifiedAgentCN(r)
		if cn == "" {
			writeError(w, http.StatusForbidden, "client certificate required (mTLS enabled)")
			return
		}
		if id := r.PathValue("id"); id != "" && id != cn {
			writeError(w, http.StatusForbidden, "client certificate does not match agent id")
			return
		}
		next(w, r)
	}
}
