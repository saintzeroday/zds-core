package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"time"
)

// GenerateSelfSignedCert returns a PEM cert/key for a self-signed server cert
// covering the given hosts (IPs or DNS names). Used when TLS is requested without
// a provided cert — the agent pins this cert's fingerprint, so a self-signed cert
// is fine (trust is by pin, not by CA chain — the MeshCentral model).
func GenerateSelfSignedCert(hosts ...string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "zds-core"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	return certPEM, keyPEM, nil
}

// CertPinSHA256 returns the hex SHA-256 of a DER certificate — the value the
// agent pins to verify it is talking to the real server (defeats MITM).
func CertPinSHA256(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// CertPinFromPEM returns the cert pin (hex SHA-256 of the leaf DER) for a PEM
// certificate, or "" if it can't be parsed. Used to display the pin at startup.
func CertPinFromPEM(certPEM []byte) string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	return CertPinSHA256(block.Bytes)
}

// WithTLS enables HTTPS with the given cert/key and records the cert pin so it
// can be served to enrolling agents.
func WithTLS(certPEM, keyPEM []byte) Option {
	return func(s *Server) {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return
		}
		s.tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		if len(cert.Certificate) > 0 {
			s.certPin = CertPinSHA256(cert.Certificate[0])
		}
	}
}

// CertPin returns the server's certificate pin (empty if not serving TLS).
func (s *Server) CertPin() string { return s.certPin }

// handleServerCertPin returns the server's cert pin so an agent can bind it at
// enrollment. Public (no auth): the pin is not secret — it's how the agent
// verifies the server, and a MITM can't forge a cert matching it.
func (s *Server) handleServerCertPin(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"sha256": s.certPin})
}
