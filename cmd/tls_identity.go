package cmd

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/saintzeroday/zds-core/api"
	"github.com/saintzeroday/zds-core/pkg/secfile"
)

// tlsIdentityDir holds the generated self-signed server certificate, beside
// the database, so the certificate pin agents rely on survives restarts.
func tlsIdentityDir() string {
	return filepath.Join(filepath.Dir(dbPath), "tls")
}

// loadOrCreateServerCert returns the persisted self-signed server identity
// from dir, generating and storing one (key owner-only) when none exists,
// when regenerate is set, or when the stored certificate has expired.
// A stored certificate that does not cover every requested host is kept —
// rotating it would break pinned agents — and reported in warnings.
func loadOrCreateServerCert(dir string, hosts []string, regenerate bool) (certPEM, keyPEM []byte, created bool, warnings []string, err error) {
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	if !regenerate {
		certPEM, err = os.ReadFile(certPath)
		if err == nil {
			keyPEM, err = os.ReadFile(keyPath)
		}
		switch {
		case err == nil:
			pair, perr := tls.X509KeyPair(certPEM, keyPEM)
			if perr != nil {
				return nil, nil, false, nil, fmt.Errorf("stored TLS identity in %s is unusable (%v); rerun with --tls-regenerate", dir, perr)
			}
			leaf, perr := x509.ParseCertificate(pair.Certificate[0])
			if perr != nil {
				return nil, nil, false, nil, fmt.Errorf("parsing stored certificate %s: %w", certPath, perr)
			}
			if time.Now().After(leaf.NotAfter) {
				warnings = append(warnings, fmt.Sprintf("stored certificate expired %s; generated a new one — the pin changed, update agents", leaf.NotAfter.Format("2006-01-02")))
				break
			}
			for _, h := range hosts {
				if leaf.VerifyHostname(h) != nil {
					warnings = append(warnings, fmt.Sprintf("stored certificate does not cover %q; rerun with --tls-regenerate to add it (changes the pin)", h))
				}
			}
			if left := time.Until(leaf.NotAfter); left < 30*24*time.Hour {
				warnings = append(warnings, fmt.Sprintf("stored certificate expires %s; rotate with --tls-regenerate", leaf.NotAfter.Format("2006-01-02")))
			}
			return certPEM, keyPEM, false, warnings, nil
		case !errors.Is(err, os.ErrNotExist):
			return nil, nil, false, nil, fmt.Errorf("reading stored TLS identity: %w", err)
		}
	}

	certPEM, keyPEM, err = api.GenerateSelfSignedCert(hosts...)
	if err != nil {
		return nil, nil, false, nil, fmt.Errorf("generating self-signed cert: %w", err)
	}
	if err := secfile.Write(keyPath, keyPEM); err != nil {
		return nil, nil, false, nil, fmt.Errorf("storing TLS key: %w", err)
	}
	if err := secfile.Write(certPath, certPEM); err != nil {
		return nil, nil, false, nil, fmt.Errorf("storing TLS certificate: %w", err)
	}
	return certPEM, keyPEM, true, warnings, nil
}
