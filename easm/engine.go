package easm

import (
	"strings"
	"sync"
	"time"
)

// Engine provides EASM risk scoring and certificate analysis.
//
// GOTCHA: Engine uses a mutex because ScoreAsset and CheckCertificate modify
// the asset/cert struct in place. If you need concurrent scoring of many assets,
// each call will serialize through the lock. Consider batching or per-asset locks
// if this becomes a bottleneck.
type Engine struct {
	mu sync.RWMutex
}

// NewEngine creates a new EASM engine.
func NewEngine() *Engine {
	return &Engine{}
}

// ScoreAsset computes a risk score for an external asset and updates
// RiskScore and RiskLevel on the asset in place. Returns the score.
func (e *Engine) ScoreAsset(asset *ExternalAsset) int {
	e.mu.Lock()
	defer e.mu.Unlock()

	score := 0
	var factors []string

	// Expired certificate: +30
	if asset.CertExpiry != nil && asset.CertExpiry.Before(time.Now()) {
		score += 30
		factors = append(factors, "expired certificate")
	}

	// Weak TLS (<1.2): +25
	if asset.TLSVersion != "" && isWeakTLS(asset.TLSVersion) {
		score += 25
		factors = append(factors, "weak tls version")
	}

	// Expiring certificate (within 30 days): +20
	if asset.CertExpiry != nil && !asset.CertExpiry.Before(time.Now()) &&
		asset.CertExpiry.Before(time.Now().Add(30*24*time.Hour)) {
		score += 20
		factors = append(factors, "certificate expiring soon")
	}

	// Known vulnerable service: +20
	if isKnownVulnerableService(asset.Service, asset.Version) {
		score += 20
		factors = append(factors, "known vulnerable service version")
	}

	// Open database port: +25
	if isDatabasePort(asset.Port) {
		score += 25
		factors = append(factors, "open database port")
	}

	// Open admin port: +15
	if isAdminPort(asset.Port) {
		score += 15
		factors = append(factors, "open admin port")
	}

	// No linked internal asset (shadow IT): +15
	if asset.LinkedInternalAssetID == 0 {
		score += 15
		factors = append(factors, "no linked internal asset")
	}

	asset.RiskScore = score
	asset.RiskFactors = factors
	asset.RiskLevel = scoreToLevel(score)

	return score
}

// CheckCertificate evaluates a certificate for expiry, upcoming expiry,
// and weak signing algorithms.
func (e *Engine) CheckCertificate(cert *Certificate) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	cert.IsExpired = cert.NotAfter.Before(now)
	cert.IsExpiringSoon = !cert.IsExpired && cert.NotAfter.Before(now.Add(30*24*time.Hour))
	cert.IsWeakAlgorithm = isWeakAlgorithm(cert.Subject)
}

// CheckCertificateAlgorithm evaluates a certificate for weak signing
// algorithms based on the provided algorithm string.
func (e *Engine) CheckCertificateAlgorithm(cert *Certificate, algorithm string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	cert.IsExpired = cert.NotAfter.Before(now)
	cert.IsExpiringSoon = !cert.IsExpired && cert.NotAfter.Before(now.Add(30*24*time.Hour))
	cert.IsWeakAlgorithm = isWeakAlgorithm(algorithm)
}

func scoreToLevel(score int) string {
	switch {
	case score >= 81:
		return RiskCritical
	case score >= 61:
		return RiskHigh
	case score >= 41:
		return RiskMedium
	case score >= 21:
		return RiskLow
	default:
		return RiskInfo
	}
}

func isWeakTLS(version string) bool {
	v := strings.ToLower(version)
	return v == "ssl2" || v == "ssl3" || v == "sslv2" || v == "sslv3" ||
		v == "tls1.0" || v == "tls1.1" || v == "tlsv1" || v == "tlsv1.0" || v == "tlsv1.1"
}

func isKnownVulnerableService(service, version string) bool {
	svc := strings.ToLower(service)
	ver := strings.ToLower(version)

	switch {
	case strings.Contains(svc, "apache") && (strings.HasPrefix(ver, "2.4.49") || strings.HasPrefix(ver, "2.4.50")):
		return true
	case strings.Contains(svc, "nginx") && (strings.HasPrefix(ver, "1.16") || strings.HasPrefix(ver, "1.14")):
		return true
	case strings.Contains(svc, "openssh") && (strings.HasPrefix(ver, "7.4") || strings.HasPrefix(ver, "7.5") || strings.HasPrefix(ver, "7.6")):
		return true
	}
	return false
}

func isDatabasePort(port int) bool {
	switch port {
	case 3306, 5432, 27017, 6379:
		return true
	}
	return false
}

func isAdminPort(port int) bool {
	switch port {
	case 22, 3389:
		return true
	}
	return false
}

func isWeakAlgorithm(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "sha1") || strings.Contains(lower, "md5")
}
