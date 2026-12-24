package easm

import (
	"testing"
	"time"
)

func TestScoreAsset_ExpiredCert(t *testing.T) {
	e := NewEngine()
	expired := time.Now().Add(-24 * time.Hour)
	asset := &ExternalAsset{
		CertExpiry:            &expired,
		LinkedInternalAssetID: 1, // avoid shadow IT penalty
	}
	score := e.ScoreAsset(asset)
	if score != 30 {
		t.Errorf("ScoreAsset(expired cert) = %d, want 30", score)
	}
}

func TestScoreAsset_WeakTLS(t *testing.T) {
	e := NewEngine()
	asset := &ExternalAsset{
		TLSVersion:            "TLS1.0",
		LinkedInternalAssetID: 1,
	}
	score := e.ScoreAsset(asset)
	if score != 25 {
		t.Errorf("ScoreAsset(weak tls) = %d, want 25", score)
	}
}

func TestScoreAsset_ExpiringSoon(t *testing.T) {
	e := NewEngine()
	expiring := time.Now().Add(15 * 24 * time.Hour)
	asset := &ExternalAsset{
		CertExpiry:            &expiring,
		LinkedInternalAssetID: 1,
	}
	score := e.ScoreAsset(asset)
	if score != 20 {
		t.Errorf("ScoreAsset(expiring cert) = %d, want 20", score)
	}
}

func TestScoreAsset_VulnerableService(t *testing.T) {
	tests := []struct {
		name    string
		service string
		version string
	}{
		{"apache 2.4.49", "Apache", "2.4.49"},
		{"apache 2.4.50", "Apache", "2.4.50"},
		{"nginx 1.16", "Nginx", "1.16.1"},
		{"nginx 1.14", "nginx", "1.14.0"},
		{"openssh 7.4", "OpenSSH", "7.4p1"},
		{"openssh 7.5", "openssh", "7.5"},
		{"openssh 7.6", "OpenSSH", "7.6"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := NewEngine()
			asset := &ExternalAsset{
				Service:               tt.service,
				Version:               tt.version,
				LinkedInternalAssetID: 1,
			}
			score := e.ScoreAsset(asset)
			if score != 20 {
				t.Errorf("ScoreAsset(%s %s) = %d, want 20", tt.service, tt.version, score)
			}
		})
	}
}

func TestScoreAsset_DatabasePort(t *testing.T) {
	ports := []int{3306, 5432, 27017, 6379}
	for _, port := range ports {
		t.Run("port_"+string(rune('0'+port%10)), func(t *testing.T) {
			e := NewEngine()
			asset := &ExternalAsset{
				Port:                  port,
				LinkedInternalAssetID: 1,
			}
			score := e.ScoreAsset(asset)
			if score != 25 {
				t.Errorf("ScoreAsset(port %d) = %d, want 25", port, score)
			}
		})
	}
}

func TestScoreAsset_AdminPort(t *testing.T) {
	ports := []int{22, 3389}
	for _, port := range ports {
		t.Run("admin_port", func(t *testing.T) {
			e := NewEngine()
			asset := &ExternalAsset{
				Port:                  port,
				LinkedInternalAssetID: 1,
			}
			score := e.ScoreAsset(asset)
			if score != 15 {
				t.Errorf("ScoreAsset(port %d) = %d, want 15", port, score)
			}
		})
	}
}

func TestScoreAsset_ShadowIT(t *testing.T) {
	e := NewEngine()
	asset := &ExternalAsset{
		LinkedInternalAssetID: 0,
	}
	score := e.ScoreAsset(asset)
	if score != 15 {
		t.Errorf("ScoreAsset(shadow IT) = %d, want 15", score)
	}
}

func TestScoreAsset_Combined(t *testing.T) {
	e := NewEngine()
	expired := time.Now().Add(-1 * time.Hour)
	asset := &ExternalAsset{
		CertExpiry:            &expired,
		TLSVersion:            "sslv3",
		Port:                  3306,
		LinkedInternalAssetID: 0,
	}
	// expired cert (30) + weak tls (25) + db port (25) + shadow IT (15) = 95
	score := e.ScoreAsset(asset)
	if score != 95 {
		t.Errorf("ScoreAsset(combined) = %d, want 95", score)
	}
	if asset.RiskLevel != RiskCritical {
		t.Errorf("RiskLevel = %q, want %q", asset.RiskLevel, RiskCritical)
	}
}

func TestScoreToLevel(t *testing.T) {
	tests := []struct {
		score int
		want  string
	}{
		{0, RiskInfo},
		{20, RiskInfo},
		{21, RiskLow},
		{40, RiskLow},
		{41, RiskMedium},
		{60, RiskMedium},
		{61, RiskHigh},
		{80, RiskHigh},
		{81, RiskCritical},
		{100, RiskCritical},
	}

	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			got := scoreToLevel(tt.score)
			if got != tt.want {
				t.Errorf("scoreToLevel(%d) = %q, want %q", tt.score, got, tt.want)
			}
		})
	}
}

func TestCheckCertificate_Expired(t *testing.T) {
	e := NewEngine()
	cert := &Certificate{
		NotBefore: time.Now().Add(-365 * 24 * time.Hour),
		NotAfter:  time.Now().Add(-1 * time.Hour),
		Subject:   "CN=example.com,O=Test",
	}
	e.CheckCertificate(cert)
	if !cert.IsExpired {
		t.Error("IsExpired = false, want true")
	}
	if cert.IsExpiringSoon {
		t.Error("IsExpiringSoon = true, want false")
	}
}

func TestCheckCertificate_ExpiringSoon(t *testing.T) {
	e := NewEngine()
	cert := &Certificate{
		NotBefore: time.Now().Add(-300 * 24 * time.Hour),
		NotAfter:  time.Now().Add(15 * 24 * time.Hour),
		Subject:   "CN=example.com",
	}
	e.CheckCertificate(cert)
	if cert.IsExpired {
		t.Error("IsExpired = true, want false")
	}
	if !cert.IsExpiringSoon {
		t.Error("IsExpiringSoon = false, want true")
	}
}

func TestCheckCertificate_WeakAlgorithm(t *testing.T) {
	e := NewEngine()
	cert := &Certificate{
		NotBefore: time.Now().Add(-30 * 24 * time.Hour),
		NotAfter:  time.Now().Add(335 * 24 * time.Hour),
		Subject:   "CN=example.com,sha1WithRSAEncryption",
	}
	e.CheckCertificate(cert)
	if !cert.IsWeakAlgorithm {
		t.Error("IsWeakAlgorithm = false, want true")
	}
}

func TestCheckCertificateAlgorithm_MD5(t *testing.T) {
	e := NewEngine()
	cert := &Certificate{
		NotBefore: time.Now().Add(-30 * 24 * time.Hour),
		NotAfter:  time.Now().Add(335 * 24 * time.Hour),
		Subject:   "CN=example.com",
	}
	e.CheckCertificateAlgorithm(cert, "md5WithRSAEncryption")
	if !cert.IsWeakAlgorithm {
		t.Error("IsWeakAlgorithm = false, want true for md5")
	}
}

func TestCheckCertificate_StrongAlgorithm(t *testing.T) {
	e := NewEngine()
	cert := &Certificate{
		NotBefore: time.Now().Add(-30 * 24 * time.Hour),
		NotAfter:  time.Now().Add(335 * 24 * time.Hour),
		Subject:   "CN=example.com",
	}
	e.CheckCertificate(cert)
	if cert.IsWeakAlgorithm {
		t.Error("IsWeakAlgorithm = true, want false")
	}
}

func TestScoreAsset_SafeService(t *testing.T) {
	e := NewEngine()
	asset := &ExternalAsset{
		Service:               "nginx",
		Version:               "1.24.0",
		LinkedInternalAssetID: 1,
	}
	score := e.ScoreAsset(asset)
	if score != 0 {
		t.Errorf("ScoreAsset(safe nginx) = %d, want 0", score)
	}
}
