package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/datasec"
)

const MaxArchiveBytes = 64 << 20

var ErrArchive = errors.New("backup archive denied")

// Archive contains only explicitly selected classified records. Keys, tokens,
// raw imports and runtime databases are never implicitly included by directory.
type Archive struct {
	Version   string         `json:"version"`
	TenantID  int64          `json:"tenant_id"`
	CreatedAt int64          `json:"created_at"`
	ExpiresAt int64          `json:"expires_at"`
	Entries   []ArchiveEntry `json:"entries"`
}
type ArchiveEntry struct {
	Name   string             `json:"name"`
	Record datasec.DataRecord `json:"record"`
	Data   []byte             `json:"data"`
}
type sealedArchive struct {
	Version    string `json:"version"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func validateArchive(a Archive, tenant int64, now time.Time) error {
	if a.Version != "zds-backup-v1" || tenant <= 0 || a.TenantID != tenant || a.CreatedAt <= 0 || a.CreatedAt > now.Unix() || a.ExpiresAt <= a.CreatedAt || a.ExpiresAt-a.CreatedAt > int64(30*24*time.Hour/time.Second) || now.Unix() >= a.ExpiresAt || len(a.Entries) == 0 || len(a.Entries) > 4096 {
		return ErrArchive
	}
	seen := map[string]bool{}
	total := 0
	for _, e := range a.Entries {
		total += len(e.Data)
		if total > 32<<20 || len(e.Name) > 128 || path.Base(e.Name) != e.Name || e.Name == "." || strings.ContainsAny(e.Name, "\\\x00") || seen[e.Name] || e.Record.Permit(tenant, "backup", now) != nil {
			return ErrArchive
		}
		seen[e.Name] = true
		h := sha256.Sum256(e.Data)
		if hex.EncodeToString(h[:]) != e.Record.SHA256 {
			return ErrArchive
		}
		if _, err := datasec.Govern(tenant, e.Record.Class, e.Data, time.Unix(e.Record.CreatedAt, 0)); err != nil {
			return ErrArchive
		}
	}
	return nil
}

// SealArchive requires an externally managed 256-bit encryption key. Key bytes
// and key recovery material never enter the manifest. AES-GCM authenticates the
// full manifest, tenant, retention and contents as one unit.
func SealArchive(a Archive, key []byte, now time.Time) ([]byte, error) {
	if len(key) != 32 || validateArchive(a, a.TenantID, now) != nil {
		return nil, ErrArchive
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrArchive
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, ErrArchive
	}
	raw, err := json.Marshal(a)
	if err != nil || len(raw) > MaxArchiveBytes {
		return nil, ErrArchive
	}
	n := make([]byte, g.NonceSize())
	if _, err = rand.Read(n); err != nil {
		return nil, ErrArchive
	}
	return json.Marshal(sealedArchive{"zds-backup-aes256gcm-v1", n, g.Seal(nil, n, raw, []byte("zds-backup-v1"))})
}

func strictArchive(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return ErrArchive
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return ErrArchive
	}
	return nil
}

// OpenArchive verifies before returning any record. The caller supplies tenant
// and key independently; a submitted archive cannot select its own authority.
func OpenArchive(raw, key []byte, tenant int64, now time.Time) (Archive, error) {
	var a Archive
	var s sealedArchive
	if len(key) != 32 || len(raw) > MaxArchiveBytes || strictArchive(raw, &s) != nil || s.Version != "zds-backup-aes256gcm-v1" {
		return a, ErrArchive
	}
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	if len(s.Nonce) != g.NonceSize() {
		return a, ErrArchive
	}
	plain, err := g.Open(nil, s.Nonce, s.Ciphertext, []byte("zds-backup-v1"))
	if err != nil || strictArchive(plain, &a) != nil || validateArchive(a, tenant, now) != nil {
		return Archive{}, ErrArchive
	}
	return a, nil
}
