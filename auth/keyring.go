package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"sync"
	"time"
)

// SigningBackend is the signing boundary for an operator-owned issuer. A real
// deployment supplies its IdP/HSM implementation; LocalKeyRing is a test backend.
type SigningBackend interface {
	SignJWT(context.Context, ExternalTokenClaims) (string, error)
	PublicJWKS() (PublicJWKS, error)
	IsKeyRevoked(context.Context, string) (bool, error)
}

type LocalKeyRingConfig struct {
	Directory        string
	Lifetime         time.Duration
	RotationInterval time.Duration
	Grace            time.Duration
}

// KeyMetadata and KeyEvent are safe public backup/audit records.
type KeyMetadata struct {
	ID          string    `json:"id"`
	CreatedAt   int64     `json:"created_at"`
	ExpiresAt   int64     `json:"expires_at"`
	VerifyUntil int64     `json:"verify_until"`
	Revoked     bool      `json:"revoked"`
	Public      PublicJWK `json:"public"`
}
type KeyEvent struct {
	Operation string `json:"operation"`
	KeyID     string `json:"key_id"`
	Time      int64  `json:"time"`
}
type KeySnapshot struct {
	Version int           `json:"version"`
	Keys    []KeyMetadata `json:"keys"`
	History []KeyEvent    `json:"history"`
}
type localKeyRecord struct {
	Metadata   KeyMetadata `json:"metadata"`
	PrivateDER []byte      `json:"private_der,omitempty"`
}
type localKeyState struct {
	Version int              `json:"version"`
	Active  string           `json:"active"`
	Keys    []localKeyRecord `json:"keys"`
	History []KeyEvent       `json:"history"`
}

// LocalKeyRing persists synthetic test signing keys in a private directory.
// Only one Linux process can own it. Mutations sync an atomic snapshot containing
// both state and audit history. Public snapshots contain no signing authority.
// Private key bytes are intentionally never exported by a public API.
type LocalKeyRing struct {
	mu               sync.Mutex
	cfg              LocalKeyRingConfig
	root             *os.Root
	release          func()
	state            localKeyState
	now              func() time.Time
	closed, poisoned bool
}

func OpenLocalKeyRing(cfg LocalKeyRingConfig) (*LocalKeyRing, error) {
	if cfg.Directory == "" || cfg.Lifetime < time.Second || cfg.Lifetime > 24*time.Hour || cfg.RotationInterval < time.Second || cfg.RotationInterval >= cfg.Lifetime || cfg.Grace < 0 || cfg.Grace > MaxStagingIdentityTTL || cfg.Lifetime%time.Second != 0 || cfg.RotationInterval%time.Second != 0 || cfg.Grace%time.Second != 0 {
		return nil, errors.New("invalid local key lifecycle configuration")
	}
	if err := os.MkdirAll(cfg.Directory, 0700); err != nil {
		return nil, errors.New("key directory unavailable")
	}
	info, err := os.Lstat(cfg.Directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("key directory must be private")
	}
	root, err := os.OpenRoot(cfg.Directory)
	if err != nil {
		return nil, errors.New("key directory unavailable")
	}
	release, previouslyOpened, err := lockLocalKeys(root)
	if err != nil {
		root.Close()
		return nil, errors.New("key backend already owned or unsupported")
	}
	r := &LocalKeyRing{cfg: cfg, root: root, release: release, now: time.Now, state: localKeyState{Version: 1}}
	fail := func() (*LocalKeyRing, error) { r.Close(); return nil, errors.New("key state invalid") }
	if _, pendingErr := root.Lstat("issuer-state.next"); !errors.Is(pendingErr, os.ErrNotExist) {
		return fail()
	}
	info, err = root.Lstat("issuer-state.json")
	if errors.Is(err, os.ErrNotExist) {
		if previouslyOpened {
			return fail()
		}
		if _, err = r.Rotate(context.Background(), false); err != nil {
			return fail()
		}
		return r, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<20 {
		return fail()
	}
	f, err := root.Open("issuer-state.json")
	if err != nil {
		return fail()
	}
	b, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	f.Close()
	if err != nil || len(b) > 1<<20 || json.Unmarshal(b, &r.state) != nil || validateLocalState(r.state) != nil {
		return fail()
	}
	canonical, marshalErr := json.Marshal(r.state)
	defer clear(canonical)
	if marshalErr != nil || !bytes.Equal(canonical, b) {
		return fail()
	}
	clear(b)
	return r, nil
}

func validateLocalState(s localKeyState) error {
	if s.Version != 1 || len(s.Keys) == 0 || len(s.Keys) > 64 || len(s.History) == 0 || len(s.History) > 256 {
		return errors.New("invalid key state")
	}
	seen := map[string]bool{}
	active := s.Active == ""
	for _, r := range s.Keys {
		m := r.Metadata
		k, err := parsePublicJWK(m.Public)
		if err != nil || m.ID != m.Public.Kid || seen[m.ID] || m.CreatedAt <= 0 || m.ExpiresAt <= m.CreatedAt || m.VerifyUntil > m.ExpiresAt || m.VerifyUntil < m.CreatedAt {
			return errors.New("invalid key metadata")
		}
		seen[m.ID] = true
		if m.ID == s.Active {
			active = true
			if m.Revoked || len(r.PrivateDER) == 0 {
				return errors.New("invalid active key")
			}
		}
		if len(r.PrivateDER) > 0 {
			if m.ID != s.Active {
				return errors.New("unexpected retained private key")
			}
			priv, err := x509.ParsePKCS1PrivateKey(r.PrivateDER)
			if err != nil || priv.Validate() != nil || !priv.PublicKey.Equal(k) {
				return errors.New("invalid signing key")
			}
		}
	}
	if !active {
		return errors.New("missing active key")
	}
	for _, e := range s.History {
		if !seen[e.KeyID] || e.Time <= 0 || (e.Operation != "rotate" && e.Operation != "emergency_rotate" && e.Operation != "revoke") {
			return errors.New("invalid key history")
		}
	}
	return nil
}

func (r *LocalKeyRing) usable() bool { return !r.closed && !r.poisoned }
func (r *LocalKeyRing) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	for i := range r.state.Keys {
		clear(r.state.Keys[i].PrivateDER)
	}
	r.release()
	return r.root.Close()
}
func (r *LocalKeyRing) persist(next localKeyState) error {
	if len(next.Keys) > 64 || len(next.History) > 256 {
		return errors.New("key lifecycle capacity reached")
	}
	b, err := json.Marshal(next)
	if err != nil {
		return errors.New("key serialization failed")
	}
	defer clear(b)
	// A process death can leave this private temporary file. O_EXCL deliberately
	// requires operator repair rather than accepting an incomplete replacement.
	f, err := r.root.OpenFile("issuer-state.next", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("key snapshot unavailable")
	}
	defer r.root.Remove("issuer-state.next")
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("key snapshot write failed")
	}
	if err = r.root.Rename("issuer-state.next", "issuer-state.json"); err != nil {
		return errors.New("key snapshot replacement failed")
	}
	dir, err := r.root.Open(".")
	if err == nil {
		err = dir.Sync()
		dir.Close()
	}
	if err != nil {
		r.poisoned = true
		return errors.New("key directory sync failed")
	}
	for i := range r.state.Keys {
		clear(r.state.Keys[i].PrivateDER)
	}
	r.state = next
	return nil
}
func cloneKeyState(s localKeyState) localKeyState {
	n := s
	n.Keys = append([]localKeyRecord(nil), s.Keys...)
	n.History = append([]KeyEvent(nil), s.History...)
	for i := range n.Keys {
		n.Keys[i].PrivateDER = append([]byte(nil), s.Keys[i].PrivateDER...)
	}
	return n
}

// Rotate creates a new key. Emergency rotation revokes every prior key,
// including keys already in overlap; normal rotation retains public grace only.
func (r *LocalKeyRing) Rotate(ctx context.Context, emergency bool) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotate(ctx, emergency)
}
func (r *LocalKeyRing) rotate(ctx context.Context, emergency bool) (string, error) {
	if !r.usable() || ctx.Err() != nil {
		return "", errors.New("key backend unavailable")
	}
	if len(r.state.Keys) >= 64 || len(r.state.History) >= 256 {
		return "", errors.New("key lifecycle capacity reached")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", errors.New("key generation failed")
	}
	var idBytes [16]byte
	if _, err = rand.Read(idBytes[:]); err != nil {
		return "", errors.New("key id generation failed")
	}
	id := "key-" + hex.EncodeToString(idBytes[:])
	now := r.now().Unix()
	next := cloneKeyState(r.state)
	for i := range next.Keys {
		old := &next.Keys[i]
		if emergency {
			old.Metadata.Revoked = true
			old.Metadata.VerifyUntil = min(old.Metadata.VerifyUntil, now)
		} else if old.Metadata.ID == next.Active {
			old.Metadata.VerifyUntil = min(old.Metadata.ExpiresAt, now+int64(r.cfg.Grace/time.Second))
		}
		clear(old.PrivateDER)
		old.PrivateDER = nil
	}
	expires := now + int64(r.cfg.Lifetime/time.Second)
	pub := PublicJWK{Kty: "RSA", Use: "sig", Alg: "RS256", Kid: id, N: base64.RawURLEncoding.EncodeToString(key.N.Bytes()), E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}
	next.Keys = append(next.Keys, localKeyRecord{Metadata: KeyMetadata{ID: id, CreatedAt: now, ExpiresAt: expires, VerifyUntil: expires, Public: pub}, PrivateDER: x509.MarshalPKCS1PrivateKey(key)})
	next.Active = id
	op := "rotate"
	if emergency {
		op = "emergency_rotate"
	}
	next.History = append(next.History, KeyEvent{Operation: op, KeyID: id, Time: now})
	if err = r.persist(next); err != nil {
		return "", err
	}
	return id, nil
}
func (r *LocalKeyRing) RotateDue(ctx context.Context) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.usable() {
		return false, errors.New("key backend unavailable")
	}
	for _, k := range r.state.Keys {
		if k.Metadata.ID == r.state.Active && r.now().Unix() < k.Metadata.CreatedAt+int64(r.cfg.RotationInterval/time.Second) {
			return false, nil
		}
	}
	_, err := r.rotate(ctx, false)
	return err == nil, err
}
func (r *LocalKeyRing) Revoke(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.usable() || ctx.Err() != nil {
		return errors.New("key backend unavailable")
	}
	next := cloneKeyState(r.state)
	for i := range next.Keys {
		k := &next.Keys[i]
		if k.Metadata.ID == id {
			if k.Metadata.Revoked {
				return nil
			}
			k.Metadata.Revoked = true
			k.Metadata.VerifyUntil = min(k.Metadata.VerifyUntil, r.now().Unix())
			clear(k.PrivateDER)
			k.PrivateDER = nil
			if next.Active == id {
				next.Active = ""
			}
			next.History = append(next.History, KeyEvent{Operation: "revoke", KeyID: id, Time: r.now().Unix()})
			return r.persist(next)
		}
	}
	return errors.New("unknown key id")
}
func (r *LocalKeyRing) IsKeyRevoked(ctx context.Context, id string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.usable() || ctx.Err() != nil {
		return true, errors.New("key backend unavailable")
	}
	now := r.now().Unix()
	for _, k := range r.state.Keys {
		if k.Metadata.ID == id {
			return k.Metadata.Revoked || now >= k.Metadata.VerifyUntil || now >= k.Metadata.ExpiresAt, nil
		}
	}
	return true, nil
}
func (r *LocalKeyRing) PublicJWKS() (PublicJWKS, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := PublicJWKS{Keys: []PublicJWK{}}
	if !r.usable() {
		return out, errors.New("key backend unavailable")
	}
	now := r.now().Unix()
	for _, k := range r.state.Keys {
		if !k.Metadata.Revoked && now < k.Metadata.VerifyUntil && now < k.Metadata.ExpiresAt {
			out.Keys = append(out.Keys, k.Metadata.Public)
		}
	}
	return out, nil
}
func (r *LocalKeyRing) Metadata() (KeySnapshot, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.usable() {
		return KeySnapshot{}, errors.New("key backend unavailable")
	}
	s := KeySnapshot{Version: 1, History: append([]KeyEvent(nil), r.state.History...)}
	for _, k := range r.state.Keys {
		s.Keys = append(s.Keys, k.Metadata)
	}
	return s, nil
}

// SignJWT is a trusted local/test issuer operation, never an HTTP login route.
// The caller performs issuance authorization. This backend only enforces key
// availability and bounded token/key lifetimes; the verifier maps authority.
func (r *LocalKeyRing) SignJWT(ctx context.Context, c ExternalTokenClaims) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.usable() || ctx.Err() != nil {
		return "", errors.New("key backend unavailable")
	}
	now := r.now().Unix()
	if c.IssuedAt <= 0 || c.IssuedAt > now || c.NotBefore < c.IssuedAt || c.ExpiresAt <= now || c.ExpiresAt-c.IssuedAt > int64(MaxStagingIdentityTTL/time.Second) {
		return "", errors.New("invalid signing lifetime")
	}
	for _, k := range r.state.Keys {
		if k.Metadata.ID != r.state.Active {
			continue
		}
		if k.Metadata.Revoked || now >= k.Metadata.ExpiresAt || c.ExpiresAt > k.Metadata.ExpiresAt {
			return "", errors.New("signing key expired")
		}
		priv, err := x509.ParsePKCS1PrivateKey(k.PrivateDER)
		if err != nil {
			return "", errors.New("signing key invalid")
		}
		h, _ := json.Marshal(externalHeader{Alg: "RS256", Typ: "JWT", Kid: k.Metadata.ID})
		p, err := json.Marshal(c)
		if err != nil {
			return "", errors.New("invalid signing claims")
		}
		input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
		sum := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
		if err != nil {
			return "", errors.New("signing failed")
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
	}
	return "", errors.New("no active signing key")
}
