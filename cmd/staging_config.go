package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/pkg/operator"
)

type stagingConfig struct {
	Version      string            `json:"version"`
	Environment  string            `json:"environment"`
	TenantID     int64             `json:"tenant_id"`
	Listen       string            `json:"listen"`
	Target       string            `json:"target"`
	GraphSHA     string            `json:"graph_sha256"`
	MaxDataBytes int64             `json:"max_data_bytes"`
	Imports      map[string]string `json:"imports"`
	Hardening    *hardeningConfig  `json:"hardening,omitempty"`
}
type stagingState struct {
	Enabled            bool                             `json:"enabled"`
	DisabledPrincipals map[string]bool                  `json:"disabled_principals"`
	Revoked            map[string]bool                  `json:"revoked"`
	DisabledConnectors map[string]bool                  `json:"disabled_connectors"`
	Failures           map[string]int                   `json:"failures"`
	Last               map[string]string                `json:"last"`
	Proposal           *operator.LocalRemediationConfig `json:"proposal,omitempty"`
	WorkflowID         int64                            `json:"workflow_id,omitempty"`
}

var stagingUsers = map[int64]auth.StagingPrincipal{1: {Kind: auth.PrincipalHuman, Role: auth.RoleAdmin}, 2: {Kind: auth.PrincipalService, Role: auth.RoleAnalyst}, 3: {Kind: auth.PrincipalAgent, Role: auth.RoleAnalyst}, 4: {Kind: auth.PrincipalTool, Role: auth.RoleAPIOnly}}

func stagingDenied() error { return errors.New("staging operation denied") }
func stagingStrict(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return stagingDenied()
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return stagingDenied()
	}
	return nil
}
func stagingPrivate(path string, limit int64) ([]byte, error) {
	s, e := os.Lstat(path)
	resolved, re := filepath.EvalSymlinks(path)
	if e != nil || re != nil || resolved != path || !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || s.Size() > limit {
		return nil, stagingDenied()
	}
	return os.ReadFile(path)
}
func stagingWrite(path string, v any) error {
	raw, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return stagingWriteBytes(path, append(raw, '\n'))
}
func stagingWriteBytes(path string, raw []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".staging-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func stagingAddress(s string) bool {
	h, p, e := net.SplitHostPort(s)
	n, ne := strconv.Atoi(p)
	return e == nil && ne == nil && h == "127.0.0.1" && n > 0 && n < 65536 && s == net.JoinHostPort(h, strconv.Itoa(n))
}
func loadStagingConfig(path string) (stagingConfig, error) {
	var c stagingConfig
	b, e := stagingPrivate(path, 16384)
	if e != nil || stagingStrict(b, &c) != nil {
		return c, stagingDenied()
	}
	if c.Version != "staging-v1" || c.Environment != "staging-local" || c.TenantID != 1 || !stagingAddress(c.Listen) || !stagingAddress(c.Target) || c.Listen == c.Target || len(c.GraphSHA) != 64 || c.MaxDataBytes < 1<<20 || c.MaxDataBytes > 1<<30 || len(c.Imports) != 2 || c.Imports["staging-nmap"] != "192.0.2.10" || c.Imports["staging-network-assurance"] != "192.0.2.20" {
		return c, stagingDenied()
	}
	if b, e := hex.DecodeString(c.GraphSHA); e != nil || len(b) != 32 || hex.EncodeToString(b) != c.GraphSHA {
		return c, stagingDenied()
	}
	if c.Hardening != nil && c.Hardening.validate(c) != nil {
		return c, stagingDenied()
	}
	return c, nil
}
func loadStagingState(root string) (stagingState, error) {
	var s stagingState
	b, e := stagingPrivate(filepath.Join(root, "state.json"), 1<<20)
	if e != nil || stagingStrict(b, &s) != nil {
		return s, stagingDenied()
	}
	if s.DisabledPrincipals == nil || s.Revoked == nil || s.DisabledConnectors == nil || s.Failures == nil || s.Last == nil {
		return s, stagingDenied()
	}
	return s, nil
}
func stagingRoot(config string) (string, error) {
	if !filepath.IsAbs(config) || filepath.Base(config) != "staging.json" {
		return "", stagingDenied()
	}
	r := filepath.Dir(config)
	s, e := os.Lstat(r)
	resolved, re := filepath.EvalSymlinks(r)
	if e != nil || re != nil || resolved != r || !s.IsDir() || s.Mode().Perm()&0077 != 0 {
		return "", stagingDenied()
	}
	return r, nil
}
func stagingUsage(root string) (int64, error) {
	var total int64
	e := filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.Type()&os.ModeSymlink != 0 {
			return stagingDenied()
		}
		if !d.IsDir() {
			s, e := d.Info()
			if e != nil {
				return e
			}
			total += s.Size()
		}
		return nil
	})
	return total, e
}
func stagingSafeName(s string) bool {
	if len(s) < 1 || len(s) > 80 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", r) {
			return false
		}
	}
	return true
}
func stagingNow() time.Time { return time.Now().UTC() }
