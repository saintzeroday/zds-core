package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStagingConfigRejectsUnsafeInputs(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	valid := stagingConfig{Version: "staging-v1", Environment: "staging-local", TenantID: 1, Listen: "127.0.0.1:18443", Target: "127.0.0.1:18444", GraphSHA: strings.Repeat("a", 64), MaxDataBytes: 256 << 20, Imports: map[string]string{"staging-nmap": "192.0.2.10", "staging-network-assurance": "192.0.2.20"}}
	for _, tc := range []struct {
		name   string
		change func(*stagingConfig)
		valid  bool
	}{
		{"valid", func(*stagingConfig) {}, true}, {"public listener", func(c *stagingConfig) { c.Listen = "0.0.0.0:18443" }, false}, {"hostname", func(c *stagingConfig) { c.Target = "localhost:18444" }, false}, {"environment", func(c *stagingConfig) { c.Environment = "production" }, false}, {"tenant", func(c *stagingConfig) { c.TenantID = 2 }, false}, {"invalid hash", func(c *stagingConfig) { c.GraphSHA = strings.Repeat("z", 64) }, false}, {"collision", func(c *stagingConfig) { c.Target = c.Listen }, false}, {"storage", func(c *stagingConfig) { c.MaxDataBytes = 0 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.change(&cfg)
			p := filepath.Join(root, "staging.json")
			if e := stagingWrite(p, cfg); e != nil {
				t.Fatal(e)
			}
			_, e := loadStagingConfig(p)
			if (e == nil) != tc.valid {
				t.Fatalf("unexpected config result %v", e)
			}
		})
	}
	p := filepath.Join(root, "world.json")
	if e := os.WriteFile(p, []byte("{}"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := stagingPrivate(p, 4096); e == nil {
		t.Fatal("public file accepted")
	}
	link := filepath.Join(root, "alias.json")
	if e := os.Symlink(p, link); e != nil {
		t.Fatal(e)
	}
	if _, e := stagingPrivate(link, 4096); e == nil {
		t.Fatal("symlink accepted")
	}
}
