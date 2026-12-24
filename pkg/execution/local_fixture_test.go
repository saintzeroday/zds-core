package execution

import (
	"context"
	"testing"
)

func TestLocalFixtureRejectsExpandedTools(t *testing.T) {
	b, err := NewLocalFixtureBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, task := fixture(t)
	task.Backend = b.Name()
	task.Image = b.Image()
	task.Command = Command{Argv: []string{"sha256sum", "fixture.txt"}}
	task.Validation = []Validation{{Name: "fixture-readback", Command: task.Command}}
	task.Inputs = map[string][]byte{"fixture.txt": []byte("public")}
	task.ExpectedArtifacts = []string{"sha256.txt"}
	for _, tc := range []struct {
		name   string
		change func(*TaskSpec)
	}{
		{"shell", func(s *TaskSpec) { s.Command = Command{Argv: []string{"sh", "-c", "true"}} }},
		{"host path", func(s *TaskSpec) { s.Command = Command{Argv: []string{"sha256sum", "/etc/passwd"}} }},
		{"network", func(s *TaskSpec) { s.Capabilities.Network.Mode = "internet" }},
		{"secret", func(s *TaskSpec) { s.Capabilities.Secrets = []string{"key"} }},
		{"persistent", func(s *TaskSpec) { s.Capabilities.Persistent = true }},
		{"validation command", func(s *TaskSpec) {
			s.Validation = []Validation{{Name: "fixture-readback", Command: Command{Argv: []string{"true"}}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := task
			tc.change(&changed)
			if _, err := b.Create(context.Background(), changed); err == nil {
				t.Fatal("expanded profile created environment")
			}
		})
	}
	e, err := b.Create(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy(context.Background(), e)
	if err := b.Upload(context.Background(), e, "../outside", []byte("public")); err == nil {
		t.Fatal("path escaped")
	}
	if _, err := b.Execute(context.Background(), e, Command{Argv: []string{"sh", "-c", "true"}}, 100); err == nil {
		t.Fatal("arbitrary command executed")
	}
	if _, err := b.Download(context.Background(), e, "fixture.txt", 100); err == nil {
		t.Fatal("unlisted artifact read")
	}
	forged := e
	forged.ID = "unknown"
	if err := b.Upload(context.Background(), forged, "fixture.txt", []byte("public")); err == nil {
		t.Fatal("unknown environment accessed")
	}
}
