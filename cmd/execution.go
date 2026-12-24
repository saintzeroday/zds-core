package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/spf13/cobra"
)

func newExecutionCommand() *cobra.Command {
	return newExecutionCommandWithProtocolBackend(defaultProtocolBackend)
}
func newExecutionCommandWithProtocolBackend(factory protocolBackendFactory) *cobra.Command {
	var capacityPath string
	var taskPath, policyPath, runtimeDir, repository, revision string
	var protocolVersion int
	var attemptID, evidenceRoot string
	c := &cobra.Command{Use: "execution", Short: "Run an explicitly authorized task in disposable isolated compute", Args: cobra.NoArgs}
	c.Flags().StringVar(&taskPath, "task", "", "bounded JSON task file")
	c.Flags().StringVar(&policyPath, "policy", "", "trusted operator policy JSON (never worker output)")
	c.Flags().StringVar(&runtimeDir, "runtime-dir", "", "private rootless runtime directory with approved images preloaded")
	c.Flags().StringVar(&repository, "repository", "", "trusted host repository to export (never mounted into worker)")
	c.Flags().StringVar(&revision, "revision", "", "full exact commit hash for repository export")
	c.Flags().StringVar(&capacityPath, "host-capacity", "", "trusted host reservation ceiling JSON (process-local admission)")
	c.Flags().IntVar(&protocolVersion, "protocol-version", 0, "opt-in execution machine protocol version (1)")
	c.Flags().StringVar(&attemptID, "attempt-id", "", "unique caller attempt ID for protocol v1")
	c.Flags().StringVar(&evidenceRoot, "evidence-root", "", "existing private absolute receipt root for protocol v1")
	c.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if protocolVersion != 0 {
			return nil
		}
		return rootCmd.PersistentPreRunE(cmd, args)
	}
	c.AddCommand(newExecutionCapabilitiesCommand())
	for _, f := range []string{"task", "policy", "runtime-dir"} {
		_ = c.MarkFlagRequired(f)
	}
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		previous := cmd.Context()
		cmd.SetContext(ctx)
		defer cmd.SetContext(previous)
		if protocolVersion != 0 {
			c.SilenceUsage = true
			c.SilenceErrors = true
			if protocolVersion != 1 {
				return fmt.Errorf("unsupported execution protocol version")
			}
			if repository != "" || revision != "" {
				return fmt.Errorf("protocol v1 accepts explicit input bytes only")
			}
			return runExecutionV1(cmd, executionV1Options{TaskPath: taskPath, PolicyPath: policyPath, RuntimeDir: runtimeDir, CapacityPath: capacityPath, AttemptID: attemptID, EvidenceRoot: evidenceRoot}, factory)
		}
		if attemptID != "" || evidenceRoot != "" {
			return fmt.Errorf("attempt options require protocol version 1")
		}
		var p execution.Policy
		var t execution.TaskSpec
		if err := readExecutionJSON(policyPath, 65536, &p); err != nil {
			return err
		}
		if err := readExecutionJSON(taskPath, 12<<20, &t); err != nil {
			return err
		}
		g, err := execution.NewGuardian(p)
		if err != nil {
			return err
		}
		var pool *execution.ResourcePool
		if capacityPath != "" {
			var capacity execution.Capacity
			if err := readExecutionJSON(capacityPath, 16384, &capacity); err != nil {
				return err
			}
			pool, err = execution.NewResourcePool(capacity)
			if err != nil {
				return err
			}
		}
		if repository != "" || revision != "" {
			if len(t.Inputs) != 0 {
				return fmt.Errorf("repository export cannot replace task inputs")
			}
			files, err := execution.SnapshotRepository(cmd.Context(), repository, revision, t.Limits.ArtifactBytes)
			if err != nil {
				return err
			}
			t.Inputs = files
			t.Repository = repository
			t.BaseRevision = revision
		}
		base := filepath.Join(filepath.Dir(dbPath), "runs", "execution")
		if err := os.MkdirAll(base, 0700); err != nil {
			return err
		}
		dir, err := os.MkdirTemp(base, "task-")
		if err != nil {
			return err
		}
		journal, err := execution.NewJournal(filepath.Join(dir, "events.jsonl"))
		if err != nil {
			return err
		}
		defer journal.Close()
		var backends []execution.Backend
		// Only this composition root knows concrete provider constructors.
		if p.Backend == "local-container" {
			b, err := execution.NewLocalContainerBackend(runtimeDir)
			if err != nil {
				return err
			}
			backends = append(backends, b)
		}
		m, err := execution.NewManager(g, journal, backends...)
		if err != nil {
			return err
		}
		r, runErr := m.RunWithResources(cmd.Context(), t, pool)
		for i, a := range r.Artifacts {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("artifact-%02d.txt", i)), a.Data, 0600); err != nil {
				return err
			}
		}
		data, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(dir, "result.json"), data, 0600); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), string(data))
		fmt.Fprintf(cmd.ErrOrStderr(), "Execution evidence: %s\n", dir)
		return runErr
	}
	return c
}
func init() { rootCmd.AddCommand(newExecutionCommand()) }
