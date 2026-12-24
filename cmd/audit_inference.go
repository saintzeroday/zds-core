package cmd

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var auditInferenceCmd = &cobra.Command{
	Use: "inference", Short: "Show tenant-scoped accounting for one inference task", RunE: runAuditInference,
}

func init() {
	auditCmd.AddCommand(auditInferenceCmd)
	auditInferenceCmd.Flags().String("tenant", "default", "tenant slug")
	auditInferenceCmd.Flags().String("task-id", "", "inference task identifier")
	_ = auditInferenceCmd.MarkFlagRequired("task-id")
}
func runAuditInference(cmd *cobra.Command, _ []string) error {
	slug, _ := cmd.Flags().GetString("tenant")
	taskID, _ := cmd.Flags().GetString("task-id")
	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening audit database: %w", err)
	}
	defer db.Close()
	recorder, err := db.InferenceRecorderForTenant(slug)
	if err != nil {
		return err
	}
	tenantID, err := strconv.ParseInt(recorder.TenantID(), 10, 64)
	if err != nil {
		return err
	}
	summary, err := db.InferenceTaskSummary(cmd.Context(), tenantID, taskID)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	return encoder.Encode(summary)
}
