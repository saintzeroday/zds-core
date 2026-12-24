package cmd

import (
	"fmt"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var easmAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add an external asset",
	RunE:  runEASMAdd,
}

func init() {
	easmCmd.AddCommand(easmAddCmd)
	easmAddCmd.Flags().String("type", "", "asset type (subdomain, ip_address, certificate, etc.)")
	easmAddCmd.Flags().String("value", "", "asset value (domain name, IP, URL, etc.)")
	easmAddCmd.Flags().String("hostname", "", "associated hostname")
	easmAddCmd.Flags().Int("port", 0, "associated port")
	easmAddCmd.Flags().String("tenant", "default", "tenant slug")
	_ = easmAddCmd.MarkFlagRequired("type")
	_ = easmAddCmd.MarkFlagRequired("value")
}

func runEASMAdd(cmd *cobra.Command, _ []string) error {
	assetType, _ := cmd.Flags().GetString("type")
	value, _ := cmd.Flags().GetString("value")
	hostname, _ := cmd.Flags().GetString("hostname")
	port, _ := cmd.Flags().GetInt("port")
	tenantSlug, _ := cmd.Flags().GetString("tenant")

	db, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer db.Close()

	tenant, err := db.GetTenantBySlug(tenantSlug)
	if err != nil {
		return fmt.Errorf("tenant %q not found: %w", tenantSlug, err)
	}

	asset := &easm.ExternalAsset{
		TenantID: tenant.ID,
		Type:     assetType,
		Value:    value,
		Hostname: hostname,
		Port:     port,
		Source:   easm.SourceManual,
		IsNew:    true,
	}

	id, err := db.InsertExternalAsset(asset)
	if err != nil {
		return fmt.Errorf("inserting asset: %w", err)
	}

	fmt.Printf("[+] external asset added (id=%d, type=%s, value=%s)\n", id, assetType, value)
	return nil
}
