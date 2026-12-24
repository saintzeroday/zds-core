package cmd

import (
	"fmt"
	"os"

	"github.com/saintzeroday/zds-core/edrshield"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var edrShieldSyncLOLDriversCmd = &cobra.Command{
	Use:   "sync-loldrivers",
	Short: "Sync LOLDrivers.io vulnerable driver database",
	RunE: func(cmd *cobra.Command, _ []string) error {
		db, err := store.Open(dbPath)
		if err != nil {
			return err
		}
		defer db.Close()

		filePath, _ := cmd.Flags().GetString("file")

		var data []byte
		if filePath != "" {
			data, err = os.ReadFile(filePath)
			if err != nil {
				return fmt.Errorf("reading file: %w", err)
			}
			fmt.Printf("[*] Loading LOLDrivers from %s\n", filePath)
		} else {
			fmt.Println("[*] Fetching LOLDrivers from loldrivers.io...")
			data, err = edrshield.FetchLOLDrivers(nil)
			if err != nil {
				return err
			}
		}

		drivers, err := edrshield.ParseLOLDrivers(data)
		if err != nil {
			return err
		}

		synced := 0
		for _, d := range drivers {
			if upsertErr := db.UpsertLOLDriver(&d); upsertErr == nil {
				synced++
			}
		}

		fmt.Printf("[+] Synced %d vulnerable drivers\n", synced)
		return nil
	},
}

func init() {
	edrShieldCmd.AddCommand(edrShieldSyncLOLDriversCmd)
	edrShieldSyncLOLDriversCmd.Flags().String("file", "", "load from local JSON file instead of API")
}
