package cmd

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/saintzeroday/zds-core/connector/malcolm"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func newMalcolmCommand() *cobra.Command {
	root := &cobra.Command{Use: "malcolm", Short: "Local Malcolm connection and tenant-scoped network evidence"}
	root.AddCommand(&cobra.Command{Use: "status", Args: cobra.NoArgs, Short: "Check the configured local Malcolm service", RunE: func(cmd *cobra.Command, _ []string) error {
		client, err := malcolm.FromEnv()
		if err != nil {
			return err
		}
		defer client.Close()
		s, err := client.Status(cmd.Context())
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(s)
	}})
	for _, live := range []bool{false, true} {
		live := live
		name := "import"
		short := "Import a native Malcolm document-lookup JSON export"
		if live {
			name = "sync"
			short = "Retrieve selected asset traffic from local Malcolm and import it"
		}
		c := &cobra.Command{Use: name, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			tenant, _ := cmd.Flags().GetInt64("tenant")
			asset, _ := cmd.Flags().GetInt64("asset")
			if tenant <= 0 || asset <= 0 {
				return errors.New("explicit positive --tenant and --asset are required")
			}
			var b []byte
			var err error
			if !live {
				path, _ := cmd.Flags().GetString("input")
				info, e := os.Lstat(path)
				if e != nil || !info.Mode().IsRegular() || info.Size() > malcolm.MaxBytes {
					return errors.New("input must be a regular Malcolm JSON export of at most 8 MiB")
				}
				f, e := os.Open(path)
				if e != nil {
					return e
				}
				b, err = io.ReadAll(io.LimitReader(f, malcolm.MaxBytes+1))
				f.Close()
				if err != nil {
					return err
				}
			}
			db, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer db.Close()
			if live {
				a, e := db.GetAsset(asset, tenant)
				if e != nil {
					return e
				}
				if a == nil {
					return errors.New("asset not found in selected tenant")
				}
				client, e := malcolm.FromEnv()
				if e != nil {
					return e
				}
				defer client.Close()
				from, _ := cmd.Flags().GetString("from")
				to, _ := cmd.Flags().GetString("to")
				direction, _ := cmd.Flags().GetString("direction")
				b, err = client.Lookup(cmd.Context(), a.IPAddress, direction, from, to)
				if err != nil {
					return err
				}
			}
			result, err := db.ImportMalcolm(tenant, asset, b)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}}
		c.Flags().Int64("tenant", 0, "existing customer/tenant ID")
		c.Flags().Int64("asset", 0, "existing asset ID in that customer")
		if live {
			c.Flags().String("from", "", "inclusive RFC3339 beginning")
			c.Flags().String("to", "", "inclusive RFC3339 end, at most 24 hours later")
			c.Flags().String("direction", "destination", "source or destination asset traffic")
		} else {
			c.Flags().String("input", "", "native /mapi/document JSON export")
		}
		root.AddCommand(c)
	}
	return root
}
func init() { rootCmd.AddCommand(newMalcolmCommand()) }
