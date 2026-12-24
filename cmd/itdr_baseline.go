package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

var itdrBaselineCmd = &cobra.Command{
	Use:   "baseline",
	Short: "Show user behavior baseline",
	RunE:  runITDRBaseline,
}

func init() {
	itdrCmd.AddCommand(itdrBaselineCmd)
	itdrBaselineCmd.Flags().String("user", "", "user ID")
	itdrBaselineCmd.Flags().Bool("json", false, "output results as JSON")
	itdrBaselineCmd.Flags().String("tenant", "default", "tenant slug")
	_ = itdrBaselineCmd.MarkFlagRequired("user")
}

func runITDRBaseline(cmd *cobra.Command, _ []string) error {
	userID, _ := cmd.Flags().GetString("user")
	asJSON, _ := cmd.Flags().GetBool("json")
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

	bl, err := db.GetIdentityBaseline(tenant.ID, userID)
	if err != nil {
		return fmt.Errorf("fetching baseline: %w", err)
	}
	if bl == nil {
		return fmt.Errorf("no baseline found for user %q", userID)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(bl)
	}

	fmt.Printf("\n=== Behavior Baseline: %s ===\n", userID)
	fmt.Printf("Last Seen: %s\n\n", bl.LastSeen.Format("2006-01-02 15:04:05"))

	if len(bl.TypicalIPs) > 0 {
		fmt.Println("Typical IPs:")
		for _, ip := range bl.TypicalIPs {
			fmt.Printf("  - %s\n", ip)
		}
	}

	if len(bl.TypicalGeos) > 0 {
		fmt.Println("Typical Locations:")
		for _, g := range bl.TypicalGeos {
			fmt.Printf("  - %s, %s (%.4f, %.4f)\n", g.City, g.Country, g.Lat, g.Lon)
		}
	}

	if len(bl.TypicalHours) > 0 {
		hours := make([]string, len(bl.TypicalHours))
		for i, h := range bl.TypicalHours {
			hours[i] = fmt.Sprintf("%02d:00", h)
		}
		fmt.Printf("Typical Hours: %s\n", strings.Join(hours, ", "))
	}

	if len(bl.AuthMethods) > 0 {
		fmt.Printf("Auth Methods: %s\n", strings.Join(bl.AuthMethods, ", "))
	}

	if len(bl.DeviceFingerprints) > 0 {
		fmt.Println("Device Fingerprints:")
		for _, fp := range bl.DeviceFingerprints {
			fmt.Printf("  - %s\n", fp)
		}
	}

	return nil
}
