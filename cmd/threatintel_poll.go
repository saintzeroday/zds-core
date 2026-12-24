package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/threatintel"
	"github.com/spf13/cobra"
)

var threatintelPollCmd = &cobra.Command{
	Use:   "poll",
	Short: "Poll enabled threat feeds for new IOCs",
	Run: func(cmd *cobra.Command, args []string) {
		once, _ := cmd.Flags().GetBool("once")

		db, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
			os.Exit(1)
		}
		defer db.Close()

		poller := threatintel.NewPoller(db, nil, 0)

		if once {
			fmt.Println("[*] Running single poll cycle...")
			poller.PollAll(context.Background())
			fmt.Println("[*] Poll cycle complete.")
			return
		}

		fmt.Println("[*] Starting threat feed poller (Ctrl+C to stop)...")
		poller.Start(context.Background())

		quit := make(chan os.Signal, 1)
		signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
		sig := <-quit
		fmt.Printf("\n[*] Received %s, stopping poller...\n", sig)
		poller.Stop()
		fmt.Println("[*] Poller stopped.")
	},
}

func init() {
	threatintelPollCmd.Flags().Bool("once", false, "run one poll cycle and exit")
	threatintelCmd.AddCommand(threatintelPollCmd)
}
