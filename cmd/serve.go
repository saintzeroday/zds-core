// serve.go implements the "zds-core serve" command which starts the REST API
// server and optional web dashboard.
//
// Startup sequence:
//  1. Open SQLite database (auto-migrates schema to latest version)
//  2. Configure API server with auth, Wazuh EDR, and notification backends
//  3. Start threat intel feed poller as a background goroutine
//  4. Listen for HTTP on the configured port
//  5. On SIGINT/SIGTERM: stop poller, gracefully drain HTTP connections (10s timeout)
//
// Notification backends are configured via environment variables:
//   - ZDS_SLACK_WEBHOOK: Slack incoming webhook URL
//   - ZDS_WEBHOOK_URL: Generic webhook URL for alerts
package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"log"
	"strconv"

	"github.com/saintzeroday/zds-core/api"
	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/enrichment"
	"github.com/saintzeroday/zds-core/freeassess"
	"github.com/saintzeroday/zds-core/notify"
	"github.com/saintzeroday/zds-core/pkg/secfile"
	"github.com/saintzeroday/zds-core/sentinel"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/threatintel"
	"github.com/spf13/cobra"
)

func loadOrCreateSentinelAuthority(dataDir string) (*sentinel.SwarmAuthority, error) {
	keyPath := filepath.Join(dataDir, "sentinel-authority.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		seed, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr == nil && len(seed) == ed25519.SeedSize {
			return sentinel.NewSwarmAuthority(seed)
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate sentinel authority seed: %w", err)
	}
	if err := secfile.Write(keyPath, []byte(hex.EncodeToString(seed)+"\n")); err != nil {
		return nil, fmt.Errorf("persist sentinel authority key: %w", err)
	}
	return sentinel.NewSwarmAuthority(seed)
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the ZDS Core API server",
	Run: func(cmd *cobra.Command, args []string) {
		// Windows service management (no-ops / errors on other platforms).
		if install, _ := cmd.Flags().GetBool("install"); install {
			if err := installService(); err != nil {
				fmt.Fprintf(os.Stderr, "failed to install service: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("ZDS Core service installed successfully")
			return
		}
		if uninstall, _ := cmd.Flags().GetBool("uninstall"); uninstall {
			if err := uninstallService(); err != nil {
				fmt.Fprintf(os.Stderr, "failed to uninstall service: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("ZDS Core service uninstalled successfully")
			return
		}

		rt, err := buildServerRuntime(cmd)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		// When launched by the Windows Service Control Manager, run under it.
		// Returns false on a normal console run and on all non-Windows builds,
		// so the foreground signal loop is used everywhere else.
		if runAsService(rt) {
			return
		}
		rt.runForeground()
	},
}

// serverRuntime holds a constructed-but-not-yet-listening API server and its
// background poller, so the lifecycle can be driven either by a foreground
// signal loop (console) or by the Windows Service Control Manager.
type serverRuntime struct {
	db     *store.DB
	srv    *api.Server
	poller *threatintel.Poller
	addr   string
	errCh  chan error

	freeAssess       *freeassess.Service
	freeAssessCancel context.CancelFunc
}

// buildServerRuntime parses the serve flags, opens the database, wires the
// tamper-evidence ledger, TLS/mTLS, and notifiers, and constructs the API
// server. It does not start listening — call Start or runForeground for that.
func buildServerRuntime(cmd *cobra.Command) (*serverRuntime, error) {
	port, _ := cmd.Flags().GetInt("port")
	bind, _ := cmd.Flags().GetString("bind")
	apiKey, _ := cmd.Flags().GetString("api-key")
	noAuth, _ := cmd.Flags().GetBool("no-auth")
	noWeb, _ := cmd.Flags().GetBool("no-web")
	wazuhURL, _ := cmd.Flags().GetString("wazuh-url")
	wazuhUser, _ := cmd.Flags().GetString("wazuh-user")
	wazuhPassword, _ := cmd.Flags().GetString("wazuh-password")

	// Prefer env vars for secrets so they don't sit in the process list / shell
	// history. The flag, if set, still wins (explicit override).
	if wazuhPassword == "" {
		wazuhPassword = os.Getenv("ZDS_WAZUH_PASSWORD")
	}
	wazuhInsecure, _ := cmd.Flags().GetBool("wazuh-insecure")
	useTLS, _ := cmd.Flags().GetBool("tls")
	tlsCert, _ := cmd.Flags().GetString("tls-cert")
	tlsKey, _ := cmd.Flags().GetString("tls-key")
	tlsHosts, _ := cmd.Flags().GetString("tls-hosts")
	useMTLS, _ := cmd.Flags().GetBool("mtls")
	chainEnabled, _ := cmd.Flags().GetBool("chain")
	chainDir, _ := cmd.Flags().GetString("chain-dir")
	chainEndpoint, _ := cmd.Flags().GetString("chain-endpoint")

	bind, bindSource := resolveBind(bind)
	loopback := isLoopbackHost(bind)
	if noAuth && !loopback {
		return nil, fmt.Errorf("--no-auth is only allowed on a loopback bind (got %q from %s); use --bind 127.0.0.1 or enable auth", bind, bindSource)
	}

	// API key: flag > ZDS_API_KEY > <data dir>/api.key > generated on first run.
	var apiKeySource string
	if noAuth {
		if apiKey != "" || os.Getenv("ZDS_API_KEY") != "" {
			return nil, fmt.Errorf("--no-auth conflicts with a configured API key; remove one")
		}
	} else {
		var created bool
		var err error
		apiKey, apiKeySource, created, err = resolveAPIKey(apiKey)
		if err != nil {
			return nil, err
		}
		if created {
			fmt.Printf("[*] generated a new API key at %s (read it with: zds-core apikey show)\n", apiKeyPath())
		}
	}

	db, err := store.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	// Immutable tamper-evidence ledger (SaintChain), embedded by default. It
	// stores content hashes of audit/finding/backup/custody events so tampering
	// with the SQLite record is detectable. Default dir sits beside the DB.
	if chainEnabled {
		if chainEndpoint != "" {
			// Tamper-PROOF mode: anchor to a separate SaintChain daemon (its own
			// process/owner holds the key, so ZDS can't rewrite history).
			chain.SetDefault(chain.Remote(chainEndpoint))
			fmt.Printf("[*] tamper-evidence ledger enabled (remote SaintChain) at %s\n", chainEndpoint)
		} else {
			if chainDir == "" {
				chainDir = filepath.Join(filepath.Dir(dbPath), "zds-chain")
			}
			anchor, cerr := chain.Open(chainDir)
			if cerr != nil {
				db.Close()
				return nil, fmt.Errorf("opening tamper-evidence ledger: %w", cerr)
			}
			chain.SetDefault(anchor)
			fmt.Printf("[*] tamper-evidence ledger enabled (embedded SaintChain) at %s\n", chainDir)
		}
	}

	addr := net.JoinHostPort(bind, strconv.Itoa(port))
	opts := []api.Option{api.WithAddr(addr)}
	if rootCmd.Version != "" {
		opts = append(opts, api.WithVersion(rootCmd.Version))
	}
	if sa, saErr := loadOrCreateSentinelAuthority(filepath.Dir(dbPath)); saErr == nil {
		opts = append(opts, api.WithSentinelAuthority(sa))
	} else {
		log.Printf("[!] sentinel authority persistence warning: %v", saErr)
	}
	if apiKey != "" {
		opts = append(opts, api.WithAPIKey(apiKey))
	}
	if !noWeb {
		opts = append(opts, api.WithWebEnabled())
	}
	if wazuhURL != "" {
		opts = append(opts, api.WithWazuh(wazuhURL, wazuhUser, wazuhPassword, wazuhInsecure))
	}

	// TLS: agents pin the server cert (defeats MITM). If --tls is set without a
	// cert/key, generate a self-signed cert — trust is by pin, not by CA chain.
	if useTLS || tlsCert != "" {
		var certPEM, keyPEM []byte
		if tlsCert != "" && tlsKey != "" {
			certPEM, err = os.ReadFile(tlsCert)
			if err == nil {
				keyPEM, err = os.ReadFile(tlsKey)
			}
			if err != nil {
				db.Close()
				return nil, fmt.Errorf("reading TLS cert/key: %w", err)
			}
		} else {
			hosts := []string{"localhost", "127.0.0.1", "::1"}
			if tlsHosts != "" {
				for _, h := range strings.Split(tlsHosts, ",") {
					if h = strings.TrimSpace(h); h != "" {
						hosts = append(hosts, h)
					}
				}
			}
			regenerate, _ := cmd.Flags().GetBool("tls-regenerate")
			var created bool
			var warnings []string
			certPEM, keyPEM, created, warnings, err = loadOrCreateServerCert(tlsIdentityDir(), hosts, regenerate)
			if err != nil {
				db.Close()
				return nil, err
			}
			if created {
				fmt.Printf("[*] generated self-signed TLS identity in %s\n", tlsIdentityDir())
			} else {
				fmt.Printf("[*] loaded TLS identity from %s (pin unchanged)\n", tlsIdentityDir())
			}
			for _, w := range warnings {
				fmt.Printf("[!] TLS: %s\n", w)
			}
		}
		opts = append(opts, api.WithTLS(certPEM, keyPEM))
		if pin := api.CertPinFromPEM(certPEM); pin != "" {
			fmt.Printf("[*] TLS enabled — server cert pin (give to agents via -server-pin):\n    sha256:%s\n", pin)
		}

		// mTLS: per-agent client certs issued at enrollment. CA lives next to the DB.
		if useMTLS {
			caDir := filepath.Join(filepath.Dir(dbPath), "agent-ca")
			ca, cerr := api.LoadOrCreateCA(caDir)
			if cerr != nil {
				db.Close()
				return nil, fmt.Errorf("initializing agent CA: %w", cerr)
			}
			opts = append(opts, api.WithMTLS(ca))
			fmt.Printf("[*] mTLS enabled — agents get a client cert at enrollment (CA: %s)\n", caDir)
		}
	} else if useMTLS {
		db.Close()
		return nil, fmt.Errorf("--mtls requires --tls")
	}

	// Initialize notification backends from environment.
	var backends []notify.Notifier
	if url := os.Getenv("ZDS_SLACK_WEBHOOK"); url != "" {
		backends = append(backends, notify.NewSlackNotifier(url))
		fmt.Println("[*] Slack notifier enabled")
	}
	if url := os.Getenv("ZDS_WEBHOOK_URL"); url != "" {
		backends = append(backends, notify.NewWebhookNotifier(url))
		fmt.Println("[*] Webhook notifier enabled")
	}
	if len(backends) > 0 {
		opts = append(opts, api.WithNotifier(notify.NewMultiNotifier(backends...)))
	}

	// Free self-serve external assessment (lead generation). Enabled only when
	// a base URL, a Shodan key, and SMTP settings are all present — otherwise
	// the public endpoints stay off. Everything here is passive-only.
	var freeAssessSvc *freeassess.Service
	if baseURL := os.Getenv("ZDS_FREEASSESS_BASE_URL"); baseURL != "" {
		shodanKey := os.Getenv("SHODAN_API_KEY")
		smtpHost := os.Getenv("ZDS_SMTP_HOST")
		smtpFrom := os.Getenv("ZDS_SMTP_FROM")
		switch {
		case shodanKey == "":
			fmt.Println("[!] free assessment disabled: SHODAN_API_KEY not set")
		case smtpHost == "" || smtpFrom == "":
			fmt.Println("[!] free assessment disabled: ZDS_SMTP_HOST/ZDS_SMTP_FROM not set")
		default:
			// Global daily Shodan budget: hard ceiling on live lookups/day across
			// all assessments (credit-burn defense). Enforced in the enricher so
			// cache hits never consume it. Override with
			// ZDS_FREEASSESS_DAILY_SHODAN_BUDGET; defaults to 500.
			dailyBudget := 500
			if b, berr := strconv.Atoi(os.Getenv("ZDS_FREEASSESS_DAILY_SHODAN_BUDGET")); berr == nil && b > 0 {
				dailyBudget = b
			}
			shodan, serr := enrichment.NewShodanEnricher(
				map[string]string{"api_key": shodanKey},
				enrichment.WithRateLimit(1100*time.Millisecond),
				enrichment.WithMaxRetries(3),
				enrichment.WithPersistentCache(store.NewShodanCache(db, 7*24*time.Hour)),
				enrichment.WithCacheTTL(7*24*time.Hour),
				enrichment.WithDailyBudget(dailyBudget),
			)
			if serr != nil {
				db.Close()
				return nil, fmt.Errorf("initializing shodan client: %w", serr)
			}
			assessor := freeassess.New(
				freeassess.WithShodan(shodan),
				freeassess.WithConfig(freeassess.Config{EnableWhois: true}),
			)
			// When served behind Cloudflare's proxy, trust CF-Connecting-IP so the
			// per-IP rate limits see the real visitor IP, not the edge IP.
			if cf := strings.ToLower(os.Getenv("ZDS_TRUST_CLOUDFLARE")); cf == "1" || cf == "true" || cf == "yes" {
				opts = append(opts, api.WithTrustedCloudflare())
				fmt.Println("[*] Free assessment: trusting Cloudflare CF-Connecting-IP")
			}
			smtpPort := 587
			if p, perr := strconv.Atoi(os.Getenv("ZDS_SMTP_PORT")); perr == nil && p > 0 {
				smtpPort = p
			}
			mailer := &freeassess.SMTPMailer{
				Host:     smtpHost,
				Port:     smtpPort,
				From:     smtpFrom,
				FromName: os.Getenv("ZDS_SMTP_FROM_NAME"),
				Username: os.Getenv("ZDS_SMTP_USER"),
				Password: os.Getenv("ZDS_SMTP_PASSWORD"),
			}
			freeAssessSvc = freeassess.NewService(db, assessor, mailer,
				log.New(os.Stdout, "[free-assessment] ", log.LstdFlags),
				freeassess.ServiceConfig{BaseURL: strings.TrimRight(baseURL, "/")})
			opts = append(opts, api.WithFreeAssess(freeAssessSvc))
			fmt.Println("[*] Free self-serve external assessment enabled (passive-only)")
		}
	}

	srv := api.NewServer(db, opts...)

	tlsOn := useTLS || tlsCert != ""
	fmt.Printf("[*] Starting ZDS Core server on %s (bind from %s; TLS %s; mTLS %s)\n",
		addr, bindSource, onOff(tlsOn), onOff(useMTLS && tlsOn))
	if !loopback && !tlsOn {
		fmt.Println("[!] WARNING: listening on a non-loopback address without TLS — API keys and data cross the network in plaintext; use --tls")
	}
	if apiKey != "" {
		fmt.Printf("[*] API key authentication enabled (key from %s)\n", apiKeySource)
	} else {
		fmt.Println("[!] WARNING: Running with --no-auth — ALL API endpoints are unauthenticated")
	}
	if !noWeb {
		scheme := "http"
		if tlsOn {
			scheme = "https"
		}
		fmt.Printf("[*] Web dashboard enabled at %s://%s/\n", scheme, addr)
	}

	return &serverRuntime{
		db:         db,
		srv:        srv,
		poller:     threatintel.NewPoller(db, nil, 0),
		addr:       addr,
		freeAssess: freeAssessSvc,
	}, nil
}

// Start launches the background threat-intel poller and the HTTP server. It
// returns immediately; server errors arrive on rt.errCh.
func (rt *serverRuntime) Start() {
	rt.poller.Start(context.Background())
	fmt.Println("[*] Threat intel feed poller started")
	if rt.freeAssess != nil {
		ctx, cancel := context.WithCancel(context.Background())
		rt.freeAssessCancel = cancel
		go rt.freeAssess.StartWorker(ctx, 15*time.Second, 4)
		fmt.Println("[*] Free-assessment worker started")
	}
	rt.errCh = make(chan error, 1)
	go func() { rt.errCh <- rt.srv.Start() }()
}

// Stop drains the poller, gracefully shuts the HTTP server (10s), and closes
// the database. Safe to call once after Start.
func (rt *serverRuntime) Stop() {
	rt.poller.Stop()
	fmt.Println("[*] Threat intel feed poller stopped")
	if rt.freeAssessCancel != nil {
		rt.freeAssessCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rt.srv.Shutdown(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown error: %v\n", err)
	}
	rt.db.Close()
}

// runForeground starts the server and blocks until SIGINT/SIGTERM or a fatal
// server error — the console (non-service) execution path.
func (rt *serverRuntime) runForeground() {
	rt.Start()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-quit:
		fmt.Printf("\n[*] Received %s, shutting down...\n", sig)
		rt.Stop()
	case err := <-rt.errCh:
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	}
}

// defaultBind keeps a fresh server reachable only from this machine; remote
// agents and packaged service installs opt in with --bind 0.0.0.0 (or ::).
const defaultBind = "127.0.0.1"

// resolveBind returns the listen host and where it came from: the --bind
// flag, then ZDS_BIND, then the loopback default.
func resolveBind(flagBind string) (host, source string) {
	if flagBind != "" {
		return flagBind, "--bind flag"
	}
	if env := os.Getenv("ZDS_BIND"); env != "" {
		return env, "ZDS_BIND"
	}
	return defaultBind, "default"
}

// isLoopbackHost reports whether host only accepts local connections.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func init() {
	serveCmd.Flags().Int("port", 8443, "port to listen on")
	serveCmd.Flags().String("bind", "", "address to listen on: 127.0.0.1 (default, local only), 0.0.0.0 or :: (all interfaces, needed for remote agents), or a specific IP/hostname; env ZDS_BIND")
	serveCmd.Flags().String("api-key", "", "API key for authentication (min 16 chars; prefer env ZDS_API_KEY, or omit to use/generate <data dir>/api.key)")
	serveCmd.Flags().Bool("no-auth", false, "explicitly disable API key authentication (development only; loopback bind only)")
	serveCmd.Flags().Bool("no-web", false, "disable web dashboard (API only)")
	serveCmd.Flags().String("wazuh-url", "", "Wazuh Manager API URL (e.g. https://localhost:55000)")
	serveCmd.Flags().String("wazuh-user", "wazuh-wui", "Wazuh API user")
	serveCmd.Flags().String("wazuh-password", "", "Wazuh API password (prefer env ZDS_WAZUH_PASSWORD)")
	serveCmd.Flags().Bool("wazuh-insecure", false, "skip TLS verification for Wazuh API")
	serveCmd.Flags().Bool("tls", false, "serve HTTPS with a self-signed cert stored in <data dir>/tls (stable pin for agents); prints the cert pin")
	serveCmd.Flags().String("tls-cert", "", "path to a TLS certificate (PEM); use with --tls-key instead of self-signed")
	serveCmd.Flags().String("tls-key", "", "path to the TLS private key (PEM)")
	serveCmd.Flags().String("tls-hosts", "", "extra SAN hosts for the self-signed cert (comma-separated IPs/DNS)")
	serveCmd.Flags().Bool("tls-regenerate", false, "replace the stored self-signed TLS identity (<data dir>/tls); changes the pin agents use")
	serveCmd.Flags().Bool("mtls", false, "issue each agent a client cert at enrollment and require it (per-agent identity; needs --tls)")
	serveCmd.Flags().Bool("chain", true, "anchor audit/finding/backup/custody events to the immutable tamper-evidence ledger")
	serveCmd.Flags().String("chain-dir", "", "embedded ledger data dir (default: <db dir>/zds-chain)")
	serveCmd.Flags().String("chain-endpoint", "", "anchor to a remote SaintChain daemon URL instead of embedded (tamper-proof; e.g. http://127.0.0.1:7433)")
	serveCmd.Flags().Bool("install", false, "install as a Windows service that runs this serve command (Windows only)")
	serveCmd.Flags().Bool("uninstall", false, "remove the Windows service (Windows only)")
	rootCmd.AddCommand(serveCmd)
}
