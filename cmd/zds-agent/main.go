package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/saintzeroday/zds-core/sentinel"
)

var (
	version = "1.0.0"
)

func main() {
	serverURL := flag.String("server", "", "ZDS Core server URL (e.g. https://10.0.0.5:8443)")
	apiKey := flag.String("api-key", "", "API key for authentication (prefer ZDS_API_KEY or -api-key-file to keep it out of the process list)")
	apiKeyFile := flag.String("api-key-file", agentKeyFile(), "file holding the API key (owner-only; written by -install)")
	tenantSlug := flag.String("tenant", "default", "tenant slug")
	enrollSecret := flag.String("enroll-secret", "", "tenant enrollment token (required if the tenant sets one)")
	heartbeatSec := flag.Int("heartbeat", 60, "heartbeat interval in seconds")
	collectSec := flag.Int("collect", 300, "collection interval in seconds")
	insecure := flag.Bool("insecure", false, "skip TLS certificate verification (for self-signed certs)")
	serverPin := flag.String("server-pin", "", "pin the server's cert SHA-256 (hex, sha256: prefix ok) — defeats MITM, works with self-signed")
	insecureAck := flag.Bool("i-understand-insecure", false, "required to start with -insecure and no -server-pin (acknowledges MITM exposure)")
	install := flag.Bool("install", false, "install as Windows service")
	uninstall := flag.Bool("uninstall", false, "uninstall Windows service")
	sentinelEnabled := flag.Bool("sentinel", false, "enable embedded Sentinel 3-tier LLM triage inside zds-agent")
	sentinelOnce := flag.Bool("sentinel-once", false, "collect live host telemetry, run Sentinel 3-tier triage once, print JSON report, and exit")
	sentinelTinyURL := flag.String("sentinel-tiny-url", "http://127.0.0.1:8091", "Tier-1 tiny on-host model loopback URL")
	sentinelTinyModel := flag.String("sentinel-tiny-model", "LFM2.5-350M-Q8_0", "Tier-1 tiny model ID")
	sentinelLocalURL := flag.String("sentinel-local-url", "http://127.0.0.1:8080", "Tier-2 local supervisor model loopback URL")
	sentinelLocalModel := flag.String("sentinel-local-model", "Qwen4-35B-A3B-Q4_K_M", "Tier-2 local supervisor model ID")
	sentinelFrontierURL := flag.String("sentinel-frontier-url", "", "optional Tier-3 frontier model endpoint (https://...)")
	sentinelFrontierModel := flag.String("sentinel-frontier-model", "", "optional Tier-3 frontier model ID")
	sentinelFrontierProvider := flag.String("sentinel-frontier-provider", "openai", "Tier-3 frontier provider (openai|anthropic)")
	sentinelWatchSec := flag.Int("sentinel-watch-sec", 5, "real-time behavioral host watcher interval in seconds when -sentinel is enabled")
	sentinelGossipListen := flag.String("sentinel-gossip-listen", "", "optional LAN P2P gossip UDP listen address (e.g. 0.0.0.0:9443)")
	sentinelGossipPeers := flag.String("sentinel-gossip-peers", "", "comma-separated LAN P2P gossip peer UDP addresses")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	var gossipPeers []string
	if *sentinelGossipPeers != "" {
		for _, p := range strings.Split(*sentinelGossipPeers, ",") {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				gossipPeers = append(gossipPeers, trimmed)
			}
		}
	}

	sentinelCfg := sentinel.Config{
		Enabled:                 *sentinelEnabled || *sentinelOnce,
		TinyEndpoint:            *sentinelTinyURL,
		TinyModel:               *sentinelTinyModel,
		LocalEndpoint:           *sentinelLocalURL,
		LocalModel:              *sentinelLocalModel,
		FrontierEndpoint:        *sentinelFrontierURL,
		FrontierModel:           *sentinelFrontierModel,
		FrontierProvider:        *sentinelFrontierProvider,
		FrontierAPIKey:          os.Getenv("ZDS_SENTINEL_FRONTIER_API_KEY"),
		EscalateCriticalToTier3: *sentinelFrontierURL != "",
	}

	if *showVersion {
		fmt.Printf("zds-agent %s\n", version)
		os.Exit(0)
	}

	if *sentinelOnce {
		if err := runSentinelOnce(sentinelCfg); err != nil {
			log.Fatalf("sentinel triage failed: %v", err)
		}
		return
	}

	if *install {
		if err := installService(); err != nil {
			log.Fatalf("failed to install service: %v", err)
		}
		fmt.Println("ZDS Agent service installed successfully")
		return
	}

	if *uninstall {
		if err := uninstallService(); err != nil {
			log.Fatalf("failed to uninstall service: %v", err)
		}
		fmt.Println("ZDS Agent service uninstalled successfully")
		return
	}

	if *serverURL == "" {
		log.Fatal("--server is required")
	}
	if isPlaceholder(*serverURL) {
		log.Fatalf("--server %q is a placeholder; set the real server URL", *serverURL)
	}
	// The admin API key is optional: an agent can enroll with the tenant
	// enrollment secret alone and then use its own per-agent token.
	key, keySource, err := resolveAgentAPIKey(*apiKey, *apiKeyFile)
	switch {
	case err == nil && isPlaceholder(key):
		log.Fatalf("API key from %s is a placeholder; set the real key", keySource)
	case err == nil:
		log.Printf("[*] API key from %s", keySource)
	case *enrollSecret != "" || hasSavedToken(agentStateFile()):
		key = ""
		log.Printf("[*] no API key; authenticating with the enrollment secret / per-agent token")
	default:
		log.Fatal(err)
	}

	if *insecure && *serverPin == "" {
		// Fail closed: -insecure with no pin disables all server verification on a
		// channel that can run dispatched commands. Require an explicit override.
		if !*insecureAck {
			log.Fatal("refusing to start: -insecure disables MITM protection on the command channel. Use -server-pin <sha256> (recommended), or pass -i-understand-insecure to override.")
		}
		log.Println("[!] WARNING: TLS verification disabled and explicitly acknowledged — vulnerable to MITM")
	}
	if *serverPin != "" {
		log.Println("[*] server cert pinning enabled — connection rejected unless the cert matches the pin")
	}

	cfg := &Config{
		ServerURL:            *serverURL,
		APIKey:               key,
		TenantSlug:           *tenantSlug,
		EnrollSecret:         *enrollSecret,
		HeartbeatSec:         *heartbeatSec,
		CollectSec:           *collectSec,
		AgentVersion:         version,
		StateFilePath:        agentStateFile(),
		Insecure:             *insecure,
		ServerPin:            *serverPin,
		Sentinel:             sentinelCfg,
		SentinelWatchSec:     *sentinelWatchSec,
		SentinelGossipListen: *sentinelGossipListen,
		SentinelGossipPeers:  gossipPeers,
	}

	a, err := NewAgent(cfg)
	if err != nil {
		log.Fatalf("failed to initialize agent: %v", err)
	}

	// Try to run as Windows service first; falls back to foreground if not a service
	if runAsService(a) {
		return
	}

	// Foreground mode
	log.Printf("[*] ZDS Agent %s starting in foreground mode", version)
	if err := a.Start(); err != nil {
		log.Fatalf("agent start failed: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("[*] shutting down...")
	a.Stop()

	// Give goroutines time to finish
	time.Sleep(500 * time.Millisecond)
}
