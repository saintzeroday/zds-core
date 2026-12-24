package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

const (
	nativeMaxHosts      = 4096
	nativeDialTimeout   = 600 * time.Millisecond
	nativeBannerTimeout = 500 * time.Millisecond
	nativeMaxWorkers    = 64
)

var nativeDiscoveryPorts = []int{22, 80, 443, 445, 3389, 5985, 8080, 8443}

var nativeDefaultPorts = []int{
	21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445,
	465, 587, 636, 993, 995, 1433, 1521, 2049, 2375, 2376, 3000, 3306,
	3389, 5000, 5432, 5900, 5985, 5986, 6379, 6443, 8000, 8080, 8443,
	9000, 9200, 11434, 27017,
}

var wellKnownServices = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind",
	135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap",
	443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
	636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql",
	1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
	3000: "http", 3306: "mysql", 3389: "rdp", 5000: "http",
	5432: "postgresql", 5900: "vnc", 5985: "winrm", 5986: "winrm-ssl",
	6379: "redis", 6443: "kubernetes-api", 8000: "http-alt",
	8080: "http-proxy", 8443: "https-alt", 9000: "http-alt",
	9200: "elasticsearch", 11434: "ollama", 27017: "mongodb",
}

func expandTargets(target string) ([]string, error) {
	if ip := net.ParseIP(target); ip != nil {
		return []string{ip.String()}, nil
	}
	if _, ipNet, err := net.ParseCIDR(target); err == nil {
		var ips []string
		start := make(net.IP, len(ipNet.IP))
		copy(start, ipNet.IP)
		for ip := start; ipNet.Contains(ip); incrementIP(ip) {
			if len(ips) >= nativeMaxHosts {
				return nil, fmt.Errorf("native scan target %q exceeds %d-host limit; narrow CIDR or install nmap", target, nativeMaxHosts)
			}
			ips = append(ips, ip.String())
		}
		// Drop network and broadcast addresses for IPv4 subnets larger than /31.
		if len(ips) > 2 && ipNet.IP.To4() != nil {
			ips = ips[1 : len(ips)-1]
		}
		return ips, nil
	}
	// Hostname: resolve to first IP or keep hostname directly.
	addrs, err := net.LookupHost(target)
	if err != nil || len(addrs) == 0 {
		return []string{target}, nil
	}
	return []string{addrs[0]}, nil
}

func incrementIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func parsePortSpec(spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" {
		out := make([]int, len(nativeDefaultPorts))
		copy(out, nativeDefaultPorts)
		return out, nil
	}
	seen := make(map[int]struct{})
	var ports []int
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			parts := strings.SplitN(token, "-", 2)
			lo, err1 := strconv.Atoi(parts[0])
			hi, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", token)
			}
			for p := lo; p <= hi; p++ {
				if _, ok := seen[p]; !ok {
					seen[p] = struct{}{}
					ports = append(ports, p)
				}
			}
			continue
		}
		p, err := strconv.Atoi(token)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", token)
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	return ports, nil
}

func probeTCP(ctx context.Context, host string, port int, grabBanner bool) (bool, string) {
	d := &net.Dialer{Timeout: nativeDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, ""
	}
	defer conn.Close()
	if !grabBanner {
		return true, ""
	}
	_ = conn.SetDeadline(time.Now().Add(nativeBannerTimeout))
	if port == 80 || port == 8080 || port == 8000 || port == 3000 || port == 5000 || port == 9000 {
		_, _ = fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
		sc := bufio.NewScanner(conn)
		for i := 0; i < 12 && sc.Scan(); i++ {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(strings.ToLower(line), "server:") {
				return true, strings.TrimSpace(line[len("server:"):])
			}
		}
		return true, ""
	}
	buf := make([]byte, 160)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return true, ""
	}
	line := strings.TrimSpace(strings.SplitN(string(buf[:n]), "\n", 2)[0])
	// Keep printable ASCII only for safe titles.
	var b strings.Builder
	for _, r := range line {
		if r >= 32 && r <= 126 {
			b.WriteRune(r)
		}
		if b.Len() >= 64 {
			break
		}
	}
	return true, strings.TrimSpace(b.String())
}

func reverseLookup(ctx context.Context, ip string) string {
	lctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(lctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

func writeNativeArtifact(prefix, scanCtx string, payload any) (string, error) {
	if err := os.MkdirAll(ArtifactsDir, 0o700); err != nil {
		return "", fmt.Errorf("creating runs directory: %w", err)
	}
	f, err := os.CreateTemp(ArtifactsDir, fmt.Sprintf("%s_%s_*.json", prefix, scanCtx))
	if err != nil {
		return "", fmt.Errorf("creating artifact: %w", err)
	}
	path := f.Name()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return path, nil
}

// runNativeDiscoveryContext performs standalone pure-Go TCP host discovery when
// nmap is not installed on the host.
func runNativeDiscoveryContext(ctx context.Context, target, scanContext string) (*model.ScanRun, []model.Asset, error) {
	hosts, err := expandTargets(target)
	if err != nil {
		return nil, nil, err
	}

	sr := &model.ScanRun{
		Tool:      "native-go",
		Target:    target,
		StartTime: time.Now(),
		Status:    "running",
	}

	workers := nativeMaxWorkers
	if len(hosts) < workers {
		workers = len(hosts)
	}
	if workers < 1 {
		workers = 1
	}

	hostCh := make(chan string, len(hosts))
	for _, h := range hosts {
		hostCh <- h
	}
	close(hostCh)

	var mu sync.Mutex
	var assets []model.Asset
	now := time.Now()

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range hostCh {
				if ctx.Err() != nil {
					return
				}
				alive := false
				for _, p := range nativeDiscoveryPorts {
					if ok, _ := probeTCP(ctx, host, p, false); ok {
						alive = true
						break
					}
				}
				if !alive {
					continue
				}
				a := model.Asset{
					Context:   scanContext,
					IPAddress: host,
					Hostname:  reverseLookup(ctx, host),
					FirstSeen: now,
					LastSeen:  now,
				}
				mu.Lock()
				assets = append(assets, a)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sr.EndTime = time.Now()
	if err := ctx.Err(); err != nil {
		sr.Status = "failed"
		return sr, nil, err
	}

	sort.Slice(assets, func(i, j int) bool { return assets[i].IPAddress < assets[j].IPAddress })
	artifactPath, err := writeNativeArtifact("discovery_native", scanContext, assets)
	if err == nil {
		sr.ArtifactPaths = artifactPath
	}
	sr.Status = "completed"
	return sr, assets, nil
}

// runNativePortScanContext performs standalone pure-Go TCP port scanning and
// service banner grabbing when nmap is not installed on the host.
func runNativePortScanContext(ctx context.Context, target, scanContext, portSpec string) (*model.ScanRun, []PortScanResult, error) {
	hosts, err := expandTargets(target)
	if err != nil {
		return nil, nil, err
	}
	ports, err := parsePortSpec(portSpec)
	if err != nil {
		return nil, nil, err
	}

	sr := &model.ScanRun{
		Tool:      "native-go",
		Target:    target,
		StartTime: time.Now(),
		Status:    "running",
	}

	type job struct {
		host string
		port int
	}
	jobs := make(chan job, nativeMaxWorkers*2)
	go func() {
		defer close(jobs)
		for _, h := range hosts {
			for _, p := range ports {
				select {
				case <-ctx.Done():
					return
				case jobs <- job{host: h, port: p}:
				}
			}
		}
	}()

	var mu sync.Mutex
	findingsByHost := make(map[string][]model.Finding)
	now := time.Now()

	var wg sync.WaitGroup
	for i := 0; i < nativeMaxWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				open, banner := probeTCP(ctx, j.host, j.port, true)
				if !open {
					continue
				}
				svc := wellKnownServices[j.port]
				parts := []string{fmt.Sprintf("%d/tcp", j.port)}
				if svc != "" {
					parts = append(parts, svc)
				}
				if banner != "" {
					parts = append(parts, banner)
				}
				title := strings.Join(parts, " ")
				f := model.Finding{
					Scanner:      "native-go",
					Category:     "port",
					Title:        title,
					Severity:     "info",
					Evidence:     title,
					Port:         j.port,
					Protocol:     "tcp",
					Service:      svc,
					DiscoveredAt: now,
					State:        "open",
				}
				mu.Lock()
				findingsByHost[j.host] = append(findingsByHost[j.host], f)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sr.EndTime = time.Now()
	if err := ctx.Err(); err != nil {
		sr.Status = "failed"
		return sr, nil, err
	}

	var results []PortScanResult
	for host, list := range findingsByHost {
		sort.Slice(list, func(i, j int) bool { return list[i].Port < list[j].Port })
		results = append(results, PortScanResult{
			Asset: model.Asset{
				Context:   scanContext,
				IPAddress: host,
				Hostname:  reverseLookup(ctx, host),
				FirstSeen: now,
				LastSeen:  now,
			},
			Findings: list,
		})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Asset.IPAddress < results[j].Asset.IPAddress })

	artifactPath, err := writeNativeArtifact("portscan_native", scanContext, results)
	if err == nil {
		sr.ArtifactPaths = artifactPath
	}
	sr.Status = "completed"
	return sr, results, nil
}
