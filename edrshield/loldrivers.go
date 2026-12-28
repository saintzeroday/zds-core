package edrshield

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// lolDriversURL is the LOLDrivers.io JSON feed URL.
const lolDriversURL = "https://www.loldrivers.io/api/drivers.json"

// lolDriverEntry matches the JSON structure from loldrivers.io API.
type lolDriverEntry struct {
	ID       string `json:"Id"`
	Author   string `json:"Author"`
	Category string `json:"Category"`
	Commands struct {
		Description string `json:"Description"`
		Command     string `json:"Command"`
	} `json:"Commands"`
	KnownVulnerableSamples []struct {
		SHA256   string `json:"SHA256"`
		MD5      string `json:"MD5"`
		Filename string `json:"Filename"`
	} `json:"KnownVulnerableSamples"`
}

// FetchLOLDrivers downloads the LOLDrivers.io feed and returns the raw JSON.
func FetchLOLDrivers(client *http.Client) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Get(lolDriversURL)
	if err != nil {
		return nil, fmt.Errorf("fetching loldrivers feed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("loldrivers returned status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 50<<20))
}

// ParseLOLDrivers parses the LOLDrivers.io JSON feed into LOLDriver structs.
func ParseLOLDrivers(data []byte) ([]LOLDriver, error) {
	var entries []lolDriverEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parsing loldrivers json: %w", err)
	}

	var drivers []LOLDriver
	for _, entry := range entries {
		for _, sample := range entry.KnownVulnerableSamples {
			if sample.SHA256 == "" {
				continue
			}
			d := LOLDriver{
				SHA256:      strings.ToLower(sample.SHA256),
				MD5:         strings.ToLower(sample.MD5),
				FileName:    sample.Filename,
				Description: entry.Commands.Description,
				Category:    strings.ToLower(entry.Category),
			}
			if entry.Commands.Command != "" {
				d.Commands = []string{entry.Commands.Command}
			}
			drivers = append(drivers, d)
		}
	}
	return drivers, nil
}

// BuiltInHighRiskBYOVDDrivers returns a curated offline baseline of vulnerable
// signed kernel drivers actively abused by ransomware and EDR-killer tooling
// (e.g., EDRKillShifter, Terminator, Backstab). Enables immediate BYOVD
// detection in air-gapped or freshly initialized deployments before the remote
// LOLDrivers.io feed is synced.
func BuiltInHighRiskBYOVDDrivers() []LOLDriver {
	return []LOLDriver{
		{FileName: "rtcore64.sys", Category: "vulnerable driver", Description: "MSI Afterburner kernel R/W primitive abused by EDR killers"},
		{FileName: "dbutil_2_3.sys", Category: "vulnerable driver", Description: "Dell BIOS utility arbitrary kernel R/W (CVE-2021-21551)"},
		{FileName: "procexp152.sys", Category: "vulnerable driver", Description: "Process Explorer driver abused by Backstab/EDRKillShifter to terminate EDR"},
		{FileName: "zam64.sys", Category: "vulnerable driver", Description: "Zemana AntiMalware driver abused by Terminator/ransomware EDR killers"},
		{FileName: "truesight.sys", Category: "vulnerable driver", Description: "Adlice RogueKiller driver abused to terminate protected security processes"},
		{FileName: "iqvw64e.sys", Category: "vulnerable driver", Description: "Intel Network Adapter diagnostic driver arbitrary physical memory R/W"},
		{FileName: "gdrv.sys", Category: "vulnerable driver", Description: "Gigabyte driver physical memory R/W (CVE-2018-19320)"},
		{FileName: "aswarpot.sys", Category: "vulnerable driver", Description: "Avast Anti-Rootkit driver abused to kill security agent processes"},
		{FileName: "ksapi64.sys", Category: "vulnerable driver", Description: "Kernel security helper abused in BYOVD EDR termination chains"},
		{FileName: "bdapiutil64.sys", Category: "vulnerable driver", Description: "Vulnerable signed utility driver abused to disable security sensors"},
		{FileName: "kprocesshacker.sys", Category: "vulnerable driver", Description: "Process Hacker kernel driver abused for privileged process termination"},
		{FileName: "mhyprot2.sys", Category: "vulnerable driver", Description: "Anti-cheat kernel driver abused by ransomware crews to blind AV/EDR"},
	}
}
