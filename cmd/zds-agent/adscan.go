package main

import (
	"encoding/json"
	"fmt"

	"github.com/saintzeroday/zds-core/scanner"
)

// adScanParams is the JSON payload for an ad_scan task. When the agent runs on a
// domain controller, point server at 127.0.0.1 — the AD assessment then runs
// LOCALLY and reports back over the agent's channel, with NO inbound LDAP exposed
// on the DC. (It also works against a reachable DC when the agent runs nearby.)
type adScanParams struct {
	Server   string `json:"server"`
	BaseDN   string `json:"base_dn"`
	User     string `json:"user"`
	Password string `json:"password"`
	Insecure bool   `json:"insecure"`
}

// runADScanTask runs the SaintKnight AD security assessment from the agent and
// returns the result as JSON (stored as the task output, reported to the console).
func runADScanTask(params string) (string, error) {
	var p adScanParams
	if err := json.Unmarshal([]byte(params), &p); err != nil {
		return "", fmt.Errorf("invalid ad_scan params (expect JSON {server,base_dn,user,password,insecure}): %w", err)
	}
	conn, err := scanner.DialLDAP(p.Server, p.Insecure)
	if err != nil {
		return "", fmt.Errorf("ldap connect: %w", err)
	}
	defer conn.Close()
	if err := scanner.BindLDAP(conn, p.User, p.Password); err != nil {
		return "", fmt.Errorf("ldap bind: %w", err)
	}
	data, err := scanner.CollectADData(conn, p.BaseDN)
	if err != nil {
		return "", fmt.Errorf("collect: %w", err)
	}
	result, err := scanner.RunADScan(data)
	if err != nil {
		return "", fmt.Errorf("scan: %w", err)
	}
	out, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}
