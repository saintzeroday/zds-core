// routes_actions.go implements the API action endpoints that trigger
// long-running operations: network discovery, port scanning, the full
// scan pipeline, vulnerability feed syncs, and IOC blocklist imports.
//
// All action handlers follow the same pattern:
//  1. Validate the request body
//  2. Register a job with the JobTracker
//  3. Launch the operation in a goroutine
//  4. Return HTTP 202 with the job_id immediately
//
// The goroutine updates the job's status/message as it progresses and
// marks it complete or failed when done. Clients poll GET /api/v1/jobs/{id}.
//
// The pipeline endpoint (handleRunPipeline) orchestrates a multi-step workflow:
//
//	discovery -> port scan -> enrichment (if WinRM creds provided) -> IOC correlation
package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/saintzeroday/zds-core/feed"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/scanner"
)

// --- Scan Actions ---

type scanRequest struct {
	Context  string `json:"context"`  // "internal" or "external"
	Target   string `json:"target"`   // IP, subnet, hostname
	Ports    string `json:"ports"`    // optional port list
	User     string `json:"user"`     // optional WinRM user
	Password string `json:"password"` // optional WinRM password
}

func (s *Server) handleRunDiscovery(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	var req scanRequest
	if err := decodeActionJSONBody(http.MaxBytesReader(w, r.Body, 10<<20), &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Context == "" || req.Target == "" {
		writeError(w, http.StatusBadRequest, "context and target are required")
		return
	}
	if req.Context != "internal" && req.Context != "external" {
		writeError(w, http.StatusBadRequest, "context must be 'internal' or 'external'")
		return
	}

	scope := tenantID(r)
	jobID, err := s.jobs.StartForTenant(tenantID(r), "discovery", req.Target)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "job tracking unavailable")
		return
	}
	scanCtx, cancelScan := context.WithCancel(s.ctx)
	go func() {
		defer cancelScan()
		sr, assets, err := scanner.RunDiscoveryContext(scanCtx, req.Target, req.Context)
		if err != nil {
			s.jobs.Fail(jobID, err.Error())
			return
		}
		sr.TenantID = scope

		if _, err := s.db.InsertScanRun(sr); err != nil {
			s.jobs.Fail(jobID, "recording discovery scan failed")
			log.Printf("actions: record scan run: %v", err)
			return
		}
		ips := make([]string, 0, len(assets))
		for _, asset := range assets {
			ips = append(ips, asset.IPAddress)
		}
		assetIDs, err := s.db.GetAssetIDsByIP(req.Context, ips, scope)
		if err != nil {
			s.jobs.Fail(jobID, "looking up discovered assets failed")
			return
		}

		var newAssets, updatedAssets, skipped int
		for _, a := range assets {
			if assetIDs[a.IPAddress] != 0 {
				if err := s.db.UpdateLastSeen(req.Context, a.IPAddress, a.LastSeen, scope); err != nil {
					log.Printf("discovery: failed to update last_seen for %s: %v", a.IPAddress, err)
					skipped++
					continue
				}
				updatedAssets++
			} else {
				a.TenantID = scope
				id, err := s.db.InsertAsset(&a)
				if err != nil {
					log.Printf("discovery: failed to insert asset %s: %v", a.IPAddress, err)
					skipped++
					continue
				}
				assetIDs[a.IPAddress] = id
				newAssets++
			}
		}

		msg := fmt.Sprintf("discovered %d hosts (%d new, %d updated)", len(assets), newAssets, updatedAssets)
		if skipped > 0 {
			msg += fmt.Sprintf(", %d skipped due to errors", skipped)
		}
		if skipped > 0 {
			s.jobs.Fail(jobID, msg)
		} else {
			s.jobs.Complete(jobID, msg)
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "running"})
}

func (s *Server) handleRunPortScan(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	var req scanRequest
	if err := decodeActionJSONBody(http.MaxBytesReader(w, r.Body, 10<<20), &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Context == "" || req.Target == "" {
		writeError(w, http.StatusBadRequest, "context and target are required")
		return
	}
	if req.Context != "internal" && req.Context != "external" {
		writeError(w, http.StatusBadRequest, "context must be 'internal' or 'external'")
		return
	}

	scope := tenantID(r)
	jobID, err := s.jobs.StartForTenant(tenantID(r), "portscan", req.Target)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "job tracking unavailable")
		return
	}
	scanCtx, cancelScan := context.WithCancel(s.ctx)
	go func() {
		defer cancelScan()
		sr, results, err := scanner.RunPortScanContext(scanCtx, req.Target, req.Context, req.Ports)
		if err != nil {
			s.jobs.Fail(jobID, err.Error())
			return
		}
		sr.TenantID = scope

		if _, err := s.db.InsertScanRun(sr); err != nil {
			s.jobs.Fail(jobID, "recording port scan failed")
			log.Printf("actions: record scan run: %v", err)
			return
		}
		ips := make([]string, 0, len(results))
		for _, result := range results {
			ips = append(ips, result.Asset.IPAddress)
		}
		assetIDs, err := s.db.GetAssetIDsByIP(req.Context, ips, scope)
		if err != nil {
			s.jobs.Fail(jobID, "looking up scanned assets failed")
			return
		}

		var findingsInserted, findingsFailed, assetPersistenceErrors int
		for _, result := range results {
			var assetID int64
			if existingID := assetIDs[result.Asset.IPAddress]; existingID != 0 {
				assetID = existingID
				if err := s.db.UpdateLastSeen(req.Context, result.Asset.IPAddress, result.Asset.LastSeen, scope); err != nil {
					log.Printf("portscan: failed to update last_seen for %s: %v", result.Asset.IPAddress, err)
					assetPersistenceErrors++
				}
			} else {
				a := result.Asset
				a.TenantID = scope
				id, err := s.db.InsertAsset(&a)
				if err != nil {
					log.Printf("portscan: failed to insert asset %s: %v", result.Asset.IPAddress, err)
					assetPersistenceErrors++
					continue
				}
				assetID = id
				assetIDs[result.Asset.IPAddress] = id
			}
			for _, f := range result.Findings {
				f.AssetID, f.TenantID = assetID, scope
				if _, err := s.db.InsertFinding(&f); err != nil {
					log.Printf("portscan: failed to insert finding for %s: %v", result.Asset.IPAddress, err)
					findingsFailed++
				} else {
					findingsInserted++
				}
			}
		}

		totalFindings := 0
		for _, result := range results {
			totalFindings += len(result.Findings)
		}
		msg := fmt.Sprintf("scanned %d hosts, found %d services, stored %d findings", len(results), totalFindings, findingsInserted)
		if findingsFailed > 0 {
			msg += fmt.Sprintf(", %d findings failed to store", findingsFailed)
		}
		if assetPersistenceErrors > 0 {
			msg += fmt.Sprintf(", %d asset persistence errors", assetPersistenceErrors)
		}
		if findingsFailed > 0 || assetPersistenceErrors > 0 {
			s.jobs.Fail(jobID, msg)
		} else {
			s.jobs.Complete(jobID, msg)
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "running"})
}

func (s *Server) handleRunPipeline(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	var req scanRequest
	if err := decodeActionJSONBody(http.MaxBytesReader(w, r.Body, 10<<20), &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Context == "" || req.Target == "" {
		writeError(w, http.StatusBadRequest, "context and target are required")
		return
	}
	if req.Context != "internal" && req.Context != "external" {
		writeError(w, http.StatusBadRequest, "context must be 'internal' or 'external'")
		return
	}

	if (req.User == "") != (req.Password == "") {
		writeError(w, http.StatusBadRequest, "user and password must be provided together")
		return
	}
	scope := tenantID(r)
	jobID, err := s.jobs.StartForTenant(tenantID(r), "pipeline", req.Target)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "job tracking unavailable")
		return
	}
	go s.runPipeline(jobID, req, scope, pipelineScanners{
		discover:        scanner.RunDiscovery,
		portscan:        scanner.RunPortScan,
		discoverContext: scanner.RunDiscoveryContext,
		portscanContext: scanner.RunPortScanContext,
		enrich:          scanner.RunEnrichment,
		enrichContext:   scanner.RunEnrichmentContext,
	})
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "running"})
}

// Per-call dependencies permit complete pipeline tests without scanners, sockets,
// credentials or mutable package globals.
type pipelineScanners struct {
	discover        func(string, string, ...bool) (*model.ScanRun, []model.Asset, error)
	portscan        func(string, string, string, ...bool) (*model.ScanRun, []scanner.PortScanResult, error)
	discoverContext func(context.Context, string, string, ...bool) (*model.ScanRun, []model.Asset, error)
	portscanContext func(context.Context, string, string, string, ...bool) (*model.ScanRun, []scanner.PortScanResult, error)
	enrich          func(string, string, string, bool) (*model.ScanRun, *scanner.SystemInfo, []scanner.InstalledProgram, error)
	enrichContext   func(context.Context, string, string, string, bool) (*model.ScanRun, *scanner.SystemInfo, []scanner.InstalledProgram, error)
}

func (s *Server) runPipeline(jobID string, req scanRequest, scope int64, runners pipelineScanners) {
	scanCtx := s.ctx
	fail := func(message string) { s.jobs.Fail(jobID, message) }
	if scope <= 0 {
		fail("invalid pipeline tenant")
		return
	}
	assetIDs := make(map[string]int64)
	storeAsset := func(asset model.Asset) (int64, error) {
		if existingID := assetIDs[asset.IPAddress]; existingID != 0 {
			if err := s.db.UpdateLastSeen(req.Context, asset.IPAddress, asset.LastSeen, scope); err != nil {
				return 0, err
			}
			return existingID, nil
		}
		asset.TenantID, asset.Context = scope, req.Context
		id, err := s.db.InsertAsset(&asset)
		if err == nil {
			assetIDs[asset.IPAddress] = id
		}
		return id, err
	}
	storeScan := func(sr *model.ScanRun) error {
		if sr == nil || sr.Status != "completed" {
			return fmt.Errorf("scan result is not complete")
		}
		sr.TenantID = scope
		_, err := s.db.InsertScanRun(sr)
		return err
	}
	s.jobs.Update(jobID, "step 1: host discovery...")
	var sr *model.ScanRun
	var assets []model.Asset
	var err error
	if runners.discoverContext != nil {
		sr, assets, err = runners.discoverContext(scanCtx, req.Target, req.Context)
	} else {
		sr, assets, err = runners.discover(req.Target, req.Context)
	}
	if err != nil {
		fail("discovery failed")
		return
	}
	if err := storeScan(sr); err != nil {
		fail("storing discovery scan failed")
		return
	}
	ips := make([]string, 0, len(assets))
	for _, asset := range assets {
		ips = append(ips, asset.IPAddress)
	}
	assetIDs, err = s.db.GetAssetIDsByIP(req.Context, ips, scope)
	if err != nil {
		fail("looking up discovered assets failed")
		return
	}
	for _, asset := range assets {
		if _, err := storeAsset(asset); err != nil {
			fail("storing discovered asset failed")
			return
		}
	}
	if len(assets) == 0 {
		s.jobs.Complete(jobID, "no hosts discovered")
		return
	}
	s.jobs.Update(jobID, fmt.Sprintf("step 2: port scanning %d hosts...", len(assets)))
	var sr2 *model.ScanRun
	var results []scanner.PortScanResult
	if runners.portscanContext != nil {
		sr2, results, err = runners.portscanContext(scanCtx, req.Target, req.Context, req.Ports)
	} else {
		sr2, results, err = runners.portscan(req.Target, req.Context, req.Ports)
	}
	if err != nil {
		fail("port scan failed")
		return
	}
	if err := storeScan(sr2); err != nil {
		fail("storing port scan failed")
		return
	}
	ips = ips[:0]
	for _, result := range results {
		if assetIDs[result.Asset.IPAddress] == 0 {
			ips = append(ips, result.Asset.IPAddress)
		}
	}
	newAssetIDs, err := s.db.GetAssetIDsByIP(req.Context, ips, scope)
	if err != nil {
		fail("looking up scanned assets failed")
		return
	}
	for ip, id := range newAssetIDs {
		assetIDs[ip] = id
	}
	totalFindings, findingsStored := 0, 0
	for _, result := range results {
		assetID, err := storeAsset(result.Asset)
		if err != nil {
			fail("storing scanned asset failed")
			return
		}
		totalFindings += len(result.Findings)
		for _, finding := range result.Findings {
			finding.AssetID, finding.TenantID = assetID, scope
			location := fmt.Sprintf("%s:%d/%s", result.Asset.IPAddress, finding.Port, finding.Protocol)
			finding.FingerprintHash = model.Fingerprint(finding.Scanner, assetID, location, finding.Title)
			if _, _, err := s.db.UpsertFinding(&finding); err != nil {
				fail("storing port finding failed")
				return
			}
			findingsStored++
		}
	}
	doEnrich := req.User != "" && req.Password != ""
	enriched := 0
	if doEnrich {
		s.jobs.Update(jobID, "step 3: enriching Windows hosts...")
		for _, asset := range assets {
			existingID := assetIDs[asset.IPAddress]
			if existingID == 0 {
				fail("enrichment asset unavailable")
				return
			}
			var sr3 *model.ScanRun
			var info *scanner.SystemInfo
			var programs []scanner.InstalledProgram
			if runners.enrichContext != nil {
				sr3, info, programs, err = runners.enrichContext(scanCtx, asset.IPAddress, req.User, req.Password, true)
			} else {
				sr3, info, programs, err = runners.enrich(asset.IPAddress, req.User, req.Password, true)
			}
			if err != nil || info == nil {
				fail("winrm enrichment failed")
				return
			}
			if err := storeScan(sr3); err != nil {
				fail("storing enrichment scan failed")
				return
			}
			hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild := scanner.EnrichmentToAssetFields(info)
			if err := s.db.UpdateAssetEnrichment(req.Context, asset.IPAddress, hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild, scope); err != nil {
				fail("storing enrichment asset failed")
				return
			}
			for _, finding := range scanner.ProgramsToFindings(programs) {
				finding.AssetID, finding.TenantID = existingID, scope
				finding.FingerprintHash = model.Fingerprint(finding.Scanner, existingID, finding.Title, finding.Title)
				if _, _, err := s.db.UpsertFinding(&finding); err != nil {
					fail("storing enrichment finding failed")
					return
				}
			}
			for _, program := range programs {
				if program.DisplayName == "" {
					continue
				}
				software := &model.Software{TenantID: scope, AssetID: existingID, Name: program.DisplayName, Vendor: program.Publisher, Version: program.DisplayVersion, Source: "winrm", SoftwareType: "application", FirstSeenAt: sr3.EndTime, LastSeenAt: sr3.EndTime}
				if _, _, err := s.db.UpsertSoftware(software); err != nil {
					fail("storing enrichment software failed")
					return
				}
			}
			if err := s.db.MarkAssetAuthenticated(existingID, scope, sr3.EndTime); err != nil {
				fail("storing authenticated scan metadata failed")
				return
			}
			enriched++
		}
	}
	matches, err := s.db.MatchFindingsAgainstIOCs(scope)
	if err != nil {
		fail("IOC correlation failed")
		return
	}
	for _, match := range matches {
		if err := s.db.TagFindingIOCMatch(match.FindingID, match.IOC.Source); err != nil {
			fail("storing IOC match failed")
			return
		}
	}
	message := fmt.Sprintf("pipeline complete: %d hosts, %d services, %d findings stored, %d IOC matches", len(assets), totalFindings, findingsStored, len(matches))
	if doEnrich {
		message += fmt.Sprintf(", %d enriched", enriched)
	}
	s.jobs.Complete(jobID, message)
}

// --- Vuln Sync Actions ---

func (s *Server) handleSyncKEV(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	jobID, err := s.jobs.StartForTenant(tenantID(r), "vuln-sync", "CISA KEV")
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "job tracking unavailable")
		return
	}
	go func() {
		vulns, source, err := feed.FetchKEV("")
		if err != nil {
			s.jobs.Fail(jobID, err.Error())
			return
		}

		var updated, created int
		for _, v := range vulns {
			existing, _ := s.db.GetVulnerabilityByCVE(v.CVEID)
			if err := s.db.UpdateKEVFields(v.CVEID, v.KEVDateAdded, v.KEVDueDate); err != nil {
				continue
			}
			if existing != nil {
				updated++
			} else {
				created++
			}
		}
		s.jobs.Complete(jobID, fmt.Sprintf("KEV sync from %s: %d updated, %d created", source, updated, created))
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "running"})
}

func (s *Server) handleSyncEPSS(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	jobID, err := s.jobs.StartForTenant(tenantID(r), "vuln-sync", "EPSS")
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "job tracking unavailable")
		return
	}
	go func() {
		records, _, err := feed.FetchEPSS("")
		if err != nil {
			s.jobs.Fail(jobID, err.Error())
			return
		}

		var updated, skipped int
		for _, rec := range records {
			ok, err := s.db.UpdateEPSS(rec.CVEID, rec.Score, rec.Percentile)
			if err != nil {
				continue
			}
			if ok {
				updated++
			} else {
				skipped++
			}
		}
		s.jobs.Complete(jobID, fmt.Sprintf("EPSS sync: %d updated, %d skipped (not in DB)", updated, skipped))
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "running"})
}

func (s *Server) handleSyncNVD(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	jobID, err := s.jobs.StartForTenant(tenantID(r), "vuln-sync", "NVD")
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "job tracking unavailable")
		return
	}
	go func() {
		vulns, source, err := feed.FetchNVD("", "", "", 7)
		if err != nil {
			s.jobs.Fail(jobID, err.Error())
			return
		}

		var created, updated int
		for _, v := range vulns {
			existing, _ := s.db.GetVulnerabilityByCVE(v.CVEID)
			if _, err := s.db.UpsertVulnerability(&v); err != nil {
				continue
			}
			if existing != nil {
				updated++
			} else {
				created++
			}
		}
		s.jobs.Complete(jobID, fmt.Sprintf("NVD sync from %s: %d created, %d updated", source, created, updated))
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "running"})
}

func (s *Server) handleVulnCorrelate(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	jobID, err := s.jobs.StartForTenant(tenantID(r), "vuln-sync", "correlate")
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "job tracking unavailable")
		return
	}
	go func() {
		cveIDs, err := s.db.ListFindingCVEIDs()
		if err != nil {
			s.jobs.Fail(jobID, err.Error())
			return
		}
		if len(cveIDs) == 0 {
			s.jobs.Complete(jobID, "no findings with CVE IDs found")
			return
		}

		vulns, err := s.db.ListVulnerabilitiesByCVEIDs(cveIDs)
		if err != nil {
			s.jobs.Fail(jobID, err.Error())
			return
		}

		var totalUpdated int64
		for _, v := range vulns {
			n, err := s.db.UpdateFindingVulnData(&v)
			if err != nil {
				continue
			}
			totalUpdated += n
		}
		s.jobs.Complete(jobID, fmt.Sprintf("correlated %d vulns, updated %d findings", len(vulns), totalUpdated))
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "running"})
}

// --- IOC Sync ---

func (s *Server) handleSyncIOCBlocklist(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	type blocklistReq struct {
		Source string `json:"source"` // spamhaus, dshield, tor-exit
	}
	var req blocklistReq
	if err := decodeActionJSONBody(http.MaxBytesReader(w, r.Body, 10<<20), &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	sources := map[string]string{
		"spamhaus": "https://www.spamhaus.org/drop/drop.txt",
		"dshield":  "https://feeds.dshield.org/block.txt",
		"tor-exit": "https://check.torproject.org/torbulkexitlist",
	}

	url, ok := sources[req.Source]
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown source; use spamhaus, dshield, or tor-exit")
		return
	}

	jobID, err := s.jobs.StartForTenant(tenantID(r), "ioc-sync", req.Source)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "job tracking unavailable")
		return
	}
	go func() {
		entries, _, err := feed.FetchBlocklist(url, "")
		if err != nil {
			s.jobs.Fail(jobID, err.Error())
			return
		}

		importTime := time.Now()
		var stored, quarantined, failed int
		for _, entry := range entries {
			tags := "blocklist"
			if entry.Quarantine != "" {
				tags += ",quarantined"
			}
			if _, err := s.db.UpsertIOC(&model.IOC{
				Type:      "ip",
				Value:     entry.Value,
				Source:    req.Source,
				Severity:  "high",
				FirstSeen: importTime,
				LastSeen:  importTime,
				Tags:      tags,
				Active:    entry.Quarantine == "",
			}); err == nil {
				stored++
				if entry.Quarantine != "" {
					quarantined++
				}
			} else {
				failed++
			}
		}
		summary := fmt.Sprintf("%s sync: %d IOCs stored, %d incoming entries quarantined for review", req.Source, stored, quarantined)
		if failed > 0 {
			s.jobs.Fail(jobID, fmt.Sprintf("%s, %d storage errors", summary, failed))
			return
		}
		s.jobs.Complete(jobID, summary)
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "running"})
}

// --- Job Status ---

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job := s.jobs.GetForTenant(id, tenantID(r))
	if job == nil {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.jobs.ListForTenant(tenantID(r)))
}
