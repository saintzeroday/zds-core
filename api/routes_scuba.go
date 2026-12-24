package api

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/saintzeroday/zds-core/grc"
	"github.com/saintzeroday/zds-core/scuba"
)

// handleSCuBAControls returns the bundled CISA SCuBA baseline controls,
// optionally filtered by ?suite=M365|GWS and ?product=Entra%20ID.
func (s *Server) handleSCuBAControls(w http.ResponseWriter, r *http.Request) {
	suite := r.URL.Query().Get("suite")
	product := r.URL.Query().Get("product")

	var controls []scuba.BaselineControl
	switch suite {
	case scuba.SuiteM365:
		controls = scuba.M365Baseline()
	case scuba.SuiteGWS:
		controls = scuba.GWSBaseline()
	default:
		controls = scuba.AllControls()
	}
	if product != "" {
		filtered := controls[:0]
		for _, c := range controls {
			if c.Product == product {
				filtered = append(filtered, c)
			}
		}
		controls = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"controls":    controls,
		"total":       len(controls),
		"attribution": "CISA SCuBA baselines (CC0-1.0)",
	})
}

// handleSCuBAControlsGRC returns the SCuBA controls in the GRC Control shape
// (the same shape consumed by the OSCAL exporter).
func (s *Server) handleSCuBAControlsGRC(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"controls": grc.SCuBAControls(),
	})
}

// handleSCuBAImport ingests a ScubaResults.json upload and returns the parsed
// Report plus coverage stats. Body should be the raw JSON file.
func (s *Server) handleSCuBAImport(w http.ResponseWriter, r *http.Request) {
	tenant := r.URL.Query().Get("tenant")
	filename := r.URL.Query().Get("filename")
	if filename == "" {
		filename = "ScubaResults.json"
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20)) // 16 MB cap
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	rep, err := scuba.ParseReportFile(bytesReader(body), filename, tenant)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"report":   rep,
		"coverage": scuba.Coverage(rep.Suite, rep),
	})
}

// handleSCuBACoverage returns coverage stats for one suite given an optional
// uploaded report. Without an upload, returns the baseline counts only.
func (s *Server) handleSCuBACoverage(w http.ResponseWriter, r *http.Request) {
	suite := r.URL.Query().Get("suite")
	if suite != scuba.SuiteM365 && suite != scuba.SuiteGWS {
		writeError(w, http.StatusBadRequest, "suite must be M365 or GWS")
		return
	}
	var rep *scuba.Report
	if r.ContentLength > 0 {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		var err error
		rep, err = scuba.ParseReportFile(bytesReader(body), "uploaded.json", "")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, scuba.Coverage(suite, rep))
}

// bytesReader returns an io.Reader for a byte slice without pulling bytes.Reader
// (matching scuba.stringReader's local-only style).
type bytesBufReader struct {
	b   []byte
	off int
}

// Read implements io.Reader over the backing byte slice.
func (r *bytesBufReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.off:])
	r.off += n
	return n, nil
}

func bytesReader(b []byte) io.Reader { return &bytesBufReader{b: b} }

var _ = json.Marshal // keep import even if encoding/json isn't directly used elsewhere
