package feed

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const epssURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

const maxEPSSRecords = 1_000_000 // local ingestion budget, not a provider limit

// FIRST documents redirects for this public, unauthenticated download:
// https://www.first.org/epss/data. HEAD verification on 2026-09-09 UTC
// followed a relative redirect to a dated file on this same HTTPS host.
// Keep this exception separate from feedClient's credential-safe redirect ban.
var epssClient = &http.Client{
	Timeout: feedFetchTimeout,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || req.URL.Scheme != "https" ||
			req.URL.Host != "epss.empiricalsecurity.com" || req.URL.User != nil {
			return http.ErrUseLastResponse
		}
		// No caller credentials, cookies, or referrer cross even approved hops.
		req.Header = make(http.Header)
		return nil
	},
}

var epssCVEPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// EPSSRecord holds a single EPSS score entry.
type EPSSRecord struct {
	CVEID      string
	Score      float64
	Percentile float64
}

// ParseEPSSCSV parses EPSS CSV data (with optional # comment header lines).
func ParseEPSSCSV(data []byte) ([]EPSSRecord, error) {
	if len(data) > maxFeedBodyBytes {
		return nil, fmt.Errorf("epss data exceeds the %d byte cap", maxFeedBodyBytes)
	}
	return parseEPSSCSV(bytes.NewReader(data), maxEPSSRecords)
}

func parseEPSSCSV(input io.Reader, maxRecords int) ([]EPSSRecord, error) {
	r := csv.NewReader(input)
	r.Comment = '#'
	r.TrimLeadingSpace = true
	r.FieldsPerRecord = -1
	r.ReuseRecord = true
	var results []EPSSRecord
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsing epss csv: %w", err)
		}
		if len(row) != 3 {
			continue
		}
		cve := strings.TrimSpace(row[0])
		if !epssCVEPattern.MatchString(cve) {
			continue
		}
		score, err := strconv.ParseFloat(strings.TrimSpace(row[1]), 64)
		if err != nil || math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 1 {
			continue // skip malformed rows
		}
		percentile, err := strconv.ParseFloat(strings.TrimSpace(row[2]), 64)
		if err != nil || math.IsNaN(percentile) || math.IsInf(percentile, 0) || percentile < 0 || percentile > 1 {
			continue
		}
		if len(results) >= maxRecords {
			return nil, fmt.Errorf("epss record budget exceeded")
		}
		results = append(results, EPSSRecord{
			CVEID:      cve,
			Score:      score,
			Percentile: percentile,
		})
	}
	return results, nil
}

// FetchEPSS retrieves EPSS scores from a local file or the FIRST.org URL.
// Accepts .csv or .csv.gz files for --file mode.
func FetchEPSS(filePath string) ([]EPSSRecord, string, error) {
	var data []byte
	var source string

	if filePath != "" {
		b, err := readFeedFile(filePath)
		if err != nil {
			return nil, "", fmt.Errorf("reading epss file: %w", err)
		}
		// Detect gzip by file extension or magic bytes
		if strings.HasSuffix(filePath, ".gz") || (len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b) {
			gz, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				return nil, "", fmt.Errorf("decompressing epss file: %w", err)
			}
			defer gz.Close()
			b, err = readFeedBody(gz, "decompressed epss")
			if err != nil {
				return nil, "", fmt.Errorf("reading decompressed epss: %w", err)
			}
		}
		data = b
		source = filePath
	} else {
		resp, err := epssClient.Get(epssURL)
		if err != nil {
			return nil, "", fmt.Errorf("fetching epss scores: %w", err)
		}
		defer resp.Body.Close()
		if isRedirect(resp.StatusCode) {
			return nil, "", redirectError("epss scores", resp)
		}

		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("epss scores returned status %d", resp.StatusCode)
		}

		compressed, err := readFeedBody(resp.Body, "compressed epss")
		if err != nil {
			return nil, "", err
		}
		gz, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return nil, "", fmt.Errorf("decompressing epss response: %w", err)
		}
		defer gz.Close()

		b, err := readFeedBody(gz, "decompressed epss")
		if err != nil {
			return nil, "", fmt.Errorf("reading epss response: %w", err)
		}
		data = b
		source = epssURL
	}

	records, err := ParseEPSSCSV(data)
	if err != nil {
		return nil, "", err
	}
	return records, source, nil
}
