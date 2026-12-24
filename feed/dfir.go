package feed

const dfirFeedURL = "https://thedfirreport.com/feed/"

// ParseDFIRFeed parses DFIR Report RSS feed XML and extracts CVEs, IOCs, and TTPs.
func ParseDFIRFeed(data []byte) ([]ThreatArticle, error) {
	return parseRSSToArticles(data, "dfir")
}

// FetchDFIR retrieves the DFIR Report RSS feed from a local file or the live URL.
func FetchDFIR(filePath string) ([]ThreatArticle, string, error) {
	data, source, err := fetchRSSFeed(dfirFeedURL, filePath, "dfir")
	if err != nil {
		return nil, "", err
	}

	articles, err := ParseDFIRFeed(data)
	if err != nil {
		return nil, "", err
	}
	return articles, source, nil
}
