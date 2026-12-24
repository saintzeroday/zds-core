package feed

const mandiantFeedURL = "https://www.mandiant.com/resources/blog/rss.xml"

// ParseMandiantFeed parses Mandiant RSS feed XML and extracts CVEs, IOCs, and TTPs.
func ParseMandiantFeed(data []byte) ([]ThreatArticle, error) {
	return parseRSSToArticles(data, "mandiant")
}

// FetchMandiant retrieves the Mandiant RSS feed from a local file or the live URL.
func FetchMandiant(filePath string) ([]ThreatArticle, string, error) {
	data, source, err := fetchRSSFeed(mandiantFeedURL, filePath, "mandiant")
	if err != nil {
		return nil, "", err
	}

	articles, err := ParseMandiantFeed(data)
	if err != nil {
		return nil, "", err
	}
	return articles, source, nil
}
