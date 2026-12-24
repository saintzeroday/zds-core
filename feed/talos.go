package feed

const talosFeedURL = "https://blog.talosintelligence.com/rss/"

// ParseTalosFeed parses Cisco Talos RSS feed XML and extracts CVEs, IOCs, and TTPs.
func ParseTalosFeed(data []byte) ([]ThreatArticle, error) {
	return parseRSSToArticles(data, "talos")
}

// FetchTalos retrieves the Cisco Talos RSS feed from a local file or the live URL.
func FetchTalos(filePath string) ([]ThreatArticle, string, error) {
	data, source, err := fetchRSSFeed(talosFeedURL, filePath, "talos")
	if err != nil {
		return nil, "", err
	}

	articles, err := ParseTalosFeed(data)
	if err != nil {
		return nil, "", err
	}
	return articles, source, nil
}
