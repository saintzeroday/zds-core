package feed

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	// feedFetchTimeout bounds a single feed fetch. Feed sync is the path that
	// keeps KEV/EPSS/CVE data current, so a stalled response must not hang the
	// job indefinitely — which is exactly what http.DefaultClient, with no
	// Timeout at all, allows.
	feedFetchTimeout = 60 * time.Second

	// maxFeedBodyBytes caps how much of a feed response is read into memory.
	// The NVD sync is a paginated loop, so an unbounded io.ReadAll against a
	// hostile or broken responder can exhaust scanner memory a page at a time.
	maxFeedBodyBytes = 64 << 20
)

// feedClient bounds NVD, KEV, blocklist and RSS HTTP requests. Other feed
// implementations and whole-sync pagination budgets require separate review.
//
// Redirects are refused outright. Go strips only Authorization,
// Www-Authenticate, Cookie and Cookie2 when a redirect crosses hosts, so a
// credential carried in a custom header — the NVD apiKey header — is copied to
// the redirect target verbatim. An upstream redirect to another host can thus
// disclose the operator's API key. HTTPS certificate validation still applies;
// DNS control alone does not establish this ability. This is the same reasoning
// enrichment/shodan.go:128 already applies to the Shodan key.
var feedClient = &http.Client{
	Timeout: feedFetchTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// readFeedBody reads a feed response body under an explicit size cap.
func readFeedBody(r io.Reader, what string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFeedBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s response: %w", what, err)
	}
	if len(data) > maxFeedBodyBytes {
		return nil, fmt.Errorf("%s response exceeds the %d byte cap", what, maxFeedBodyBytes)
	}
	return data, nil
}

func readFeedFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening feed file: %w", err)
	}
	defer file.Close()
	return readFeedBody(file, "feed file")
}

// redirectError reports a refused redirect. feedClient returns 3xx responses
// unfollowed, so callers surface them as an error rather than treating the
// redirect body as feed content.
func redirectError(what string, resp *http.Response) error {
	// Location can itself contain tokens or other sensitive query parameters.
	return fmt.Errorf("%s returned redirect %d, refusing to follow", what, resp.StatusCode)
}

// isRedirect reports whether a status code is a 3xx redirect.
func isRedirect(status int) bool {
	return status >= 300 && status < 400
}
