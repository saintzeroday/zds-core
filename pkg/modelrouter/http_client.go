package modelrouter

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"time"
)

// SDK retries are disabled by constructors so router attempts correspond to one
// SDK request. A transport failure can still leave provider billing unknown.
func boundedProviderHTTPClient() *http.Client {
	return &http.Client{Timeout: 60 * time.Second, Transport: boundedProviderTransport{base: http.DefaultTransport}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type boundedProviderTransport struct{ base http.RoundTripper }

func (t boundedProviderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	response.Body.Close()
	if err != nil {
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		return nil, fmt.Errorf("provider response read failed")
	}
	if len(data) > limit {
		return nil, fmt.Errorf("provider response exceeds byte budget")
	}
	response.Body = io.NopCloser(bytes.NewReader(data))
	return response, nil
}
