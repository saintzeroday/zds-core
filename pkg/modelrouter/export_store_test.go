package modelrouter

import (
	"net/http"
	"testing"
)

// Test helpers exposed to the external modelrouter_test package, which can
// import store (store imports pkg/execution, which imports modelrouter, so an
// internal test importing store would be an import cycle).

func XAIStoreTestRouter(t *testing.T, fn func(*http.Request) (*http.Response, error)) *Router {
	r, _, _, _ := xaiTestRouter(t, xaiRoundTripper(fn))
	return r
}

var (
	XAIHTTP     = xaiHTTP
	XAIFixture  = xaiFixture
	XAIMessages = xaiMessages
	XAIOptions  = xaiOptions
)
