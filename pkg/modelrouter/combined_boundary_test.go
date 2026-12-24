package modelrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

// encoding/json matches struct fields with Unicode simple folding. The shared
// guard must reject those aliases before either owner can accept the last value.
func TestCombinedCatalogRejectsFoldedJSONFields(t *testing.T) {
	for _, alias := range []string{"ſha", `\u017fha`} {
		t.Run(alias, func(t *testing.T) {
			data := bytes.Replace(catalogTestData(t), []byte(`"sha":`), []byte(`"sha":"invalid", "`+alias+`":`), 1)
			catalog, err := ScanHuggingFaceFixtures(context.Background(), []CatalogTarget{catalogTestTarget}, map[string][]byte{catalogTestTarget.Repository: data}, catalogTestTime)
			if err == nil || catalog != nil {
				t.Fatal("ambiguous revision accepted by catalog scan")
			}
		})
	}
	catalog := catalogTestScan(t)
	policy := catalogTestPolicy(t, catalog)
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"max_items":`), []byte(`"max_items":0,"max_itemſ":`), 1)
	var decoded ArchivePolicy
	if err := DecodeCatalogJSON(bytes.NewReader(raw), CatalogDocumentLimit, &decoded); err == nil {
		t.Fatal("ambiguous item quota accepted by policy decoder")
	}
}

func TestCombinedResearchRejectsFoldedJSONFields(t *testing.T) {
	for _, alias := range []string{"ſtatus", `\u017ftatus`} {
		t.Run(alias, func(t *testing.T) {
			data := bytes.Replace(xaiFixture(t), []byte(`"status":`), []byte(`"status":"failed", "`+alias+`":`), 1)
			calls := 0
			router, _, recorder, reads := xaiTestRouter(t, func(*http.Request) (*http.Response, error) {
				calls++
				return xaiHTTP(http.StatusOK, data), nil
			})
			resp, err := router.CompleteResearch(xaiTestContext(t, ClassificationPublic), xaiMessages(), xaiOptions())
			if !errors.Is(err, ErrResearchMalformed) || resp != nil {
				t.Fatalf("ambiguous provider success accepted: %v", err)
			}
			if calls != 1 || *reads != 1 || len(recorder.events) != 3 || recorder.events[1].Status != "error" || recorder.events[1].Usage != nil || recorder.events[2].Status != "failed" {
				t.Fatal("malformed native response was retried or accounted as success")
			}
		})
	}
}
