package cloud

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestM365UncollectedDataNeverPassesOrScores(t *testing.T) {
	result := RunM365Scan(&M365Config{})
	if result.NotAssessedChecks != 18 || result.PassedChecks != 0 || result.FailedChecks != 0 || result.OverallScore != -1 {
		t.Fatalf("missing evidence scored: %+v", result)
	}
	for _, score := range result.CategoryScores {
		if score != -1 {
			t.Error("incomplete category scored")
		}
	}
	if !strings.Contains(FormatScore(result.OverallScore), "not assessed") {
		t.Error("unknown score rendered as grade")
	}
	// Exported category lists enforce the same completeness contract.
	for _, checks := range [][]M365Check{IdentityChecks(), EmailChecks(), CollaborationChecks()} {
		for _, check := range checks {
			if result := check.Run(&M365Config{}); !result.NotAssessed || result.Passed {
				t.Errorf("%s falsely assessed missing evidence", check.ID)
			}
		}
	}
}

func TestM365GraphCollectionUsesVerifiedFieldsAndMarksUnsupportedEvidence(t *testing.T) {
	client := NewGraphClient("synthetic-tenant", "client", "synthetic-secret")
	client.accessToken = "synthetic-token"
	requested := map[string]bool{}
	client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) {
		requested[req.URL.Path] = true
		var body string
		switch req.URL.Path {
		case "/v1.0/users":
			body = `{"value":[{"id":"synthetic-user","accountEnabled":true,"userType":"Member"}]}`
		case "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy":
			body = `{"isEnabled":true}`
		case "/v1.0/identity/conditionalAccess/policies", "/v1.0/roleManagement/directory/roleAssignments", "/v1.0/reports/authenticationMethods/userRegistrationDetails":
			return &http.Response{StatusCode: 403, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
		case "/v1.0/admin/sharepoint/settings":
			body = `{"sharingCapability":"externalUserAndGuestSharing"}`
		default:
			t.Errorf("unverified management endpoint requested: %s", req.URL.Path)
			body = `{}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	config, err := CollectM365Config(client)
	if err != nil {
		t.Fatal(err)
	}
	result := RunM365Scan(config)
	if len(requested) != 6 || result.PassedChecks != 1 || result.FailedChecks != 2 || result.NotAssessedChecks != 15 || result.OverallScore != -1 {
		t.Fatalf("unexpected assessment: %+v", result)
	}
	if !config.SharingPolicies[0].AnonymousLinksAllowed {
		t.Error("raw SharePoint sharing capability not normalized")
	}
	for _, row := range result.Results {
		if row.CheckID == "IAM-002" && row.Status != "not_assessed" {
			t.Error("registration/absent MFA evidence claimed enforcement")
		}
	}
}

func TestM365GraphFailuresAndUnknownSchemaRemainUnassessed(t *testing.T) {
	for _, response := range []struct {
		status int
		body   string
	}{{403, "synthetic-secret"}, {200, `{}`}, {200, `{"sharingCapability":"unknownFutureValue"}`}} {
		t.Run(fmt.Sprint(response.status, response.body), func(t *testing.T) {
			client := NewGraphClient("synthetic-tenant", "client", "synthetic-secret")
			client.accessToken = "synthetic-token"
			client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: response.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response.body)), Request: req}, nil
			})
			config, err := CollectM365Config(client)
			if err != nil {
				t.Fatal(err)
			}
			result := RunM365Scan(config)
			if result.NotAssessedChecks != 18 || result.OverallScore != -1 {
				t.Fatalf("unknown evidence certified: %+v", result)
			}
			if strings.Contains(strings.Join(config.CollectionErrors, " "), "synthetic-secret") {
				t.Error("collection errors leaked response body")
			}
		})
	}
}

func TestM365CanceledCollectionReturnsNoAssessment(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := NewGraphClient("synthetic-tenant", "client", "synthetic-secret")
	client.accessToken = "synthetic-token"
	client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) { return nil, req.Context().Err() })
	config, err := CollectM365ConfigContext(ctx, client)
	if !errors.Is(err, context.Canceled) || config != nil {
		t.Fatalf("canceled scan returned %+v, %v", config, err)
	}
}

func TestM365WeightedScorePreservesIncompleteEvidence(t *testing.T) {
	for _, scores := range []map[string]int{nil, {"identity": 100, "email": 100}, {"identity": 100, "email": 100, "collaboration": -1}, {"identity": 100, "email": 101, "collaboration": 100}} {
		if score := WeightedScore(scores); score != -1 {
			t.Errorf("incomplete categories scored %d", score)
		}
	}
	if score := WeightedScore(map[string]int{"identity": 50, "email": 50, "collaboration": 50, "invented": 100}); score != 50 {
		t.Errorf("unrecognized category changed weights: %d", score)
	}
}

func TestM365TenantSharingDoesNotInventSiteCount(t *testing.T) {
	config := &M365Config{Collected: map[string]bool{"sharepoint": true}, SharingPolicies: []SharingPolicy{{SiteURL: "tenant-wide", ExternalSharingEnabled: true}}}
	for _, row := range RunM365Scan(config).Results {
		if row.CheckID == "SHARE-001" {
			if row.Status != "fail" || strings.Contains(row.Evidence, "site(s)") || !strings.Contains(row.Evidence, "tenant") {
				t.Fatalf("tenant evidence overstated: %+v", row)
			}
		}
	}
}
