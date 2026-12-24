package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// CollectM365Config orchestrates data collection from all M365 services.
func CollectM365Config(client *GraphClient) (*M365Config, error) {
	return CollectM365ConfigContext(context.Background(), client)
}

func CollectM365ConfigContext(ctx context.Context, client *GraphClient) (*M365Config, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	config := &M365Config{TenantID: client.tenantID, EvidenceCollectedAt: time.Now().UTC().Format(time.RFC3339), Collected: make(map[string]bool)}
	// These collectors have verified Graph-to-normalized field mappings. Other
	// domains remain unavailable until their actual management API is integrated.
	collectors := []struct {
		name    string
		collect func(context.Context, *GraphClient, *M365Config) error
	}{
		{"users", collectUsersContext}, {"security_defaults", collectSecurityDefaultsContext}, {"sharepoint", collectSharePointContext},
		{"conditional_access", collectConditionalAccessContext}, {"directory_roles", collectDirectoryRolesContext}, {"sspr", collectRegistrationContext},
	}
	for _, c := range collectors {
		if err := c.collect(ctx, client, config); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			config.CollectionErrors = append(config.CollectionErrors, fmt.Sprintf("%s: %v", c.name, err))
			continue
		}
		config.Collected[c.name] = true
	}
	deriveAdminMFA(config)
	if !config.Collected["mfa_enforcement"] {
		config.CollectionErrors = append(config.CollectionErrors, "admin MFA enforcement: complete policy requirement could not be established; registration is not enforcement")
	}
	config.CollectionErrors = append(config.CollectionErrors, "Exchange and Teams: import complete management exports for these datasets")
	return config, nil
}

// maxGraphPages caps how many pages one collector will follow. Graph keeps
// handing back @odata.nextLink until a collection is exhausted; the cap stops a
// looping or hostile responder from spinning the collector forever.
const (
	maxGraphPages           = 500
	maxGraphRecords         = 100_000
	maxGraphCollectionBytes = 64 << 20
)

// graphList is a generic Graph API list response wrapper.
//
// Microsoft Graph list responses may include an opaque next-page URL. The
// /users endpoint defaults to 100 users per page; follow the full nextLink
// instead of rebuilding its query. Not all Graph endpoints support paging.
// See https://learn.microsoft.com/en-us/graph/paging.
type graphList struct {
	Value    json.RawMessage `json:"value"`
	NextLink string          `json:"@odata.nextLink"`
}

// collectList reads a Graph collection into out, following @odata.nextLink
// until the collection is exhausted and appending every page. The nextLink is
// an absolute URL; GraphClient.Get pins it to the Graph host before attaching
// the bearer token.
func collectList[T any](client *GraphClient, path, label string, out *[]T) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return collectListContext(ctx, client, path, label, out)
}

func collectListContext[T any](ctx context.Context, client *GraphClient, path, label string, out *[]T) error {
	next := client.resolve(path)
	seen := make(map[string]bool)
	var collected []T
	totalBytes := 0
	for pages := 0; next != ""; pages++ {
		if pages >= maxGraphPages {
			return fmt.Errorf("collecting %s: exceeded page budget", label)
		}
		if seen[next] {
			return fmt.Errorf("collecting %s: repeated pages", label)
		}
		seen[next] = true
		data, err := client.GetContext(ctx, next)
		if err != nil {
			return err
		}
		totalBytes += len(data)
		if totalBytes > maxGraphCollectionBytes {
			return fmt.Errorf("collecting %s: exceeded byte budget", label)
		}
		var list graphList
		if err := json.Unmarshal(data, &list); err != nil {
			return fmt.Errorf("invalid %s collection response", label)
		}
		value := bytes.TrimSpace(list.Value)
		if len(value) == 0 || value[0] != '[' {
			return fmt.Errorf("missing %s collection data", label)
		}
		var page []T
		if err := json.Unmarshal(value, &page); err != nil {
			return fmt.Errorf("invalid %s collection data", label)
		}
		if len(page) > maxGraphRecords-len(collected) {
			return fmt.Errorf("collecting %s: exceeded record budget", label)
		}
		collected = append(collected, page...)
		next = list.NextLink
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Publish only complete collections; later-page errors must not expose an
	// arbitrary partial tenant as successful input to a security assessment.
	*out = collected
	return nil
}

//lint:ignore U1000 unwired M365 collector kept for product completion (see Product Completion backlog)
func collectConditionalAccess(client *GraphClient, config *M365Config) error {
	return collectConditionalAccessContext(context.Background(), client, config)
}

func collectUsers(client *GraphClient, config *M365Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return collectUsersContext(ctx, client, config)
}

func collectUsersContext(ctx context.Context, client *GraphClient, config *M365Config) error {
	var raw []graphUser
	if err := collectListContext(ctx, client, "users?$select=id,displayName,userPrincipalName,userType,accountEnabled", "users", &raw); err != nil {
		return err
	}
	users, err := normalizeUsers(raw)
	if err == nil {
		config.Users = users
	}
	return err
}

//lint:ignore U1000 unwired M365 collector kept for product completion (see Product Completion backlog)
func collectSharePoint(client *GraphClient, config *M365Config) error {
	return collectSharePointContext(context.Background(), client, config)
}

func collectSharePointContext(ctx context.Context, client *GraphClient, config *M365Config) error {
	data, err := client.GetContext(ctx, client.resolve("admin/sharepoint/settings"))
	if err != nil {
		return err
	}
	var raw struct {
		SharingCapability string `json:"sharingCapability"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("invalid sharepoint settings")
	}
	policy := SharingPolicy{SiteURL: "tenant-wide"}
	switch raw.SharingCapability {
	case "disabled":
	case "externalUserSharingOnly", "existingExternalUserSharingOnly":
		policy.ExternalSharingEnabled = true
	case "externalUserAndGuestSharing":
		policy.ExternalSharingEnabled = true
		policy.AnonymousLinksAllowed = true
	default:
		return fmt.Errorf("missing or unsupported sharepoint sharing capability")
	}
	config.SharingPolicies = []SharingPolicy{policy}
	return nil
}

//lint:ignore U1000 unwired M365 collector kept for product completion (see Product Completion backlog)
func collectSecurityDefaults(client *GraphClient, config *M365Config) error {
	return collectSecurityDefaultsContext(context.Background(), client, config)
}

func collectSecurityDefaultsContext(ctx context.Context, client *GraphClient, config *M365Config) error {
	data, err := client.GetContext(ctx, client.resolve("policies/identitySecurityDefaultsEnforcementPolicy"))
	if err != nil {
		return err
	}
	var raw struct {
		IsEnabled *bool `json:"isEnabled"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || raw.IsEnabled == nil {
		return fmt.Errorf("missing or invalid security defaults state")
	}
	config.SecurityDefaults.IsEnabled = *raw.IsEnabled
	return nil
}
