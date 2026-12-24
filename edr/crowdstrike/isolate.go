package crowdstrike

import (
	"fmt"

	"github.com/saintzeroday/zds-core/edr"
)

// Compile-time guarantee that Provider supports the optional isolation capability.
var _ edr.EndpointIsolator = (*Provider)(nil)

// IsolateEndpoint implements edr.EndpointIsolator. It network-contains a Falcon
// device. externalID is the Falcon device ID.
//
// POST /devices/entities/devices-actions/v2?action_name=contain  body: {"ids":["<id>"]}
func (p *Provider) IsolateEndpoint(externalID string) error {
	if externalID == "" {
		return fmt.Errorf("crowdstrike: empty device id")
	}
	payload := map[string][]string{"ids": {externalID}}
	if _, err := p.doPost("/devices/entities/devices-actions/v2?action_name=contain", payload); err != nil {
		return fmt.Errorf("crowdstrike contain device %s: %w", externalID, err)
	}
	return nil
}
