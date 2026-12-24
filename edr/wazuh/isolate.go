package wazuh

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/saintzeroday/zds-core/edr"
)

// Compile-time guarantee that Provider supports the optional isolation capability.
var _ edr.EndpointIsolator = (*Provider)(nil)

// IsolateEndpoint implements edr.EndpointIsolator. It triggers the manager's
// configured active-response command against the agent, which is how Wazuh
// performs network isolation. externalID is the Wazuh agent ID.
//
// PUT /active-response?agents_list=<id>  body: {"command":"<isolate_command>"}
func (p *Provider) IsolateEndpoint(externalID string) error {
	if externalID == "" {
		return fmt.Errorf("wazuh: empty agent id")
	}
	payload, err := json.Marshal(map[string]any{"command": p.isolateCommand})
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/active-response?agents_list=%s", externalID)
	if _, err := p.client.doRequest(http.MethodPut, path, bytes.NewReader(payload)); err != nil {
		return fmt.Errorf("wazuh isolate agent %s: %w", externalID, err)
	}
	return nil
}
