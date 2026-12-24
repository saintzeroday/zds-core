package grc

import (
	"strings"
	"testing"
)

func TestSCuBAControlsShape(t *testing.T) {
	cs := SCuBAControls()
	if len(cs) < 200 {
		t.Errorf("SCuBAControls() = %d, want >= 200", len(cs))
	}
	var m365, gws int
	for _, c := range cs {
		if c.ControlID == "" || c.Title == "" {
			t.Errorf("control missing fields: %+v", c)
		}
		if !strings.HasPrefix(c.ControlID, "MS.") && !strings.HasPrefix(c.ControlID, "GWS.") {
			t.Errorf("unexpected control id prefix: %s", c.ControlID)
		}
		if strings.HasPrefix(c.ControlID, "MS.") {
			m365++
			if c.Family != "scuba_m365" {
				t.Errorf("M365 control %s family = %q", c.ControlID, c.Family)
			}
		}
		if strings.HasPrefix(c.ControlID, "GWS.") {
			gws++
			if c.Family != "scuba_gws" {
				t.Errorf("GWS control %s family = %q", c.ControlID, c.Family)
			}
		}
	}
	if m365 < 100 || gws < 100 {
		t.Errorf("split out of expected range: m365=%d gws=%d", m365, gws)
	}
}
