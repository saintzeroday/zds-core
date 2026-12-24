package grc

import "github.com/saintzeroday/zds-core/scuba"

// SCuBAControls returns CISA SCuBA baseline controls projected into the GRC
// Control schema. They come straight from the bundled M365 + GWS baselines in
// the scuba package — see scuba/ATTRIBUTION.md (CC0-1.0).
//
// Each control's Family is "scuba_m365" or "scuba_gws" so the OSCAL exporter
// can group them, and Frameworks include CISA-SCuBA plus the suite-specific
// product tag.
func SCuBAControls() []Control {
	src := scuba.AllControls()
	out := make([]Control, 0, len(src))
	for _, c := range src {
		family := "scuba_m365"
		framework := "cisa-scuba-m365"
		if c.Suite == scuba.SuiteGWS {
			family = "scuba_gws"
			framework = "cisa-scuba-gws"
		}
		title := c.Title
		if title == "" {
			title = c.ID
		}
		desc := c.Title
		if c.Criticality != "" {
			desc = "[" + c.Criticality + "] " + desc
		}
		out = append(out, Control{
			ControlID:   c.ID,
			Title:       title,
			Description: desc,
			Family:      family,
			Frameworks:  []string{framework, "cisa-scuba", "product:" + c.Product},
		})
	}
	return out
}
