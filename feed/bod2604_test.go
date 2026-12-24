package feed

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestClassifyBOD2604(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	t.Run("edge KEV within 72h SLA", func(t *testing.T) {
		v := model.Vulnerability{CVEID: "CVE-2026-99999", InKEV: true, KEVDateAdded: "2026-12-22", KEVDueDate: "2027-01-12"}
		got := ClassifyBOD2604(v, "external", "FortiGate FortiOS", false, now)
		if !got.Applicable || !got.IsEdgeDevice || got.Priority != "critical_72h" || got.Overdue {
			t.Errorf("ClassifyBOD2604(within 72h) = %+v, want critical_72h not overdue", got)
		}
	})

	t.Run("edge KEV overdue past 72h", func(t *testing.T) {
		v := model.Vulnerability{CVEID: "CVE-2026-88888", InKEV: true, KEVDateAdded: "2026-12-18", KEVDueDate: "2027-01-08"}
		got := ClassifyBOD2604(v, "internal", "Ivanti Connect Secure VPN", false, now)
		if !got.Applicable || !got.IsEdgeDevice || !got.Overdue || got.Priority != "critical_72h" {
			t.Errorf("ClassifyBOD2604(overdue) = %+v, want overdue critical_72h", got)
		}
	})

	t.Run("end-of-support edge device flagged eos_replace", func(t *testing.T) {
		v := model.Vulnerability{CVEID: "CVE-2026-11111", InKEV: false}
		got := ClassifyBOD2604(v, "external", "Legacy Cisco ASA", true, now)
		if !got.IsEOSCritical || got.Priority != "eos_replace" || !got.Overdue {
			t.Errorf("ClassifyBOD2604(EOS edge) = %+v, want eos_replace", got)
		}
	})

	t.Run("internal workstation KEV uses standard SLA", func(t *testing.T) {
		v := model.Vulnerability{CVEID: "CVE-2026-77777", InKEV: true, KEVDateAdded: "2026-12-18", KEVDueDate: "2027-01-08"}
		got := ClassifyBOD2604(v, "internal", "Ubuntu Desktop", false, now)
		if got.IsEdgeDevice || got.Priority != "kev_standard" || got.Overdue {
			t.Errorf("ClassifyBOD2604(internal) = %+v, want kev_standard not overdue", got)
		}
	})
}
