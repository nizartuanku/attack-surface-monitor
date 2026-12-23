package report

import (
	"testing"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/core"
	"github.com/nizartuanku/attack-surface-monitor/store"
)

func TestBuildNamesTheExposedAsset(t *testing.T) {
	now := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	recs := []store.Record{
		{Finding: core.Finding{Target: "example.com", Check: "exposure.rdp", Title: "vpn.example.com: RDP reachable", Severity: core.SeverityCritical,
			Remediation: "Close the port.", Status: core.StatusOpen, FirstSeen: now, Evidence: map[string]any{"host": "vpn.example.com", "port": 3389}}},
		{Finding: core.Finding{Target: "example.com", Check: "ct.wildcard", Title: "Wildcard certificate", Severity: core.SeverityLow,
			Remediation: "Review.", Status: core.StatusOpen, FirstSeen: now}},
	}
	d := Build("Attack Surface Monitor", "host", recs, []string{"example.com", "example.org"}, now)
	if len(d.Tables[0].Rows) != 2 || d.Tables[0].Rows[0][0] != "example.com" || d.Tables[0].Rows[1][2] != "none" {
		t.Fatalf("domains table: %v", d.Tables[0].Rows)
	}
	if got := d.Tables[1].Rows[0][0]; got != "vpn.example.com:3389 · exposure.rdp" {
		t.Errorf("asset label: %q", got)
	}
	if got := d.Tables[1].Rows[1][0]; got != "example.com · ct.wildcard" {
		t.Errorf("domain-level label: %q", got)
	}
}
