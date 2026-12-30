package report

import (
	"strings"
	"testing"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/internal/reportkit"
	"github.com/nizartuanku/attack-surface-monitor/store"
)

// A target nobody could scan must not be printed as one with nothing wrong.
func TestWithScans_UnscannedIsNotClean(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	targets := []string{"clean", "down", "new"}
	scans := []store.ScanStatus{
		{Target: "clean", LastAttempt: now, LastSuccess: now},
		{Target: "down", LastAttempt: now, LastError: "connection refused"},
	}
	d := WithScans(Build("X", "", nil, targets, now), targets, scans)
	want := map[string]string{"clean": "none", "down": "not scanned", "new": "not scanned"}
	for _, r := range d.Tables[0].Rows {
		if want[r[0]] != r[2] {
			t.Errorf("%s: worst severity %q, want %q", r[0], r[2], want[r[0]])
		}
	}
	if d.Tables[1].Key != "notscanned" || len(d.Tables[1].Rows) != 2 || d.Tables[1].Rows[0][1] != "connection refused" {
		t.Fatalf("reasons table = %+v", d.Tables[1])
	}
	if len(d.Tables) != 4 {
		t.Fatalf("%d tables, want 4: none of the others may be lost", len(d.Tables))
	}
	if len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "2 of 3") {
		t.Fatalf("warnings = %v", d.Warnings)
	}
	for _, f := range []string{"html", "pdf"} {
		body, _, _, err := reportkit.Render(d, reportkit.Options{}, f)
		if err != nil {
			t.Fatal(err)
		}
		if f == "html" && !strings.Contains(string(body), "connection refused") {
			t.Error("the reason is missing from the page")
		}
	}
}

func TestWithScans_AllScannedStaysQuiet(t *testing.T) {
	now := time.Now()
	d := WithScans(Build("X", "", nil, []string{"a"}, now), []string{"a"}, []store.ScanStatus{{Target: "a", LastAttempt: now, LastSuccess: now}})
	if len(d.Warnings) != 0 || d.Tables[0].Rows[0][2] != "none" || len(d.Tables[1].Rows) != 0 {
		t.Fatalf("clean run raised something: %+v", d)
	}
}
