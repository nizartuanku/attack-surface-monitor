package report

import (
	"fmt"

	"github.com/nizartuanku/attack-surface-monitor/internal/reportkit"
	"github.com/nizartuanku/attack-surface-monitor/store"
)

// WithScans adds what Build cannot know from findings alone: which targets
// were not scanned. A row with no findings then says "not scanned" instead of
// "none", the page opens with a warning, and a table gives the reasons.
// targets are the monitored names, scans their stored outcomes.
func WithScans(d reportkit.Data, targets []string, scans []store.ScanStatus) reportkit.Data {
	byName := make(map[string]store.ScanStatus, len(scans))
	for _, s := range scans {
		byName[s.Target] = s
	}
	nt := reportkit.Table{Key: "notscanned", Title: "Not scanned", Cols: []string{"Domain", "Why", "Last successful scan"}}
	missed := map[string]bool{}
	for _, t := range targets {
		s, ok := byName[t]
		if ok && !s.Failed() {
			continue
		}
		missed[t] = true
		why, last := "no scan recorded yet", "never"
		if ok {
			why = s.LastError
			if !s.LastSuccess.IsZero() {
				last = s.LastSuccess.Local().Format("2 Jan 2006 15:04")
			}
		}
		nt.Rows = append(nt.Rows, []string{t, why, last})
	}
	if len(nt.Rows) == 0 && len(targets) > 0 {
		nt.Note = "The last scan of every domain completed."
	}

	for i := range d.Tables {
		if d.Tables[i].Key != "hosts" {
			continue
		}
		for _, row := range d.Tables[i].Rows {
			if len(row) < 3 || !missed[row[0]] {
				continue
			}
			switch _, recorded := byName[row[0]]; {
			case row[1] == "0":
				row[2] = "not scanned"
			case recorded:
				row[2] += " (last scan failed)"
			default:
				row[2] += " (no scan recorded)"
			}
		}
		rest := append([]reportkit.Table{nt}, d.Tables[i+1:]...)
		d.Tables = append(d.Tables[:i+1:i+1], rest...)
		break
	}

	kpi := reportkit.KPI{Label: "Not scanned", Value: fmt.Sprint(len(missed))}
	if len(d.KPIs) > 0 {
		d.KPIs = append([]reportkit.KPI{d.KPIs[0], kpi}, d.KPIs[1:]...)
	}
	if n := len(missed); n > 0 {
		d.Warnings = append(d.Warnings, fmt.Sprintf(
			"%d of %d %s could not be scanned. Zero findings there means nobody looked, not that nothing is wrong. The reasons are under %q.",
			n, len(targets), "domains", nt.Title))
	}
	return d
}
