// Package report turns Attack Surface Monitor's findings into the report a manager, a
// client or an auditor reads. It only shapes the data; rendering, the Free
// watermark and white-label live in internal/reportkit, shared by every
// Hexward tool.
package report

import (
	"fmt"
	"sort"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/core"
	"github.com/nizartuanku/attack-surface-monitor/internal/reportkit"
	"github.com/nizartuanku/attack-surface-monitor/license"
	"github.com/nizartuanku/attack-surface-monitor/store"
)

// Slug is Attack Surface Monitor's product path on Whop, used in upgrade links.
const Slug = "attack-surface-monitor"

// Base is the file-name stem of stored report runs.
const Base = "asm-report"

// Options maps the running licence to how a report is rendered.
func Options(tier license.Tier, b reportkit.Branding) reportkit.Options {
	return reportkit.Options{Edition: reportkit.ParseEdition(string(tier)), Branding: b}
}

func rank(s core.Severity) int {
	switch s {
	case core.SeverityCritical:
		return 4
	case core.SeverityHigh:
		return 3
	case core.SeverityMedium:
		return 2
	case core.SeverityLow:
		return 1
	}
	return 0
}

// Build assembles the certificate report: one row per monitored domain, every
// finding that still needs attention with what to do about it, and what was
// resolved in the last 30 days. targets are the canonical target names
// being monitored, so one with nothing wrong still appears.
func Build(product, scope string, recs []store.Record, targets []string, now time.Time) reportkit.Data {
	d := reportkit.Data{Product: product, Title: "Attack surface report", Subtitle: scope, Generated: now}

	type hostRow struct {
		open  int
		worst core.Severity
	}
	hosts := map[string]*hostRow{}
	for _, t := range targets {
		hosts[t] = &hostRow{}
	}
	var active, resolved []store.Record
	counts := map[core.Severity]int{}
	for _, r := range recs {
		switch r.Status {
		case core.StatusResolved:
			if r.ResolvedAt != nil && now.Sub(*r.ResolvedAt) <= 30*24*time.Hour {
				resolved = append(resolved, r)
			}
			continue
		case core.StatusOpen:
			h := hosts[r.Target]
			if h == nil {
				h = &hostRow{}
				hosts[r.Target] = h
			}
			h.open++
			if rank(r.Severity) > rank(h.worst) || h.worst == "" {
				h.worst = r.Severity
			}
			counts[r.Severity]++
		}
		active = append(active, r)
	}
	open := 0
	for _, n := range counts {
		open += n
	}
	d.KPIs = []reportkit.KPI{
		{Label: "Domains monitored", Value: fmt.Sprint(len(hosts))},
		{Label: "Open findings", Value: fmt.Sprint(open)},
		{Label: "Critical", Value: fmt.Sprint(counts[core.SeverityCritical])},
		{Label: "High", Value: fmt.Sprint(counts[core.SeverityHigh])},
		{Label: "Resolved, last 30 days", Value: fmt.Sprint(len(resolved))},
	}

	ht := reportkit.Table{Key: "hosts", Title: "Domains", Cols: []string{"Domain", "Open findings", "Worst severity"}}
	names := make([]string, 0, len(hosts))
	for n := range hosts {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := hosts[names[i]], hosts[names[j]]
		if rank(a.worst) != rank(b.worst) {
			return rank(a.worst) > rank(b.worst)
		}
		if a.open != b.open {
			return a.open > b.open
		}
		return names[i] < names[j]
	})
	for _, n := range names {
		h := hosts[n]
		worst := string(h.worst)
		if h.open == 0 {
			worst = "none"
		}
		ht.Rows = append(ht.Rows, []string{itemName(n), fmt.Sprint(h.open), worst})
	}
	if len(ht.Rows) == 0 {
		ht.Note = "No domains are being monitored yet."
	}

	ft := reportkit.Table{Key: "findings", Title: "Findings that need attention", Cols: []string{"Finding", "Severity", "Status", "What was found", "What to do", "First seen"}}
	sort.Slice(active, func(i, j int) bool {
		a, b := active[i], active[j]
		if rank(a.Severity) != rank(b.Severity) {
			return rank(a.Severity) > rank(b.Severity)
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Check < b.Check
	})
	for _, r := range active {
		ft.Rows = append(ft.Rows, []string{label(r), string(r.Severity), string(r.Status), r.Title, r.Remediation, day(r.FirstSeen)})
	}
	if len(ft.Rows) == 0 {
		ft.Note = "No open, acknowledged or suppressed findings."
	}

	rt := reportkit.Table{Key: "resolved", Title: "Resolved in the last 30 days", Cols: []string{"Finding", "Severity", "What was found", "Resolved"}}
	sort.Slice(resolved, func(i, j int) bool { return resolved[i].ResolvedAt.After(*resolved[j].ResolvedAt) })
	for _, r := range resolved {
		rt.Rows = append(rt.Rows, []string{label(r), string(r.Severity), r.Title, day(*r.ResolvedAt)})
	}
	d.Tables = []reportkit.Table{ht, ft, rt}
	return d
}

func day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2 Jan 2006")
}

func itemName(target string) string { return target }

// label names one finding in the report: the exposed asset (host and port
// when the finding has them, the root domain otherwise) and the check.
func label(r store.Record) string {
	asset := r.Target
	if h, ok := r.Evidence["host"].(string); ok && h != "" {
		asset = h
		switch p := r.Evidence["port"].(type) {
		case int:
			asset += fmt.Sprintf(":%d", p)
		case int64:
			asset += fmt.Sprintf(":%d", p)
		case float64:
			asset += fmt.Sprintf(":%d", int(p))
		case string:
			if p != "" {
				asset += ":" + p
			}
		}
	}
	return asset + " · " + r.Check
}
