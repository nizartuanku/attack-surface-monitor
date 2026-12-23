// Code synced from hexward-report-kit 0.1.1. Do not edit here; change the kit and run sync.sh.

package reportkit

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Compare builds a comparison report from two runs of the same report: what
// was added, what was removed and what changed between prev and cur. Tables
// are matched by Key (or Title when Key is empty) and rows by their first
// column. The result is ordinary Data, so it renders through RenderHTML and
// RenderPDF like any other report, under the same edition rules.
func Compare(prev, cur Data) Data {
	out := Data{
		Product:   cur.Product,
		Title:     cur.Title + " — comparison",
		Generated: cur.Generated,
		Subtitle:  "changes from " + stamp(prev.Generated) + " to " + stamp(cur.Generated),
	}
	old := map[string]string{}
	for _, k := range prev.KPIs {
		old[k.Label] = k.Value
	}
	for _, k := range cur.KPIs {
		v := k.Value
		if o, ok := old[k.Label]; ok && o != k.Value {
			v = o + " → " + k.Value
		}
		out.KPIs = append(out.KPIs, KPI{Label: k.Label, Value: v})
	}
	id := func(t Table) string {
		if t.Key != "" {
			return t.Key
		}
		return t.Title
	}
	prevT := map[string]Table{}
	for _, t := range prev.Tables {
		prevT[id(t)] = t
	}
	added, removed, changed := 0, 0, 0
	for _, t := range cur.Tables {
		p, ok := prevT[id(t)]
		d := Table{Key: t.Key, Title: t.Title, Cols: append([]string{"Change"}, t.Cols...)}
		if !ok {
			d.Note = "This section was not in the earlier run."
			out.Tables = append(out.Tables, d)
			continue
		}
		pr := map[string][]string{}
		for _, r := range p.Rows {
			if len(r) > 0 {
				pr[r[0]] = r
			}
		}
		seen := map[string]bool{}
		same := 0
		for _, r := range t.Rows {
			if len(r) == 0 {
				continue
			}
			seen[r[0]] = true
			o, was := pr[r[0]]
			if !was {
				d.Rows = append(d.Rows, append([]string{"Added"}, r...))
				added++
				continue
			}
			row := []string{"Changed"}
			diff := false
			for i, c := range r {
				if i < len(o) && o[i] != c {
					row = append(row, o[i]+" → "+c)
					diff = true
				} else {
					row = append(row, c)
				}
			}
			if diff {
				d.Rows = append(d.Rows, row)
				changed++
			} else {
				same++
			}
		}
		for _, r := range p.Rows {
			if len(r) > 0 && !seen[r[0]] {
				d.Rows = append(d.Rows, append([]string{"Removed"}, r...))
				removed++
			}
		}
		d.Note = fmt.Sprintf("%d unchanged row(s) not shown.", same)
		if len(d.Rows) == 0 {
			d.Note = fmt.Sprintf("No change. %d row(s) are the same in both runs.", same)
		}
		out.Tables = append(out.Tables, d)
	}
	out.KPIs = append([]KPI{{Label: "Added", Value: fmt.Sprint(added)}, {Label: "Removed", Value: fmt.Sprint(removed)}, {Label: "Changed", Value: fmt.Sprint(changed)}}, out.KPIs...)
	return out
}

// Snapshot serialises a report so a later run can be compared against it.
func Snapshot(d Data) ([]byte, error) { return json.MarshalIndent(d, "", " ") }

// ParseSnapshot reads a snapshot written by Snapshot.
func ParseSnapshot(b []byte) (Data, error) {
	var d Data
	if err := json.Unmarshal(b, &d); err != nil {
		return d, fmt.Errorf("report snapshot: %w", err)
	}
	if strings.TrimSpace(d.Title) == "" && len(d.Tables) == 0 {
		return d, fmt.Errorf("report snapshot: empty")
	}
	return d, nil
}
