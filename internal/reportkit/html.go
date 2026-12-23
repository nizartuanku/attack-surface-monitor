// Code synced from hexward-report-kit 0.1.1. Do not edit here; change the kit and run sync.sh.

package reportkit

import (
	"encoding/base64"
	"fmt"
	"html"
	"math"
	"net/http"
	"strconv"
	"strings"
)

const pageCSS = `
body{font:14px/1.45 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#111827;margin:32px;max-width:1100px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px;border-bottom:1px solid #DEE3EA;padding-bottom:4px}
.hx-head{display:flex;gap:16px;align-items:center;margin-bottom:18px}.hx-head img{max-height:56px;max-width:220px}
.hx-sub{color:#5B6472}.hx-kpis{display:flex;flex-wrap:wrap;gap:12px;margin:14px 0}
.hx-kpi{border:1px solid #DEE3EA;border-radius:8px;padding:10px 14px;min-width:150px}.hx-kpi b{display:block;font-size:20px}.hx-kpi span{color:#5B6472;font-size:12px}
table.hx-t{border-collapse:collapse;width:100%;font-size:13px}.hx-t th,.hx-t td{text-align:left;padding:5px 8px;border-bottom:1px solid #EEF1F5;vertical-align:top}
.hx-t th{color:#5B6472;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
.hx-t td.num{text-align:right;font-variant-numeric:tabular-nums}.hx-bar{display:inline-block;height:8px;background:#1668B8;border-radius:4px;vertical-align:middle;margin-left:6px}
.hx-note{color:#5B6472;font-size:12px;margin:6px 0 0}.hx-warn{background:#FFF4E5;border:1px solid #FFD8A8;padding:8px 12px;border-radius:6px;margin:10px 0}
.hx-foot{color:#5B6472;font-size:12px;margin-top:28px;border-top:1px solid #DEE3EA;padding-top:8px}
table.hx-page{width:100%;border-collapse:collapse}table.hx-page>thead>tr>td,table.hx-page>tfoot>tr>td,table.hx-page>tbody>tr>td{padding:0;border:0}
.hx-space{height:34px}
.hx-wm{position:fixed;left:0;right:0;height:26px;line-height:26px;text-align:center;font-size:12px;font-weight:600;letter-spacing:.04em;color:#5B6472;background:#F3F5F8;z-index:10}
.hx-wm-top{top:0;border-bottom:1px solid #DEE3EA}.hx-wm-bottom{bottom:0;border-top:1px solid #DEE3EA}
@media print{body{margin:0;max-width:none}h2{break-after:avoid}.hx-t tr{break-inside:avoid}.hx-t thead{display:table-header-group}
.hx-wm{background:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
@page{margin:12mm}
`

// RenderHTML renders a self-contained page: no external files, no scripts.
// Printed from a browser it paginates cleanly, and in the Free edition the
// watermark repeats in the header and footer of every printed page.
func RenderHTML(d Data, o Options) []byte {
	var b strings.Builder
	esc := html.EscapeString
	wm := o.Watermarked()
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>` + esc(d.Title) + `</title><style>` + pageCSS + `</style></head><body>`)
	if wm {
		// position:fixed boxes repeat on every printed page; the spacer rows in
		// the layout table below keep the content clear of them on each page.
		b.WriteString(`<div class="hx-wm hx-wm-top" data-hx-watermark="header">` + esc(Watermark) + `</div>`)
		b.WriteString(`<div class="hx-wm hx-wm-bottom" data-hx-watermark="footer">` + esc(Watermark) + `</div>`)
		b.WriteString(`<table class="hx-page"><thead><tr><td><div class="hx-space"></div></td></tr></thead><tfoot><tr><td><div class="hx-space"></div></td></tr></tfoot><tbody><tr><td>`)
	}
	b.WriteString(`<header class="hx-head">`)
	if o.WhiteLabel() && len(o.Branding.Logo) > 0 {
		if mime := http.DetectContentType(o.Branding.Logo); mime == "image/png" || mime == "image/jpeg" {
			b.WriteString(`<img alt="` + esc(strings.TrimSpace(o.Branding.Company)) + `" src="data:` + mime + `;base64,` + base64.StdEncoding.EncodeToString(o.Branding.Logo) + `">`)
		}
	}
	b.WriteString(`<div><h1>` + esc(d.Title) + `</h1><div class="hx-sub">`)
	var sub []string
	if d.Subtitle != "" {
		sub = append(sub, d.Subtitle)
	}
	if s := stamp(d.Generated); s != "" {
		sub = append(sub, "generated "+s)
	}
	b.WriteString(esc(strings.Join(sub, " · ")) + `</div></div></header>`)
	for _, w := range d.Warnings {
		b.WriteString(`<div class="hx-warn">` + esc(w) + `</div>`)
	}
	if len(d.KPIs) > 0 {
		b.WriteString(`<div class="hx-kpis">`)
		for _, k := range d.KPIs {
			b.WriteString(`<div class="hx-kpi"><b>` + esc(k.Value) + `</b><span>` + esc(k.Label) + `</span></div>`)
		}
		b.WriteString(`</div>`)
	}
	for _, t := range d.Tables {
		b.WriteString(`<h2>` + esc(t.Title) + `</h2>`)
		if len(t.Rows) == 0 {
			// an empty section says why in its note, or falls back to one line
			note := t.Note
			if note == "" {
				note = "Nothing in this period."
			}
			b.WriteString(`<p class="hx-note">` + esc(note) + `</p>`)
			continue
		}
		b.WriteString(`<table class="hx-t"><thead><tr>`)
		for _, c := range t.Cols {
			b.WriteString(`<th>` + esc(c) + `</th>`)
		}
		b.WriteString(`</tr></thead><tbody>`)
		for _, row := range t.Rows {
			b.WriteString(`<tr>`)
			for i, c := range row {
				cls := ""
				if isNum(c) {
					cls = ` class="num"`
				}
				b.WriteString(`<td` + cls + `>` + esc(c))
				if t.Bar > 0 && i == t.Bar-1 {
					if v, err := strconv.ParseFloat(strings.TrimSpace(c), 64); err == nil && v >= 0 {
						b.WriteString(fmt.Sprintf(`<span class="hx-bar" style="width:%dpx"></span>`, int(math.Min(100, v))))
					}
				}
				b.WriteString(`</td>`)
			}
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table>`)
		if t.Note != "" {
			b.WriteString(`<p class="hx-note">` + esc(t.Note) + `</p>`)
		}
	}
	if by := o.byline(d.Product); by != "" {
		b.WriteString(`<p class="hx-foot">` + esc(by) + `</p>`)
	}
	if wm {
		b.WriteString(`</td></tr></tbody></table>`)
	}
	b.WriteString(`</body></html>`)
	return []byte(b.String())
}

// isNum reports whether a cell looks numeric (digits with optional sign,
// decimal point, thousands separators and a trailing %), so it can be
// right-aligned.
func isNum(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	digits := 0
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '.' || r == ',':
		case (r == '-' || r == '+') && i == 0:
		case r == '%' && i == len(s)-1:
		default:
			return false
		}
	}
	return digits > 0
}
