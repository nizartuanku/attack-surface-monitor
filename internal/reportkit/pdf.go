// Code synced from hexward-report-kit 0.1.1. Do not edit here; change the kit and run sync.sh.

package reportkit

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"image"
	_ "image/jpeg" // logo formats
	_ "image/png"
	"strings"
)

// A small PDF writer: A4 pages, the built-in Helvetica faces, text and rules.
// It exists so a report can be handed over as a real PDF without a browser or
// a third-party library, and so the watermark is drawn by the same code on
// every page. Content streams are left uncompressed, which keeps the file
// greppable (the tests rely on that) at the cost of some size.

const (
	pdfW      = 595.28
	pdfH      = 841.89
	pdfLeft   = 40.0
	pdfRight  = 40.0
	pdfTop    = pdfH - 64 // first baseline area below the running header
	pdfBottom = 58.0      // content stops here; the footer lives below
)

// helv holds Helvetica advance widths for ASCII 32..126, in 1/1000 em.
var helv = [...]int{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
	556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
}

var pdfSubst = strings.NewReplacer("→", "->", "←", "<-", "≥", ">=", "≤", "<=", "✓", "yes", "✗", "no", "\t", " ", "\n", " ", "\r", " ")

// winAnsi converts text to the single-byte encoding the built-in fonts use.
// Characters outside it become '?'.
func winAnsi(s string) []byte {
	s = pdfSubst.Replace(s)
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 32 && r < 127:
			out = append(out, byte(r))
		case r >= 0xA0 && r <= 0xFF:
			out = append(out, byte(r))
		case r == '—':
			out = append(out, 0x97)
		case r == '–':
			out = append(out, 0x96)
		case r == '…':
			out = append(out, 0x85)
		case r == '‘':
			out = append(out, 0x91)
		case r == '’':
			out = append(out, 0x92)
		case r == '“':
			out = append(out, 0x93)
		case r == '”':
			out = append(out, 0x94)
		case r == '•':
			out = append(out, 0x95)
		case r == '€':
			out = append(out, 0x80)
		case r < 32:
			out = append(out, ' ')
		default:
			out = append(out, '?')
		}
	}
	return out
}

func textWidth(b []byte, size float64, bold bool) float64 {
	w := 0
	for _, c := range b {
		switch {
		case c >= 32 && c < 127:
			w += helv[c-32]
		case c == 0xB7:
			w += 278
		default:
			w += 556
		}
	}
	f := float64(w) * size / 1000
	if bold {
		f *= 1.07
	}
	return f
}

func pdfEscape(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '(' || c == ')' || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c >= 127:
			fmt.Fprintf(&sb, "\\%03o", c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// wrap breaks text into lines no wider than maxw.
func wrap(s string, maxw, size float64, bold bool) [][]byte {
	b := winAnsi(s)
	if textWidth(b, size, bold) <= maxw {
		return [][]byte{b}
	}
	var lines [][]byte
	var cur []byte
	flush := func() {
		if len(cur) > 0 {
			lines = append(lines, cur)
			cur = nil
		}
	}
	for _, word := range bytes.Split(b, []byte(" ")) {
		for textWidth(word, size, bold) > maxw && len(word) > 1 {
			// a single token wider than the column: cut it
			flush()
			n := len(word)
			for n > 1 && textWidth(word[:n], size, bold) > maxw {
				n--
			}
			lines = append(lines, word[:n])
			word = word[n:]
		}
		try := word
		if len(cur) > 0 {
			try = append(append(append([]byte{}, cur...), ' '), word...)
		}
		if textWidth(try, size, bold) <= maxw {
			cur = try
			continue
		}
		flush()
		cur = append([]byte{}, word...)
	}
	flush()
	if len(lines) == 0 {
		lines = [][]byte{{}}
	}
	return lines
}

type pdfImage struct {
	w, h int
	data []byte // zlib-compressed 8-bit RGB
}

// loadLogo decodes a PNG or JPEG and flattens it onto white.
func loadLogo(raw []byte) *pdfImage {
	if len(raw) == 0 {
		return nil
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	bd := img.Bounds()
	w, h := bd.Dx(), bd.Dy()
	if w <= 0 || h <= 0 || w > 4000 || h > 4000 {
		return nil
	}
	rgb := make([]byte, 0, w*h*3)
	for y := bd.Min.Y; y < bd.Max.Y; y++ {
		for x := bd.Min.X; x < bd.Max.X; x++ {
			r, g, b, a := img.At(x, y).RGBA() // premultiplied, 16-bit
			inv := 0xffff - a
			rgb = append(rgb, byte((r+inv)>>8), byte((g+inv)>>8), byte((b+inv)>>8))
		}
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write(rgb)
	zw.Close()
	return &pdfImage{w: w, h: h, data: z.Bytes()}
}

type pdfDoc struct {
	pages []*bytes.Buffer
	cur   *bytes.Buffer
	y     float64
}

func (p *pdfDoc) newPage() {
	p.cur = &bytes.Buffer{}
	p.pages = append(p.pages, p.cur)
	p.y = pdfTop
}

// need makes sure h points of vertical space remain, starting a page if not.
func (p *pdfDoc) need(h float64) bool {
	if p.y-h < pdfBottom {
		p.newPage()
		return true
	}
	return false
}

func drawText(buf *bytes.Buffer, x, y, size float64, bold bool, gray float64, b []byte) {
	font := "F1"
	if bold {
		font = "F2"
	}
	fmt.Fprintf(buf, "BT /%s %.1f Tf %.2f g %.2f %.2f Td (%s) Tj ET\n", font, size, gray, x, y, pdfEscape(b))
}

func drawRule(buf *bytes.Buffer, x1, x2, y, gray float64) {
	fmt.Fprintf(buf, "%.2f G 0.5 w %.2f %.2f m %.2f %.2f l S\n", gray, x1, y, x2, y)
}

func fit(b []byte, maxw, size float64, bold bool) []byte {
	if textWidth(b, size, bold) <= maxw {
		return b
	}
	for len(b) > 1 && textWidth(append(append([]byte{}, b...), '.', '.', '.'), size, bold) > maxw {
		b = b[:len(b)-1]
	}
	return append(append([]byte{}, b...), '.', '.', '.')
}

// RenderPDF renders the report as an A4 PDF. In the Free edition every page
// carries the watermark at the top and at the bottom.
func RenderPDF(d Data, o Options) ([]byte, error) {
	p := &pdfDoc{}
	p.newPage()
	avail := pdfW - pdfLeft - pdfRight
	var logo *pdfImage
	if o.WhiteLabel() {
		logo = loadLogo(o.Branding.Logo)
	}

	// title block
	if logo != nil {
		lh := 34.0
		lw := lh * float64(logo.w) / float64(logo.h)
		if lw > 170 {
			lw = 170
			lh = lw * float64(logo.h) / float64(logo.w)
		}
		fmt.Fprintf(p.cur, "q %.2f 0 0 %.2f %.2f %.2f cm /Im1 Do Q\n", lw, lh, pdfLeft, p.y-lh+12)
		p.y -= lh + 10
	}
	for _, ln := range wrap(d.Title, avail, 17, true) {
		drawText(p.cur, pdfLeft, p.y, 17, true, 0.07, ln)
		p.y -= 21
	}
	var sub []string
	if d.Subtitle != "" {
		sub = append(sub, d.Subtitle)
	}
	if s := stamp(d.Generated); s != "" {
		sub = append(sub, "generated "+s)
	}
	if len(sub) > 0 {
		for _, ln := range wrap(strings.Join(sub, " · "), avail, 9, false) {
			drawText(p.cur, pdfLeft, p.y+4, 9, false, 0.38, ln)
			p.y -= 12
		}
	}
	p.y -= 8

	for _, w := range d.Warnings {
		lines := wrap("Note: "+w, avail, 9, false)
		p.need(float64(len(lines))*12 + 4)
		for _, ln := range lines {
			drawText(p.cur, pdfLeft, p.y, 9, false, 0.25, ln)
			p.y -= 12
		}
		p.y -= 4
	}

	// KPIs, four to a row
	if len(d.KPIs) > 0 {
		const per = 4
		cw := avail / per
		for i := 0; i < len(d.KPIs); i += per {
			p.need(36)
			for j := 0; j < per && i+j < len(d.KPIs); j++ {
				k := d.KPIs[i+j]
				x := pdfLeft + float64(j)*cw
				drawText(p.cur, x, p.y, 13, true, 0.07, fit(winAnsi(k.Value), cw-8, 13, true))
				drawText(p.cur, x, p.y-11, 7.5, false, 0.38, fit(winAnsi(k.Label), cw-8, 7.5, false))
			}
			p.y -= 34
		}
	}

	for _, t := range d.Tables {
		p.need(60)
		p.y -= 10
		drawText(p.cur, pdfLeft, p.y, 11.5, true, 0.07, fit(winAnsi(t.Title), avail, 11.5, true))
		p.y -= 5
		drawRule(p.cur, pdfLeft, pdfW-pdfRight, p.y, 0.80)
		p.y -= 13
		if len(t.Rows) == 0 {
			if t.Note == "" {
				drawText(p.cur, pdfLeft, p.y, 8.5, false, 0.38, winAnsi("Nothing in this period."))
				p.y -= 12
			}
		} else {
			p.table(t, avail)
		}
		if t.Note != "" {
			lines := wrap(t.Note, avail, 7.5, false)
			p.need(float64(len(lines)) * 10)
			for _, ln := range lines {
				drawText(p.cur, pdfLeft, p.y, 7.5, false, 0.38, ln)
				p.y -= 10
			}
		}
	}

	return p.finish(d, o, logo), nil
}

func (p *pdfDoc) table(t Table, avail float64) {
	const size, hsize, pad, lead = 8.0, 7.0, 8.0, 9.6
	n := len(t.Cols)
	for _, r := range t.Rows {
		if len(r) > n {
			n = len(r)
		}
	}
	if n == 0 {
		return
	}
	// natural widths, capped, then scaled to the page
	nat := make([]float64, n)
	num := make([]bool, n)
	for i := 0; i < n; i++ {
		num[i] = true
		if i < len(t.Cols) {
			nat[i] = textWidth(winAnsi(strings.ToUpper(t.Cols[i])), hsize, true)
		}
	}
	for _, r := range t.Rows {
		for i, c := range r {
			if w := textWidth(winAnsi(c), size, false); w > nat[i] {
				nat[i] = w
			}
			if c != "" && !isNum(c) {
				num[i] = false
			}
		}
	}
	total := 0.0
	for i := range nat {
		if nat[i] > 230 {
			nat[i] = 230
		}
		nat[i] += pad
		total += nat[i]
	}
	wd := make([]float64, n)
	if total <= avail {
		// stretch a narrow table, but not so far that numbers drift from labels
		k := avail / total
		if k > 1.6 {
			k = 1.6
		}
		for i := range nat {
			wd[i] = nat[i] * k
		}
	} else {
		min := 34.0
		if float64(n)*min > avail {
			min = avail / float64(n)
		}
		over, flex := 0.0, 0.0
		for i := range nat {
			if nat[i] <= min {
				wd[i] = nat[i]
				over += nat[i]
			} else {
				flex += nat[i] - min
				over += min
			}
		}
		room := avail - over
		if room < 0 {
			room = 0
		}
		for i := range nat {
			if nat[i] > min {
				wd[i] = min + (nat[i]-min)*room/flex
			}
		}
	}
	xs := make([]float64, n)
	x := pdfLeft
	for i := range wd {
		xs[i] = x
		x += wd[i]
	}
	right := x
	head := func() {
		for i := 0; i < n && i < len(t.Cols); i++ {
			b := fit(winAnsi(strings.ToUpper(t.Cols[i])), wd[i]-pad+2, hsize, true)
			tx := xs[i]
			if num[i] {
				tx = xs[i] + wd[i] - pad - textWidth(b, hsize, true)
			}
			drawText(p.cur, tx, p.y, hsize, true, 0.38, b)
		}
		p.y -= 4
		drawRule(p.cur, pdfLeft, right, p.y, 0.80)
		p.y -= 10
	}
	p.need(30)
	head()
	for _, r := range t.Rows {
		cells := make([][][]byte, n)
		lines := 1
		for i := 0; i < n; i++ {
			c := ""
			if i < len(r) {
				c = r[i]
			}
			cells[i] = wrap(c, wd[i]-pad, size, false)
			if len(cells[i]) > 14 {
				cells[i] = append(cells[i][:13], []byte("..."))
			}
			if len(cells[i]) > lines {
				lines = len(cells[i])
			}
		}
		h := float64(lines)*lead + 4
		if p.need(h) {
			head()
		}
		for i := 0; i < n; i++ {
			for li, ln := range cells[i] {
				tx := xs[i]
				if num[i] {
					tx = xs[i] + wd[i] - pad - textWidth(ln, size, false)
				}
				drawText(p.cur, tx, p.y-float64(li)*lead, size, false, 0.07, ln)
			}
		}
		p.y -= h - 3
		drawRule(p.cur, pdfLeft, right, p.y+6, 0.93)
		p.y -= 3
	}
	p.y -= 4
}

// finish adds the running header and footer to every page and serialises.
func (p *pdfDoc) finish(d Data, o Options, logo *pdfImage) []byte {
	total := len(p.pages)
	wm := winAnsi(Watermark)
	by := winAnsi(o.byline(d.Product))
	title := winAnsi(d.Title)
	date := winAnsi(stamp(d.Generated))
	for i, pg := range p.pages {
		var hf bytes.Buffer
		if o.Watermarked() {
			x := (pdfW - textWidth(wm, 9, true)) / 2
			drawText(&hf, x, pdfH-26, 9, true, 0.38, wm)
			drawText(&hf, x, 16, 9, true, 0.38, wm)
		}
		if i > 0 {
			drawText(&hf, pdfLeft, pdfH-44, 8, false, 0.38, fit(title, 340, 8, false))
			drawText(&hf, pdfW-pdfRight-textWidth(date, 8, false), pdfH-44, 8, false, 0.38, date)
			drawRule(&hf, pdfLeft, pdfW-pdfRight, pdfH-50, 0.86)
		}
		drawRule(&hf, pdfLeft, pdfW-pdfRight, 44, 0.86)
		if len(by) > 0 {
			drawText(&hf, pdfLeft, 32, 8, false, 0.38, fit(by, 340, 8, false))
		}
		pn := winAnsi(fmt.Sprintf("Page %d of %d", i+1, total))
		drawText(&hf, pdfW-pdfRight-textWidth(pn, 8, false), 32, 8, false, 0.38, pn)
		pg.Write(hf.Bytes())
	}

	var out bytes.Buffer
	var offs []int
	obj := func(body string) {
		offs = append(offs, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offs), body)
	}
	stream := func(dict string, data []byte) {
		offs = append(offs, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< %s /Length %d >>\nstream\n", len(offs), dict, len(data))
		out.Write(data)
		out.WriteString("\nendstream\nendobj\n")
	}
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	first := 5 // first page object number
	if logo != nil {
		first = 6
	}
	kids := make([]string, total)
	for i := range kids {
		kids[i] = fmt.Sprintf("%d 0 R", first+2*i)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", total, strings.Join(kids, " ")))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	res := "/Font << /F1 3 0 R /F2 4 0 R >>"
	if logo != nil {
		stream(fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode", logo.w, logo.h), logo.data)
		res += " /XObject << /Im1 5 0 R >>"
	}
	for i, pg := range p.pages {
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << %s >> /Contents %d 0 R >>", pdfW, pdfH, res, first+2*i+1))
		stream("", pg.Bytes())
	}
	producer := "Hexward report kit " + Version
	if o.WhiteLabel() {
		producer = strings.TrimSpace(o.Branding.Company)
	}
	info := fmt.Sprintf("<< /Title (%s) /Producer (%s)", pdfEscape(title), pdfEscape(winAnsi(producer)))
	if !d.Generated.IsZero() {
		info += " /CreationDate (D:" + d.Generated.UTC().Format("20060102150405") + "Z)"
	}
	obj(info + " >>")
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, off := range offs {
		fmt.Fprintf(&out, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, len(offs), xref)
	return out.Bytes()
}

// PDFPageTexts returns the text drawn on each page of a PDF produced by
// RenderPDF, one string per page with one drawn string per line. It reads
// only this package's own output and exists so products can test what is on
// every page (the Free watermark, above all).
func PDFPageTexts(pdf []byte) []string {
	var pages []string
	rest := pdf
	for {
		i := bytes.Index(rest, []byte("stream\n"))
		if i < 0 {
			break
		}
		// the dictionary is on the line before "stream"
		ds := bytes.LastIndex(rest[:i], []byte("obj\n"))
		dict := rest[ds+4 : i]
		body := rest[i+7:]
		j := bytes.Index(body, []byte("\nendstream"))
		if j < 0 {
			break
		}
		if !bytes.Contains(dict, []byte("/Subtype /Image")) {
			pages = append(pages, streamText(body[:j]))
		}
		rest = body[j+10:]
	}
	return pages
}

func streamText(s []byte) string {
	var out []string
	for i := 0; i < len(s); i++ {
		if s[i] != '(' {
			continue
		}
		var cur []rune
		i++
		for i < len(s) && s[i] != ')' {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				i++
				if s[i] >= '0' && s[i] <= '7' && i+2 < len(s) {
					v := (int(s[i]-'0') << 6) | (int(s[i+1]-'0') << 3) | int(s[i+2]-'0')
					i += 2
					c = byte(v)
				} else {
					c = s[i]
				}
			}
			cur = append(cur, cp1252(c))
			i++
		}
		out = append(out, string(cur))
	}
	return strings.Join(out, "\n")
}

func cp1252(c byte) rune {
	switch c {
	case 0x97:
		return '—'
	case 0x96:
		return '–'
	case 0x85:
		return '…'
	case 0x91:
		return '‘'
	case 0x92:
		return '’'
	case 0x93:
		return '“'
	case 0x94:
		return '”'
	case 0x95:
		return '•'
	case 0x80:
		return '€'
	}
	return rune(c)
}
