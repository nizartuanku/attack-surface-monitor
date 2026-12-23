package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/nizartuanku/attack-surface-monitor/asm"
	"github.com/nizartuanku/attack-surface-monitor/core"
	"github.com/nizartuanku/attack-surface-monitor/internal/reportkit"
	"github.com/nizartuanku/attack-surface-monitor/license"
	"github.com/nizartuanku/attack-surface-monitor/sched"
	"github.com/nizartuanku/attack-surface-monitor/store"
	"github.com/nizartuanku/attack-surface-monitor/web"
)

// seedDB writes a Attack Surface Monitor database with n open findings across n domains.
func seedDB(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "asm.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := store.NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("host%03d.example.com", i)
		target := host
		if err := st.SaveTarget("asm", host, target); err != nil {
			t.Fatal(err)
		}
		if err := st.Upsert(store.Record{Finding: core.Finding{
			ID: fmt.Sprintf("id%04d", i), Module: "asm", Fingerprint: core.Fingerprint("asm", target, "tls.expiry", ""),
			Target: target, Check: "tls.expiry", Title: "Certificate expires in 12 days", Severity: core.SeverityHigh,
			Remediation: "Renew the certificate and reload the service before it expires.", Status: core.StatusOpen,
			FirstSeen: now.Add(-48 * time.Hour), LastSeen: now,
		}}); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// paidKey bakes a throwaway issuer key into the process and returns a licence
// file for the given tier, the way a paid build and a bought key behave.
func paidKey(t *testing.T, tier license.Tier) string {
	t.Helper()
	pub, priv, err := license.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	old := issuerPublicKeyB64
	issuerPublicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { issuerPublicKeyB64 = old })
	key, err := license.Sign(priv, license.License{Product: "asm", Tier: tier, Email: "buyer@example.com", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(24 * time.Hour), KeyID: "k1"})
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "license.key")
	if err := os.WriteFile(f, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func run(args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = reportMain(args, &o, &e)
	return code, o.String(), e.String()
}

func written(t *testing.T, stdout string) []byte {
	t.Helper()
	i := strings.Index(stdout, ": ")
	if i < 0 {
		t.Fatalf("no file in %q", stdout)
	}
	b, err := os.ReadFile(strings.TrimSpace(stdout[i+2:]))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFreeExportIsWatermarkedOnEveryPage(t *testing.T) {
	db, out := seedDB(t, 140), t.TempDir()
	code, stdout, stderr := run("export", "-db", db, "-license", filepath.Join(out, "none.key"), "-out", out)
	if code != 0 {
		t.Fatalf("export in Free must work: exit %d %s", code, stderr)
	}
	pages := reportkit.PDFPageTexts(written(t, stdout))
	if len(pages) < 4 {
		t.Fatalf("want a multi-page report, got %d page(s)", len(pages))
	}
	for i, p := range pages {
		if strings.Count(p, "Free edition · hexwardlabs.com") != 2 {
			t.Errorf("page %d of %d: watermark must be in the header and the footer", i+1, len(pages))
		}
	}
	all := strings.Join(pages, "\n")
	if !strings.Contains(all, "host139.example.com") || !strings.Contains(all, "Renew the certificate") {
		t.Error("the free report must be complete")
	}
	code, stdout, _ = run("export", "-db", db, "-license", filepath.Join(out, "none.key"), "-out", out, "-format", "html")
	if page := string(written(t, stdout)); code != 0 || strings.Count(page, reportkit.Watermark) != 2 {
		t.Errorf("free HTML: exit %d, %d watermark(s)", code, strings.Count(page, reportkit.Watermark))
	}
}

func TestScheduleAndCompareRefusedInFree(t *testing.T) {
	db := seedDB(t, 2)
	for cmd, campaign := range map[string]string{"schedule": "scheduled-reports", "compare": "comparison-reports"} {
		code, stdout, stderr := run(cmd, "-every", "weekly", "-db", db, "-license", filepath.Join(t.TempDir(), "none.key"), "-out", t.TempDir())
		if code != 2 || stdout != "" {
			t.Fatalf("%s: exit %d stdout %q", cmd, code, stdout)
		}
		if strings.Count(stderr, "\n") != 1 || !strings.HasSuffix(stderr, "\n") {
			t.Fatalf("%s: want exactly one line, got %q", cmd, stderr)
		}
		for _, want := range []string{"are a Pro feature: https://whop.com/nizar-tuanku/attack-surface-monitor?", "utm_source=app", "utm_medium=upgrade", "utm_campaign=" + campaign} {
			if !strings.Contains(stderr, want) {
				t.Errorf("%s: message lacks %q: %q", cmd, want, stderr)
			}
		}
	}
	if _, err := os.Stat(schedulePath(db)); err == nil {
		t.Error("a schedule file was written in the Free edition")
	}
}

func TestProExportScheduleCompare(t *testing.T) {
	db, out := seedDB(t, 140), t.TempDir()
	lic := paidKey(t, license.TierPro)

	code, stdout, stderr := run("export", "-db", db, "-license", lic, "-out", out)
	if code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	for i, p := range reportkit.PDFPageTexts(written(t, stdout)) {
		if strings.Contains(p, "Free edition") || strings.Contains(p, "hexwardlabs.com") {
			t.Errorf("Pro page %d carries the watermark", i+1)
		}
	}

	// schedule: saved next to the database, bad input gets a plain error
	if code, _, stderr = run("schedule", "-every", "hourly", "-db", db, "-license", lic, "-out", out); code != 2 || strings.Contains(stderr, "whop.com") {
		t.Fatalf("bad -every: exit %d %q", code, stderr)
	}
	if code, stdout, stderr = run("schedule", "-every", "daily", "-hour", "6", "-db", db, "-license", lic, "-out", out); code != 0 || !strings.Contains(stdout, "daily at 06:00") {
		t.Fatalf("schedule: exit %d %q %q", code, stdout, stderr)
	}
	s, ok, err := reportkit.LoadSchedule(schedulePath(db))
	if !ok || err != nil || s.Every != "daily" || s.Hour != 6 || s.Format != "pdf" || !filepath.IsAbs(s.Dir) {
		t.Fatalf("stored schedule: %+v ok=%v err=%v", s, ok, err)
	}

	// compare: needs two runs, then lists the host that was added in between
	if code, _, stderr = run("compare", "-license", lic, "-out", out); code != 1 || !strings.Contains(stderr, "two stored reports") {
		t.Fatalf("compare with one run: exit %d %q", code, stderr)
	}
	conn, _ := sql.Open("sqlite3", db)
	st, _ := store.NewSQLiteStore(conn)
	st.SaveTarget("asm", "new.example.com", "new.example.com")
	conn.Close()
	time.Sleep(1100 * time.Millisecond) // stored runs are named to the second
	run("export", "-db", db, "-license", lic, "-out", out)
	code, stdout, stderr = run("compare", "-license", lic, "-out", out, "-format", "html")
	if code != 0 {
		t.Fatalf("compare: exit %d %q", code, stderr)
	}
	if page := string(written(t, stdout)); !strings.Contains(page, "<td>Added</td><td>new.example.com</td>") || strings.Contains(page, "Free edition") {
		t.Error("comparison must list the added host and carry no watermark")
	}

	// turning the schedule off keeps the file under another name
	if code, stdout, _ = run("schedule", "-off", "-db", db, "-license", lic); code != 0 || !strings.Contains(stdout, "turned off") {
		t.Fatalf("schedule -off: exit %d %q", code, stdout)
	}
	if _, ok, _ := reportkit.LoadSchedule(schedulePath(db)); ok {
		t.Error("schedule still active after -off")
	}
}

func TestTeamWhiteLabelExport(t *testing.T) {
	db, out := seedDB(t, 60), t.TempDir()
	logo := filepath.Join(out, "logo.png")
	var b bytes.Buffer
	png.Encode(&b, image.NewGray(image.Rect(0, 0, 40, 16)))
	os.WriteFile(logo, b.Bytes(), 0o600)

	code, stdout, stderr := run("export", "-db", db, "-license", paidKey(t, license.TierTeam), "-out", out, "-report-company", "Acme Networks", "-report-logo", logo)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d %q", code, stderr)
	}
	pdf := written(t, stdout)
	if !bytes.Contains(pdf, []byte("/Subtype /Image")) {
		t.Error("team PDF has no logo")
	}
	for i, p := range reportkit.PDFPageTexts(pdf) {
		if !strings.Contains(p, "Acme Networks") || strings.Contains(p, "Attack Surface Monitor") || strings.Contains(p, "Free edition") {
			t.Errorf("team page %d: client name in, Attack Surface Monitor and watermark out", i+1)
		}
	}
	// the same flags on Pro: one line about Team, report still written, Attack Surface Monitor's own header
	code, stdout, stderr = run("export", "-db", db, "-license", paidKey(t, license.TierPro), "-out", out, "-report-company", "Acme Networks", "-report-logo", logo, "-format", "html")
	if code != 0 || !strings.HasPrefix(stderr, "White-label reports are a Team feature: https://whop.com/nizar-tuanku/attack-surface-monitor?") {
		t.Fatalf("white-label on Pro: exit %d %q", code, stderr)
	}
	if page := string(written(t, stdout)); strings.Contains(page, "Acme Networks") {
		t.Error("white-label applied on Pro")
	}
}

func TestScheduledRunFollowsTheLicence(t *testing.T) {
	cw := asm.New(nil)
	sc := sched.New(store.NewEngine(store.NewMemStore()), sched.Config{})
	if err := sc.Register(cw); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	schedFile := filepath.Join(dir, "asm.db.report-schedule.json")
	out := filepath.Join(dir, "reports")
	if err := reportkit.SaveSchedule(schedFile, reportkit.Schedule{Every: "daily", Hour: 7, Format: "pdf", Dir: out}); err != nil {
		t.Fatal(err)
	}
	due := time.Date(2026, 12, 21, 7, 0, 30, 0, time.Local)

	// Free: the schedule does not fire; the line is logged once and stored
	free := web.NewServer(cw.Describe(), store.NewMemStore(), sc, nil, filepath.Join(dir, "none.key"))
	msg := runDueReport(free, schedFile, due)
	if !strings.HasPrefix(msg, "Scheduled reports are a Pro feature: https://whop.com/nizar-tuanku/attack-surface-monitor?") {
		t.Fatalf("free scheduled run: %q", msg)
	}
	if again := runDueReport(free, schedFile, due.Add(time.Minute)); again != "" {
		t.Fatalf("the line must be logged once, got %q again", again)
	}
	if files, _ := os.ReadDir(out); len(files) != 0 {
		t.Fatal("a free schedule wrote a report")
	}

	// Pro: it fires once in the hour and the report is clean
	lic := paidKey(t, license.TierPro)
	pro := web.NewServer(cw.Describe(), store.NewMemStore(), sc, issuerPub(), lic)
	if msg = runDueReport(pro, schedFile, due); !strings.HasPrefix(msg, "scheduled report written: ") {
		t.Fatalf("pro scheduled run: %q", msg)
	}
	pdf, err := os.ReadFile(strings.TrimPrefix(msg, "scheduled report written: "))
	if err != nil || bytes.Contains(pdf, []byte("Free edition")) {
		t.Fatalf("pro scheduled report: err=%v", err)
	}
	if msg = runDueReport(pro, schedFile, due.Add(5*time.Minute)); msg != "" {
		t.Fatalf("fired twice in one hour: %q", msg)
	}
	if runDueReport(pro, schedFile, due.Add(3*time.Hour)) != "" {
		t.Fatal("fired outside its hour")
	}
}
