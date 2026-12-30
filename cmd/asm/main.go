// asm is the Attack Surface Monitor product binary: ASM on Sentinel Core.
//
//	asm                     # dashboard on 127.0.0.1:8423
//	asm -db asm.db          # SQLite path (default)
//
// Add a domain, follow the verification instructions, and once ownership is
// proven ASM discovers and monitors your external attack surface.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3" // dev driver; release swaps to modernc.org/sqlite

	"github.com/nizartuanku/attack-surface-monitor/asm"
	"github.com/nizartuanku/attack-surface-monitor/internal/reportkit"
	"github.com/nizartuanku/attack-surface-monitor/license"
	"github.com/nizartuanku/attack-surface-monitor/notify"
	"github.com/nizartuanku/attack-surface-monitor/report"
	"github.com/nizartuanku/attack-surface-monitor/sched"
	"github.com/nizartuanku/attack-surface-monitor/store"
	"github.com/nizartuanku/attack-surface-monitor/web"
	"github.com/nizartuanku/hexward-core/hfs"
)

// issuerPublicKeyB64 is baked in at build time by the release process.
// Empty → every key invalid → permanent free edition (this open-source build).
var issuerPublicKeyB64 = ""

// asmTierLimits is ASM's own per-tier table: free = 1 verified domain, Pro = 10,
// Team = unlimited. This overrides the license package's global defaults, which
// are CertWatch's numbers.
var asmTierLimits = map[license.Tier]license.Limits{
	license.TierFree: {MaxTargets: 1, RetentionDays: 14, Channels: []string{"webhook", "syslog", "file", "splunk-hec"}},
	license.TierPro: {MaxTargets: 10, RetentionDays: 365,
		Channels: []string{"webhook", "syslog", "file", "splunk-hec", "email", "slack", "telegram"}, CustomInterval: true, ScanNow: true},
	license.TierTeam: {MaxTargets: 0, RetentionDays: 0,
		Channels:  []string{"webhook", "syslog", "file", "splunk-hec", "email", "slack", "telegram", "pagerduty", "teams"},
		MultiUser: true, CustomInterval: true, ScanNow: true},
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "report" {
		os.Exit(reportMain(os.Args[2:], os.Stdout, os.Stderr))
	}
	listen := flag.String("listen", "127.0.0.1:8423", "dashboard listen address")
	dbPath := flag.String("db", "asm.db", "SQLite database path")
	licFile := flag.String("license", "asm-license.key", "license key file")
	repCompany := flag.String("report-company", os.Getenv("ASM_REPORT_COMPANY"), "white-label reports: company name shown in place of Attack Surface Monitor (Team)")
	repLogo := flag.String("report-logo", os.Getenv("ASM_REPORT_LOGO"), "white-label reports: PNG or JPEG logo file (Team)")
	chf := registerChannelFlags(flag.CommandLine)
	aiURL := flag.String("ai-assist-url", os.Getenv("ASM_AI_ASSIST_URL"), "optional hexward-ai sidecar URL for AI-narrated explanations, e.g. http://127.0.0.1:8435 (off when empty)")
	aiKeyFile := flag.String("ai-assist-key-file", os.Getenv("ASM_AI_ASSIST_KEY_FILE"), "API key file for a dedicated AI host or your own OpenAI-compatible endpoint (Pro/Team)")
	aiLang := flag.String("ai-assist-lang", os.Getenv("ASM_AI_ASSIST_LANG"), "language of AI explanations: en (default) or id")
	aiNoThinking := flag.Bool("ai-assist-no-thinking", os.Getenv("ASM_AI_ASSIST_NO_THINKING") == "1", "disable reasoning mode (Qwen3 enterprise profiles)")
	flag.Parse()

	db, err := sql.Open("sqlite3", *dbPath)
	if err != nil {
		fatal("open database: " + err.Error())
	}
	st, err := store.NewSQLiteStore(db)
	if err != nil {
		fatal(err.Error())
	}
	verifyStore, err := store.NewSQLiteVerifyStore(db)
	if err != nil {
		fatal(err.Error())
	}
	engine := store.NewEngine(st)

	module := asm.New(verifyStore)
	scheduler := sched.New(engine, sched.Config{ScanTimeout: asm.ScanTimeout})
	// A scan that fails is said out loud: on the dashboard, in the report, and
	// here for whoever reads the service log.
	scheduler.OnError = func(e sched.ScanError) {
		if e.WorthLogging() {
			fmt.Fprintln(os.Stderr, "asm: "+e.String())
		}
	}
	if err := scheduler.Register(module); err != nil {
		fatal(err.Error())
	}

	// Restore saved domains before Start (verification state persists too).
	if saved, err := st.ListSavedTargets(module.Describe().ID); err == nil {
		for _, raw := range saved {
			if _, err := scheduler.AddTarget(module.Describe().ID, raw); err != nil {
				fmt.Fprintf(os.Stderr, "asm: skipping saved domain %q: %v\n", raw, err)
			}
		}
	}

	server := web.NewServer(module.Describe(), st, scheduler, issuerPub(), *licFile)
	server.ReportScope = hostname()
	schedFile := schedulePath(*dbPath)
	server.ReportDir = func() string {
		s, _, _ := reportkit.LoadSchedule(schedFile)
		return s.Dir
	}
	brand, brandErr := loadBranding(*repCompany, *repLogo)
	if brandErr != nil {
		fatal(brandErr.Error())
	}
	server.ReportBranding = brand
	if !brand.Empty() && !reportkit.Allowed(server.ReportOptions().Edition, reportkit.FeatureWhiteLabel) {
		// not fatal: reports still render, under the running edition's own header
		fmt.Fprintln(os.Stderr, "asm: "+reportkit.UpgradeLine(report.Slug, reportkit.FeatureWhiteLabel))
	}
	server.ExportMeta = hfs.Meta{Product: module.Describe().ID, Version: module.Describe().Version, Host: hostname()}
	server.ExportEvidence = chf.evidenceMode()

	aiAssist, aiErr := web.NewAIAssist(web.AIConfig{URL: *aiURL, KeyFile: *aiKeyFile, Language: *aiLang, NoThinking: *aiNoThinking})
	if aiErr != nil {
		fmt.Fprintln(os.Stderr, "asm: "+aiErr.Error())
		os.Exit(2)
	}
	server.AI = aiAssist
	if aiAssist != nil {
		fmt.Fprintf(os.Stderr, "asm: AI Assist on — explanations from %s (language %s)\n", aiAssist.Endpoint, aiAssist.Language)
	}
	server.Targets = st
	server.TierLimits = asmTierLimits
	server.Verify = verifyStore

	channels, chErr := chf.build(hfs.Meta{Product: module.Describe().ID, Version: module.Describe().Version, Host: hostname()})
	if chErr != nil {
		fmt.Fprintln(os.Stderr, "asm: "+chErr.Error())
		os.Exit(2)
	}
	if len(channels) > 0 {
		disp := notify.NewDispatcher(notify.Config{}, channels...)
		notify.BindScheduler(scheduler, disp)
		defer disp.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := scheduler.Start(ctx); err != nil {
		fatal(err.Error())
	}
	go reportLoop(ctx, server, schedFile, time.Minute)

	httpSrv := &http.Server{Addr: *listen, Handler: server.Handler()}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		httpSrv.Shutdown(sc)
		scheduler.Stop()
	}()

	fmt.Printf("Attack Surface Monitor %s — %s edition\n", module.Describe().Version, server.Activation().Tier)
	fmt.Printf("Dashboard: http://%s\n", *listen)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fatal(err.Error())
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "asm: "+msg)
	os.Exit(1)
}
