package web

import (
	"net/http"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/internal/reportkit"
	"github.com/nizartuanku/attack-surface-monitor/report"
	"github.com/nizartuanku/attack-surface-monitor/sched"
	"github.com/nizartuanku/attack-surface-monitor/store"
)

// ReportData builds the certificate report from the current findings and
// targets. The scheduler in cmd/asm uses the same function, so the
// report on the dashboard and the scheduled one cannot drift apart.
func (s *Server) ReportData(now time.Time) (reportkit.Data, error) {
	recs, err := s.Store.ListAll(s.Module.ID)
	if err != nil {
		return reportkit.Data{}, err
	}
	var targets []string
	var scans []store.ScanStatus
	for _, t := range s.Scheduler.TargetStatuses(s.Module.ID) {
		targets = append(targets, t.Target.Canonical)
		if t.State != sched.StatePending {
			scans = append(scans, t.Scan)
		}
	}
	name := s.Module.Name
	if name == "" {
		name = "Attack Surface Monitor"
	}
	return report.WithScans(report.Build(name, s.ReportScope, recs, targets, now), targets, scans), nil
}

// ReportOptions is how reports render under the licence in force right now.
func (s *Server) ReportOptions() reportkit.Options {
	return report.Options(s.Activation().Tier, s.ReportBranding)
}

// handleReport serves GET /api/report?format=html|pdf. Every edition can
// export; the Free edition's export carries the watermark.
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	d, err := s.ReportData(time.Now())
	if err != nil {
		httpError(w, http.StatusInternalServerError, "store error")
		return
	}
	s.writeReport(w, r, d, "asm-report")
}

// handleReportCompare serves GET /api/report/compare?format=html|pdf: what
// changed between the two most recent stored runs. Pro and Team.
func (s *Server) handleReportCompare(w http.ResponseWriter, r *http.Request) {
	if !reportkit.Allowed(s.ReportOptions().Edition, reportkit.FeatureCompare) {
		httpError(w, http.StatusPaymentRequired, reportkit.UpgradeLine(report.Slug, reportkit.FeatureCompare))
		return
	}
	dir := ""
	if s.ReportDir != nil {
		dir = s.ReportDir()
	}
	const need = "a comparison needs two stored runs: schedule a report with `asm report schedule`, or run `asm report export` twice"
	if dir == "" {
		httpError(w, http.StatusConflict, need)
		return
	}
	prev, cur, ok, err := reportkit.RunStore{Dir: dir}.LastTwo(report.Base)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		httpError(w, http.StatusConflict, need)
		return
	}
	s.writeReport(w, r, reportkit.Compare(prev, cur), "asm-comparison")
}

func (s *Server) writeReport(w http.ResponseWriter, r *http.Request, d reportkit.Data, name string) {
	body, ext, mime, err := reportkit.Render(d, s.ReportOptions(), r.URL.Query().Get("format"))
	if err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", mime)
	if ext == "pdf" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.pdf"`)
	}
	w.Write(body)
}
