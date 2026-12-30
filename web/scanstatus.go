package web

import (
	"net/http"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/sched"
)

// targetJSON is one row of GET /api/targets. Raw and Canonical keep the names
// earlier releases used; the scan fields say whether the target was looked at.
type targetJSON struct {
	Raw         string
	Canonical   string
	Scan        string     `json:"scan"`                   // ok | failed | pending
	ScanError   string     `json:"scan_error,omitempty"`   // why the last scan failed
	LastAttempt *time.Time `json:"last_attempt,omitempty"` //
	LastSuccess *time.Time `json:"last_success,omitempty"` // absent = never scanned
	NextTry     *time.Time `json:"next_try,omitempty"`     // when a failed scan is retried
	Failures    int        `json:"failures,omitempty"`     // consecutive
}

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	list := s.Scheduler.TargetStatuses(s.Module.ID)
	out := make([]targetJSON, 0, len(list))
	for _, t := range list {
		out = append(out, targetJSON{
			Raw: t.Target.Raw, Canonical: t.Target.Canonical,
			Scan: string(t.State), ScanError: t.Scan.LastError, Failures: t.Scan.Failures,
			LastAttempt: timeOrNil(t.Scan.LastAttempt), LastSuccess: timeOrNil(t.Scan.LastSuccess), NextTry: timeOrNil(t.Scan.NextTry),
		})
	}
	writeJSON(w, out)
}

// scanCounts returns how many targets failed their last scan and how many have
// not finished a first one. The summary carries both, so a zero in the finding
// counts can be read for what it is.
func (s *Server) scanCounts() (failed, pending int) {
	for _, t := range s.Scheduler.TargetStatuses(s.Module.ID) {
		switch t.State {
		case sched.StateFailed:
			failed++
		case sched.StatePending:
			pending++
		}
	}
	return failed, pending
}

func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
