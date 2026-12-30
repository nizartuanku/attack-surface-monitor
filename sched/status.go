package sched

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/core"
	"github.com/nizartuanku/attack-surface-monitor/store"
)

// A scan that fails must never look like a scan that found nothing. This file
// keeps, for every target, what happened the last time it was scanned, retries
// failures on their own backoff clock, and hands the answer to the dashboard
// and the reports.

// State is the scan state of one target.
type State string

const (
	StateOK      State = "ok"      // the last scan completed
	StateFailed  State = "failed"  // the last scan did not complete; findings, if any, are from an earlier one
	StatePending State = "pending" // no scan has finished yet
)

// TargetStatus is one registered target and the outcome of its last scan.
type TargetStatus struct {
	Target core.Target
	State  State
	Scan   store.ScanStatus
}

// maxErrorLen bounds the stored reason; it is shown in a table row.
const maxErrorLen = 300

func statusKey(module, canonical string) string { return module + "\x00" + canonical }

// TargetStatuses returns every registered target of a module with its scan
// state, ordered by name.
func (s *Scheduler) TargetStatuses(moduleID string) []TargetStatus {
	targets := s.ListTargets(moduleID)
	sort.Slice(targets, func(i, j int) bool { return targets[i].Canonical < targets[j].Canonical })
	s.statMu.Lock()
	defer s.statMu.Unlock()
	out := make([]TargetStatus, 0, len(targets))
	for _, t := range targets {
		ts := TargetStatus{Target: t, State: StatePending}
		if st, ok := s.status[statusKey(moduleID, t.Canonical)]; ok {
			ts.Scan = st
			ts.State = StateOK
			if st.Failed() {
				ts.State = StateFailed
			}
		}
		out = append(out, ts)
	}
	return out
}

// loadStatuses seeds the outcomes stored by an earlier run, so a restart does
// not forget when a target was last scanned. The retry clock starts afresh:
// the first sweep tries every target at once.
func (s *Scheduler) loadStatuses(moduleID string) {
	st, ok := s.engine.StatusStore()
	if !ok {
		return
	}
	saved, err := st.ListScanStatus(moduleID)
	if err != nil {
		return
	}
	s.statMu.Lock()
	defer s.statMu.Unlock()
	for _, rec := range saved {
		rec.Failures, rec.NextTry = 0, time.Time{}
		s.status[statusKey(moduleID, rec.Target)] = rec
	}
}

// record stores the outcome of one scan attempt. A scan cut short because the
// caller or the process is stopping says nothing about the target and is not
// recorded.
func (s *Scheduler) record(ctx context.Context, reg registration, t core.Target, scanErr error) {
	if scanErr != nil && (ctx.Err() != nil || errors.Is(scanErr, context.Canceled)) {
		return
	}
	id := reg.info.ID
	k := statusKey(id, t.Canonical)

	s.statMu.Lock()
	if !s.hasTarget(id, t.Canonical) {
		s.statMu.Unlock()
		return // removed while this scan ran
	}
	rec := s.status[k]
	rec.Module, rec.Target = id, t.Canonical
	rec.LastAttempt = time.Now()
	var backoff time.Duration
	if scanErr == nil {
		rec.LastSuccess = rec.LastAttempt
		rec.LastError, rec.Failures, rec.NextTry = "", 0, time.Time{}
	} else {
		rec.Failures++
		rec.LastError = s.describe(scanErr)
		backoff = s.backoffFor(rec.Failures)
		rec.NextTry = rec.LastAttempt.Add(backoff)
	}
	s.status[k] = rec
	if st, ok := s.engine.StatusStore(); ok {
		_ = st.SaveScanStatus(rec) // the in-memory copy still answers the dashboard
	}
	s.statMu.Unlock()

	if scanErr == nil {
		return
	}
	if s.OnError != nil {
		s.OnError(ScanError{Module: id, Target: t, Err: scanErr, Attempt: rec.Failures, NextTry: backoff})
	}
	s.retryLater(reg, t, rec.NextTry, backoff)
}

// retryLater scans a failed target again after its backoff instead of leaving
// it until the next sweep, which may be a day away.
func (s *Scheduler) retryLater(reg registration, t core.Target, due time.Time, wait time.Duration) {
	s.mu.Lock()
	ctx, started := s.ctx, s.started
	if !started || ctx == nil || ctx.Err() != nil {
		s.mu.Unlock()
		return // one-off run (demo, report): nothing keeps running to retry in
	}
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		s.statMu.Lock()
		cur, ok := s.status[statusKey(reg.info.ID, t.Canonical)]
		s.statMu.Unlock()
		if !ok || !cur.NextTry.Equal(due) {
			return // removed, or scanned since by a sweep or "scan now"
		}
		s.scanOne(ctx, reg, t)
	}()
}

// backingOff reports whether a failed target is waiting for its own retry, so
// a sweep leaves it alone.
func (s *Scheduler) backingOff(moduleID, canonical string) bool {
	s.statMu.Lock()
	defer s.statMu.Unlock()
	return time.Now().Before(s.status[statusKey(moduleID, canonical)].NextTry)
}

func (s *Scheduler) dropStatus(moduleID, canonical string) {
	s.statMu.Lock()
	defer s.statMu.Unlock()
	delete(s.status, statusKey(moduleID, canonical))
	if st, ok := s.engine.StatusStore(); ok {
		_ = st.DeleteScanStatus(moduleID, canonical)
	}
}

func (s *Scheduler) hasTarget(moduleID, canonical string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.modules[moduleID].targets[canonical]
	return ok
}

// describe turns a scan error into the one line a person reads.
func (s *Scheduler) describe(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("no answer within %s", s.cfg.ScanTimeout)
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if msg == "" {
		msg = "scan failed"
	}
	if r := []rune(msg); len(r) > maxErrorLen {
		msg = string(r[:maxErrorLen]) + "…"
	}
	return msg
}

// WorthLogging thins the log of a target that stays down: attempts 1, 2, 4, 8
// and so on, instead of one line every retry for as long as it is down.
func (e ScanError) WorthLogging() bool {
	return e.Attempt > 0 && bits.OnesCount(uint(e.Attempt)) == 1
}

// String is the log line of a failed scan.
func (e ScanError) String() string {
	return fmt.Sprintf("not scanned: %s: %v (attempt %d, next try in %s)",
		e.Target.Canonical, e.Err, e.Attempt, e.NextTry.Round(time.Second))
}
