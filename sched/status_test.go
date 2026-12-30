package sched

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/core"
	"github.com/nizartuanku/attack-surface-monitor/store"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func stateOf(s *Scheduler) TargetStatus {
	if l := s.TargetStatuses("fake"); len(l) == 1 {
		return l[0]
	}
	return TargetStatus{}
}

// The first scan of a freshly added target used to fail without a trace: the
// error was dropped and the target showed zero findings, like a clean one.
func TestStatus_AddedTargetThatFailsSaysSo(t *testing.T) {
	fc := &fakeCollector{info: core.ModuleInfo{ID: "fake", DefaultInterval: time.Hour},
		fail: func(int) error { return errors.New("dial tcp 192.0.2.1:443: connection refused") }}
	s, _ := newSched(fc, Config{RetryBase: time.Hour, RetryMax: time.Hour})
	var told atomic.Int32
	s.OnError = func(e ScanError) { told.Add(1) }
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if _, err := s.AddTarget("fake", "down.example"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "failed state", func() bool { return stateOf(s).State == StateFailed })
	st := stateOf(s)
	if st.Scan.LastError != "dial tcp 192.0.2.1:443: connection refused" || !st.Scan.LastSuccess.IsZero() || st.Scan.Failures < 1 {
		t.Fatalf("status = %+v", st.Scan)
	}
	waitFor(t, "OnError", func() bool { return told.Load() >= 1 })
}

// A failed scan is retried on its own backoff, not at the next sweep (here an
// hour away), and a success clears the failure.
func TestStatus_FailureRetriesWithoutWaitingForTheSweep(t *testing.T) {
	fc := &fakeCollector{info: core.ModuleInfo{ID: "fake", DefaultInterval: time.Hour},
		fail: func(call int) error {
			if call < 3 {
				return errors.New("no route to host")
			}
			return nil
		}}
	s, _ := newSched(fc, Config{RetryBase: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond})
	if _, err := s.AddTarget("fake", "flaky.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	waitFor(t, "recovery", func() bool { return stateOf(s).State == StateOK })
	if st := stateOf(s).Scan; st.LastError != "" || st.Failures != 0 || !st.NextTry.IsZero() || st.LastSuccess.IsZero() {
		t.Fatalf("a success must clear the failure: %+v", st)
	}
	time.Sleep(60 * time.Millisecond)
	if n := atomic.LoadInt32(&fc.calls); n != 3 {
		t.Fatalf("scanned %d times, want 3: no retry may outlive a success", n)
	}
}

func TestStatus_RemovedTargetIsNotRetried(t *testing.T) {
	fc := &fakeCollector{info: core.ModuleInfo{ID: "fake", DefaultInterval: time.Hour},
		fail: func(int) error { return errors.New("down") }}
	s, ms := newSched(fc, Config{RetryBase: 40 * time.Millisecond, RetryMax: 40 * time.Millisecond})
	if _, err := s.AddTarget("fake", "gone.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	waitFor(t, "first failure", func() bool { return stateOf(s).State == StateFailed })
	s.RemoveTarget("fake", "gone.example")
	n := atomic.LoadInt32(&fc.calls)
	time.Sleep(120 * time.Millisecond)
	if got := atomic.LoadInt32(&fc.calls); got != n {
		t.Fatalf("a removed target was scanned again (%d → %d)", n, got)
	}
	if left, _ := ms.ListScanStatus("fake"); len(left) != 0 {
		t.Fatalf("status of a removed target must go with it: %+v", left)
	}
}

// Findings from an earlier scan stay, so the age of that scan must survive a
// restart too.
func TestStatus_SurvivesARestart(t *testing.T) {
	ms := store.NewMemStore()
	okAt := time.Now().Add(-48 * time.Hour)
	if err := ms.SaveScanStatus(store.ScanStatus{Module: "fake", Target: "a.example", LastAttempt: okAt, LastSuccess: okAt}); err != nil {
		t.Fatal(err)
	}
	fc := &fakeCollector{info: core.ModuleInfo{ID: "fake", DefaultInterval: time.Hour},
		fail: func(int) error { return errors.New("timeout") }}
	s := New(store.NewEngine(ms), Config{RetryBase: time.Hour, RetryMax: time.Hour})
	if err := s.Register(fc); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTarget("fake", "a.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	waitFor(t, "failed state", func() bool { return stateOf(s).State == StateFailed })
	if got := stateOf(s).Scan.LastSuccess; !got.Equal(okAt) {
		t.Fatalf("last success = %v, want %v", got, okAt)
	}
}

// Stopping the program is not a verdict on the target.
func TestStatus_StoppingIsNotAFailure(t *testing.T) {
	fc := &fakeCollector{info: core.ModuleInfo{ID: "fake", DefaultInterval: time.Hour}, block: time.Minute}
	s, ms := newSched(fc, Config{})
	if _, err := s.AddTarget("fake", "slow.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "scan in flight", func() bool { return atomic.LoadInt32(&fc.calls) == 1 })
	if st := stateOf(s).State; st != StatePending {
		t.Fatalf("state while the first scan runs = %q, want pending", st)
	}
	s.Stop()
	if left, _ := ms.ListScanStatus("fake"); len(left) != 0 {
		t.Fatalf("a scan cut short by Stop was recorded: %+v", left)
	}
}

func TestStatus_TimeoutReadsAsOne(t *testing.T) {
	fc := &fakeCollector{info: core.ModuleInfo{ID: "fake", DefaultInterval: time.Hour}, block: time.Minute}
	s, _ := newSched(fc, Config{ScanTimeout: 30 * time.Millisecond, RetryBase: time.Hour, RetryMax: time.Hour})
	if _, err := s.AddTarget("fake", "slow.example"); err != nil {
		t.Fatal(err)
	}
	_ = s.ScanNow(context.Background(), "fake")
	if got := stateOf(s).Scan.LastError; got != "no answer within 30ms" {
		t.Fatalf("reason = %q", got)
	}
}

func TestScanError_LogThinning(t *testing.T) {
	var logged []int
	for n := 1; n <= 20; n++ {
		if (ScanError{Attempt: n}).WorthLogging() {
			logged = append(logged, n)
		}
	}
	if len(logged) != 5 || logged[4] != 16 {
		t.Fatalf("logged attempts %v, want 1 2 4 8 16", logged)
	}
}
