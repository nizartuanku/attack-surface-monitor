package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/core"
	"github.com/nizartuanku/attack-surface-monitor/sched"
	"github.com/nizartuanku/attack-surface-monitor/store"
)

type deadCollector struct{ info core.ModuleInfo }

func (d deadCollector) Describe() core.ModuleInfo { return d.info }
func (d deadCollector) ValidateTarget(raw string) (core.Target, error) {
	return core.Target{Raw: raw, Canonical: raw}, nil
}
func (d deadCollector) Collect(context.Context, core.Target) ([]core.Finding, error) {
	return nil, errors.New("lookup nowhere.invalid: no such host")
}
func (d deadCollector) Diff(a, b []core.Finding) []core.Change { return nil }

// The API must let a reader tell "scanned, nothing found" from "not scanned".
func TestTargets_FailedScanIsVisible(t *testing.T) {
	mod := core.ModuleInfo{ID: "m", Name: "M", DefaultInterval: time.Hour}
	ms := store.NewMemStore()
	sc := sched.New(store.NewEngine(ms), sched.Config{})
	if err := sc.Register(deadCollector{mod}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(mod, ms, sc, nil, filepath.Join(t.TempDir(), "k"))
	if _, err := sc.AddTarget("m", "nowhere.invalid"); err != nil {
		t.Fatal(err)
	}
	get := func(path string, out any) {
		t.Helper()
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatalf("%s: %v: %s", path, err, w.Body)
		}
	}
	var list []map[string]any
	get("/api/targets", &list)
	if len(list) != 1 || list[0]["scan"] != "pending" || list[0]["Canonical"] != "nowhere.invalid" {
		t.Fatalf("before the first scan: %v", list)
	}
	_ = sc.ScanNow(context.Background(), "m")
	get("/api/targets", &list)
	if list[0]["scan"] != "failed" || list[0]["scan_error"] != "lookup nowhere.invalid: no such host" || list[0]["last_success"] != nil {
		t.Fatalf("after a failed scan: %v", list)
	}
	var sum map[string]any
	get("/api/summary", &sum)
	if sum["not_scanned"] != float64(1) || sum["open_total"] != float64(0) {
		t.Fatalf("summary: %v", sum)
	}
}
