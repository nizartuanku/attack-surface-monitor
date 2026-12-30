package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func TestSQLite_ScanStatusRoundTrip(t *testing.T) {
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	in := ScanStatus{Module: "m", Target: "a:443", LastAttempt: now, LastError: "refused", Failures: 2, NextTry: now.Add(time.Minute)}
	if err := st.SaveScanStatus(in); err != nil {
		t.Fatal(err)
	}
	got, err := st.ListScanStatus("m")
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if g := got[0]; !g.Failed() || !g.LastSuccess.IsZero() || !g.NextTry.Equal(in.NextTry) || g.Failures != 2 {
		t.Fatalf("round trip lost something: %+v", g)
	}
	in.LastError, in.Failures, in.NextTry, in.LastSuccess = "", 0, time.Time{}, now
	if err := st.SaveScanStatus(in); err != nil {
		t.Fatal(err)
	}
	got, _ = st.ListScanStatus("m")
	if len(got) != 1 || got[0].Failed() || !got[0].LastSuccess.Equal(now) || !got[0].NextTry.IsZero() {
		t.Fatalf("update: %+v", got)
	}
	if err := st.DeleteScanStatus("m", "a:443"); err != nil {
		t.Fatal(err)
	}
	if got, _ = st.ListScanStatus("m"); len(got) != 0 {
		t.Fatalf("delete left %+v", got)
	}
}
