package store

import (
	"database/sql"
	"sort"
	"time"
)

// ScanStatus is what happened the last time a target was scanned. Findings say
// what is wrong with a target; this says whether anybody looked. Without it, a
// target that cannot be scanned shows zero findings, exactly like a clean one.
type ScanStatus struct {
	Module      string
	Target      string // canonical
	LastAttempt time.Time
	LastSuccess time.Time // zero = no scan of this target has ever succeeded
	LastError   string    // "" = the last attempt succeeded
	Failures    int       // consecutive failed attempts
	NextTry     time.Time // when a failed scan is retried; zero when not failing
}

// Failed reports whether the last attempt failed.
func (s ScanStatus) Failed() bool { return s.LastError != "" }

// ScanStatusStore persists scan outcomes, so a report written from the
// database alone, or a restart, still knows which targets were not scanned.
type ScanStatusStore interface {
	SaveScanStatus(ScanStatus) error
	DeleteScanStatus(module, target string) error
	ListScanStatus(module string) ([]ScanStatus, error)
}

// StatusStore returns the engine's store as a ScanStatusStore, if it is one.
func (e *Engine) StatusStore() (ScanStatusStore, bool) {
	s, ok := e.store.(ScanStatusStore)
	return s, ok
}

// --- in-memory ----------------------------------------------------------------

func (m *MemStore) SaveScanStatus(st ScanStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.scans == nil {
		m.scans = make(map[string]ScanStatus)
	}
	m.scans[key(st.Module, st.Target)] = st
	return nil
}

func (m *MemStore) DeleteScanStatus(module, target string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.scans, key(module, target))
	return nil
}

func (m *MemStore) ListScanStatus(module string) ([]ScanStatus, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []ScanStatus
	for _, st := range m.scans {
		if st.Module == module {
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out, nil
}

// --- SQLite -------------------------------------------------------------------

// scanStatusSchema is additive: an older release opening the same database
// ignores the table.
const scanStatusSchema = `
CREATE TABLE IF NOT EXISTS scan_status (
    module       TEXT NOT NULL,
    target       TEXT NOT NULL,
    last_attempt TIMESTAMP NOT NULL,
    last_success TIMESTAMP,
    last_error   TEXT NOT NULL DEFAULT '',
    failures     INTEGER NOT NULL DEFAULT 0,
    next_try     TIMESTAMP,
    PRIMARY KEY (module, target)
);
`

func (s *SQLiteStore) SaveScanStatus(st ScanStatus) error {
	_, err := s.db.Exec(`
INSERT INTO scan_status (module, target, last_attempt, last_success, last_error, failures, next_try)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(module, target) DO UPDATE SET
    last_attempt = excluded.last_attempt,
    last_success = excluded.last_success,
    last_error   = excluded.last_error,
    failures     = excluded.failures,
    next_try     = excluded.next_try`,
		st.Module, st.Target, st.LastAttempt.UTC(), nullTime(st.LastSuccess),
		st.LastError, st.Failures, nullTime(st.NextTry))
	return err
}

func (s *SQLiteStore) DeleteScanStatus(module, target string) error {
	_, err := s.db.Exec(`DELETE FROM scan_status WHERE module = ? AND target = ?`, module, target)
	return err
}

func (s *SQLiteStore) ListScanStatus(module string) ([]ScanStatus, error) {
	rows, err := s.db.Query(`
SELECT module, target, last_attempt, last_success, last_error, failures, next_try
FROM scan_status WHERE module = ? ORDER BY target`, module)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanStatus
	for rows.Next() {
		var (
			st        ScanStatus
			okAt, try sql.NullTime
		)
		if err := rows.Scan(&st.Module, &st.Target, &st.LastAttempt, &okAt, &st.LastError, &st.Failures, &try); err != nil {
			return nil, err
		}
		if okAt.Valid {
			st.LastSuccess = okAt.Time
		}
		if try.Valid {
			st.NextTry = try.Time
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}
