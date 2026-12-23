// Code synced from hexward-report-kit 0.1.1. Do not edit here; change the kit and run sync.sh.

package reportkit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Schedule is a recurring report written to a folder. Products that have no
// scheduler of their own persist one of these next to their data and call Due
// from a once-a-minute loop.
type Schedule struct {
	Every   string    `json:"every"`  // daily | weekly | monthly
	Hour    int       `json:"hour"`   // local hour, 0–23
	Format  string    `json:"format"` // html | pdf
	Dir     string    `json:"dir"`    // folder the reports are written to
	LastRun time.Time `json:"last_run,omitempty"`
	LastErr string    `json:"last_error,omitempty"`
}

// Normalize validates a schedule and fills the defaults.
func (s *Schedule) Normalize() error {
	s.Every = strings.ToLower(strings.TrimSpace(s.Every))
	switch s.Every {
	case "daily", "weekly", "monthly":
	default:
		return fmt.Errorf("schedule: -every must be daily, weekly or monthly")
	}
	if s.Hour < 0 || s.Hour > 23 {
		return fmt.Errorf("schedule: -hour must be 0 to 23")
	}
	s.Format = strings.ToLower(strings.TrimSpace(s.Format))
	switch s.Format {
	case "":
		s.Format = "pdf"
	case "html", "pdf":
	default:
		return fmt.Errorf("schedule: -format must be html or pdf")
	}
	if strings.TrimSpace(s.Dir) == "" {
		return fmt.Errorf("schedule: -out needs a folder")
	}
	return nil
}

// Due reports whether the schedule should fire now (local time). Weekly runs
// on Monday, monthly on the 1st. It fires once in the scheduled hour, so a
// process that was down at minute zero still catches up within that hour.
func (s Schedule) Due(now time.Time) bool {
	if now.Hour() != s.Hour {
		return false
	}
	if !s.LastRun.IsZero() && now.Sub(s.LastRun) < 23*time.Hour {
		return false
	}
	switch s.Every {
	case "daily":
		return true
	case "weekly":
		return now.Weekday() == time.Monday
	case "monthly":
		return now.Day() == 1
	}
	return false
}

// LoadSchedule reads a schedule file. ok is false when there is none.
func LoadSchedule(path string) (s Schedule, ok bool, err error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, false, fmt.Errorf("schedule file %s: %w", path, err)
	}
	return s, true, nil
}

// SaveSchedule writes a schedule file atomically.
func SaveSchedule(path string, s Schedule) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RunStore keeps rendered reports and their snapshots in one folder:
//
//	<base>-<UTC timestamp>.<html|pdf>   the report
//	<base>-<UTC timestamp>.json         the snapshot, for comparison reports
type RunStore struct {
	Dir  string
	Keep int // runs kept per base name; 0 means 12
}

const runStamp = "20060102T150405Z"

// Write renders and stores one run and returns the report's file path.
func (rs RunStore) Write(base string, now time.Time, d Data, o Options, format string) (string, error) {
	body, ext, _, err := Render(d, o, format)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(rs.Dir, 0o700); err != nil {
		return "", err
	}
	stem := filepath.Join(rs.Dir, base+"-"+now.UTC().Format(runStamp))
	if err := os.WriteFile(stem+"."+ext, body, 0o600); err != nil {
		return "", err
	}
	snap, err := Snapshot(d)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(stem+".json", snap, 0o600); err != nil {
		return "", err
	}
	rs.prune(base)
	return stem + "." + ext, nil
}

// Snapshots lists the stored snapshot files for base, oldest first.
func (rs RunStore) Snapshots(base string) []string {
	names, _ := filepath.Glob(filepath.Join(rs.Dir, base+"-*.json"))
	var out []string
	for _, n := range names {
		ts := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(n), base+"-"), ".json")
		if _, err := time.Parse(runStamp, ts); err == nil {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// LastTwo loads the two most recent snapshots for base. ok is false when
// fewer than two runs are stored.
func (rs RunStore) LastTwo(base string) (prev, cur Data, ok bool, err error) {
	s := rs.Snapshots(base)
	if len(s) < 2 {
		return prev, cur, false, nil
	}
	load := func(p string) (Data, error) {
		b, err := os.ReadFile(p)
		if err != nil {
			return Data{}, err
		}
		return ParseSnapshot(b)
	}
	if prev, err = load(s[len(s)-2]); err != nil {
		return prev, cur, false, err
	}
	if cur, err = load(s[len(s)-1]); err != nil {
		return prev, cur, false, err
	}
	return prev, cur, true, nil
}

// Latest loads the most recent snapshot for base.
func (rs RunStore) Latest(base string) (Data, bool, error) {
	s := rs.Snapshots(base)
	if len(s) == 0 {
		return Data{}, false, nil
	}
	b, err := os.ReadFile(s[len(s)-1])
	if err != nil {
		return Data{}, false, err
	}
	d, err := ParseSnapshot(b)
	return d, err == nil, err
}

func (rs RunStore) prune(base string) {
	keep := rs.Keep
	if keep <= 0 {
		keep = 12
	}
	s := rs.Snapshots(base)
	for len(s) > keep {
		stem := strings.TrimSuffix(s[0], ".json")
		for _, ext := range []string{".json", ".html", ".pdf"} {
			os.Remove(stem + ext)
		}
		s = s[1:]
	}
}
