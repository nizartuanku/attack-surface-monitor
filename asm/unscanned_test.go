package asm

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nizartuanku/attack-surface-monitor/core"
	"github.com/nizartuanku/attack-surface-monitor/verify"
)

// blockingProber never gets an answer from one host, like a firewall that drops
// packets, and finds PostgreSQL open on every other.
type blockingProber struct{ stuck string }

func (p blockingProber) Probe(ctx context.Context, host string) ([]Exposure, error) {
	if host == p.stuck {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e, _ := classifyPort(host, 5432)
	return []Exposure{e}, nil
}

func verifiedWith(t *testing.T, d Discoverer, p Prober) *ASM {
	t.Helper()
	st := verify.NewMemStore()
	ch, err := verify.NewChallenge("example.com", clk)
	if err != nil {
		t.Fatal(err)
	}
	ch.State = verify.StateVerified
	if err := st.Put(moduleID, ch); err != nil {
		t.Fatal(err)
	}
	return newASM(t, st, d, p, verify.Verifier{})
}

// Up to 0.2.0 the hosts after a slow one were skipped without a word. Their
// exposures were missing from the result, and two such scans closed the
// findings as if the ports had been shut.
func TestCollect_RunningOutOfTimeIsAFailedScan(t *testing.T) {
	a := verifiedWith(t, fakeDiscoverer{[]string{"a-filtered.example.com", "db.example.com"}}, blockingProber{"a-filtered.example.com"})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	found, err := a.Collect(ctx, core.Target{Canonical: "example.com"})
	if !errors.Is(err, context.DeadlineExceeded) || found != nil {
		t.Fatalf("got %d findings, err %v; a partial result must be an error", len(found), err)
	}
}

func TestDiscover_NoSourceAnsweredIsAFailedScan(t *testing.T) {
	d := &ctDNSDiscoverer{ctBudget: 10,
		httpGet: func(context.Context, string) (string, error) { return "", errors.New("crt.sh down") },
		resolve: func(context.Context, string) bool { return false }}
	if a, err := d.Discover(context.Background(), "example.com"); err == nil {
		t.Fatalf("nothing answered, yet discovery returned %+v", a)
	}
}

// A crt.sh outage must neither pass unmentioned nor shrink a known inventory.
func TestDiscover_CTOutageKeepsTheKnownNames(t *testing.T) {
	down := false
	d := &ctDNSDiscoverer{ctBudget: 10,
		httpGet: func(context.Context, string) (string, error) {
			if down {
				return "", errors.New("502 Bad Gateway")
			}
			return `[{"name_value":"api.example.com"}]`, nil
		},
		resolve: func(context.Context, string) bool { return true }}
	if _, err := d.Discover(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	down = true
	got, err := d.Discover(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hostnames) != 2 || got.CTError == "" {
		t.Fatalf("during the outage: %+v", got)
	}

	a := verifiedWith(t, d, fakeProber{})
	found, err := a.Collect(context.Background(), core.Target{Canonical: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := checks(found)["asm.coverage-ct"]
	if !ok || !strings.Contains(f.Evidence["reason"].(string), "502") {
		t.Fatalf("the outage is not mentioned: %+v", found)
	}
}
