package asm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Discoverer finds the hostnames belonging to a root domain. Real
// implementation uses passive sources (Certificate Transparency + DNS); tests
// inject a fake. Passive-only by default keeps discovery safe and quiet — it
// touches public records, not the target's infrastructure.
type Discoverer interface {
	Discover(ctx context.Context, rootDomain string) (Assets, error)
}

// Assets is the discovered inventory for a root domain.
type Assets struct {
	// Hostnames includes the root and every discovered subdomain that currently
	// resolves. Sorted, de-duplicated.
	Hostnames []string
	// Sources notes which discovery methods actually contributed, so the UI can
	// be honest about coverage (e.g. "CT unavailable, DNS only").
	Sources []string
	// Wildcards are wildcard names seen in Certificate Transparency for this
	// domain (e.g. "*.example.com"), kept untrimmed. A wildcard certificate is
	// logged as the wildcard, never as the hostnames it protects, so every
	// subdomain served by it is invisible to CT-based discovery. Recording them
	// lets the report state that limit instead of presenting a short inventory
	// as if it were the whole attack surface.
	Wildcards []string
	// CTError says why Certificate Transparency could not be read; "" when it
	// was. Subdomains issued since the last good answer are then missing.
	CTError string
}

// ctDNSDiscoverer is the production Discoverer: Certificate Transparency (via
// crt.sh) for candidate names, then DNS resolution to keep only live ones.
type ctDNSDiscoverer struct {
	httpGet  func(ctx context.Context, url string) (string, error)
	resolve  func(ctx context.Context, host string) bool // does it resolve?
	ctBudget int                                         // max candidate names to resolve

	// known keeps the last good Certificate Transparency answer per domain.
	// crt.sh is often unavailable; without this, an outage would shrink the
	// inventory to the root and close the findings of every other host.
	mu    sync.Mutex
	known map[string]ctAnswer
}

type ctAnswer struct{ names, wildcards []string }

func (d *ctDNSDiscoverer) remember(root string, a ctAnswer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.known == nil {
		d.known = map[string]ctAnswer{}
	}
	d.known[root] = a
}

func (d *ctDNSDiscoverer) recall(root string) ctAnswer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.known[root]
}

func newDiscoverer() *ctDNSDiscoverer {
	return &ctDNSDiscoverer{
		httpGet:  httpGet,
		resolve:  resolves,
		ctBudget: 500,
	}
}

func (d *ctDNSDiscoverer) Discover(ctx context.Context, root string) (Assets, error) {
	root = strings.ToLower(strings.TrimSuffix(root, "."))
	candidates := map[string]struct{}{root: {}}
	var sources []string

	// Certificate Transparency: names that ever had a cert issued.
	names, wildcards, ctErr := d.ctNames(ctx, root)
	if ctErr == nil {
		d.remember(root, ctAnswer{names, wildcards})
		if len(names) > 0 {
			sources = append(sources, "certificate-transparency")
		}
	} else if last := d.recall(root); len(last.names) > 0 {
		names, wildcards = last.names, last.wildcards
		sources = append(sources, "earlier-scan")
	}
	for _, n := range names {
		candidates[n] = struct{}{}
	}

	// Keep only names that currently resolve (live assets), within budget.
	live := map[string]struct{}{}
	budget := d.ctBudget
	for name := range candidates {
		if budget <= 0 {
			break
		}
		budget--
		if d.resolve(ctx, name) {
			live[name] = struct{}{}
		}
	}
	if err := ctx.Err(); err != nil {
		return Assets{}, err // names left unresolved are unknown, not gone
	}
	if len(live) == 0 && ctErr != nil {
		return Assets{}, fmt.Errorf("no discovery source answered: %s does not resolve, and Certificate Transparency: %w", root, ctErr)
	}
	if len(live) > 0 {
		sources = appendUnique(sources, "dns")
	}
	// The root is always included even if DNS was flaky, so a scan never returns
	// an empty inventory for a domain the user verified.
	live[root] = struct{}{}

	out := make([]string, 0, len(live))
	for n := range live {
		out = append(out, n)
	}
	sort.Strings(out)
	sort.Strings(wildcards)
	assets := Assets{Hostnames: out, Sources: sources, Wildcards: wildcards}
	if ctErr != nil {
		assets.CTError = ctErr.Error()
	}
	return assets, nil
}

// ctNames queries crt.sh for subject/SAN names of certs issued for the domain.
// It returns the concrete names and, separately, the wildcard names it saw. The
// wildcards are reported rather than silently folded into the base name,
// because each one marks a set of hostnames that CT cannot reveal.
func (d *ctDNSDiscoverer) ctNames(ctx context.Context, root string) (names, wildcards []string, err error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", root)
	body, err := d.httpGet(ctx, url)
	if err != nil {
		return nil, nil, err
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		return nil, nil, err
	}
	seen := map[string]struct{}{}
	seenWild := map[string]struct{}{}
	for _, r := range rows {
		for _, n := range strings.Split(r.NameValue, "\n") {
			n = strings.ToLower(strings.TrimSpace(n))
			if strings.HasPrefix(n, "*.") {
				if base := strings.TrimSuffix(n, "."); strings.HasSuffix(base, root) {
					if _, dup := seenWild[n]; !dup {
						seenWild[n] = struct{}{}
						wildcards = append(wildcards, n)
					}
				}
				n = strings.TrimPrefix(n, "*.") // wildcard → base name
			}
			if n == "" || strings.ContainsAny(n, " ") || !strings.HasSuffix(n, root) {
				continue
			}
			if _, dup := seen[n]; dup {
				continue
			}
			seen[n] = struct{}{}
			names = append(names, n)
		}
	}
	return names, wildcards, nil
}

// --- default network helpers (injected out in tests) ------------------------

func httpGet(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20)) // 8 MB cap
	return string(b), err
}

func resolves(ctx context.Context, host string) bool {
	var r net.Resolver
	addrs, err := r.LookupHost(ctx, host)
	return err == nil && len(addrs) > 0
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
