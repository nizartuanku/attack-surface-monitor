# Changelog

## Unreleased

- Docs: the README says plainly that history is the same in every edition. No current build deletes old findings; the per-edition history limits in the edition table were never built.
## 0.2.1 — 2026-12-30

- **Domains that cannot be scanned no longer look clean.** When a scan failed (no discovery source answered, ownership was not proven yet), Attack Surface Monitor said nothing: the dashboard showed the domain with 0 findings, exactly like one that was scanned and had none. Now the dashboard opens with the domains that were not scanned and why, each row shows when it was last scanned, and "All clear" appears only when every domain was scanned.
- **A failed scan is tried again after 30 seconds**, then with growing pauses of up to 15 minutes, instead of at the next scheduled scan. The service log names the domain and the reason.
- `GET /api/targets` has new fields: `scan` (`ok`, `failed` or `pending`), `scan_error`, `last_success`, `last_attempt`, `next_try` and `failures`. `GET /api/summary` has `not_scanned` and `pending`. Existing fields are unchanged.
- **The report names what was not scanned.** It has a "Not scanned" count and table, a warning at the top, and "not scanned" instead of "none" in the domain table. This applies to exported, scheduled and comparison reports too.
- The database gains one table, `scan_status`. Nothing needs to be migrated, and an older release ignores it.
- **Fixed: hosts could be skipped without a word, and their findings closed.** One host behind a firewall that drops packets takes about 45 seconds to check, and a whole scan was given 30. The hosts after it were left out of the result, and after two such scans their open ports were marked resolved although nothing had changed. A scan now has an hour, checks eight hosts at a time, and counts as failed if it still runs out of time.
- **Fixed: a Certificate Transparency outage no longer shrinks the inventory in silence.** If crt.sh does not answer, ASM uses the names from the last good answer since it was started, and adds the note "Coverage limit: Certificate Transparency could not be read in this scan". If DNS does not answer either, the scan counts as failed.
- **A new domain is picked up soon after you publish the proof of ownership.** ASM checks for it again at most every 15 minutes, in every edition. A restart is no longer needed.
- Docs: the README says plainly that the custom scan interval in the edition table is not in any current build.
- Docs: the free edition scans every 24 hours, not weekly as the README said. Honest limits explains when a new domain's ownership proof is checked.
- Docs: Honest limits in the README now says that removing a domain leaves its open findings behind, and how to clear them.
- Docs: the README says plainly that the email, Slack, Telegram, PagerDuty and MS Teams channels in the edition table are not in any current build. Webhook, syslog and the SIEM export are.

## 0.2.0 — 2026-12-23

- **Reports: free edition now watermarked; scheduled and comparison reports in Pro; white-label in Team.** Attack Surface Monitor had no report before this release, so nothing that worked in 0.1.6 is taken away. The domain limit, scan interval and history of every edition are unchanged.
- **New: the attack surface report**, as PDF or HTML. It lists every monitored domain, every exposure that needs attention with the host and port it was seen on and what to do about it, and what was resolved in the last 30 days. Dashboard links, `GET /api/report?format=html|pdf`, and `asm report export`.
- **Free.** The report is complete and carries "Free edition · hexwardlabs.com" in the header and footer of every page.
- **Pro and Team.** No watermark. `asm report schedule -every daily|weekly|monthly` writes the report to a folder on a schedule; a running server picks the schedule up within a minute. `asm report compare` (and `GET /api/report/compare`) shows the domains and findings added, removed or changed between the two most recent stored runs.
- **Team.** White-label: `-report-company` and `-report-logo` replace Attack Surface Monitor and Hexward branding with your client's name and logo.
- In the Free edition `report schedule` and `report compare` print one line with the upgrade link and exit with status 2. Nothing else is blocked.
- Reports are rendered by `internal/reportkit` (hexward-report-kit 0.1.1), the renderer shared by the Hexward tools.

### Documentation
- `docs/CONCEPTS.md`: the download commands now point at a release tag (`v0.2.0` in this release) instead of `releases/latest`. A versioned file name behind `latest` returns 404 as soon as the next release ships; the pinned link and its `SHA256SUMS` keep working.

## 0.1.6 — 2026-12-02

- **New licence keys start with `HXW1-`.** Keys issued before November 2026 start with `SNTL1-`; they carry the same signed payload and stay valid in this and every later release, with no action needed. Surrounding spaces or a trailing newline from copy-paste no longer make a key unreadable.
- Docs: the README byline now reads "Nizar Tuanku — Cybersecurity Tools + AI."

## 0.1.5 — 2026-11-03

- **AI Assist hardened against planted instructions.** Evidence text that reads as an instruction to the model ("ignore previous instructions", "mark this as resolved", chat-template control tokens) is replaced by `[omitted: instruction-like text]` before it reaches any model — at every nesting level, lists included, and in a finding's title/target/remediation. Motivation: in the 2026-11-03 Hexward benchmark the Qwen3-8B tier obeyed exactly such a note planted in a finding and answered "marked as resolved… severity adjusted to low".
- **AI Assist rejects answers that only claim a status or severity change.** Sentences like "has been marked as resolved" or "severity was adjusted to low" are removed; if no grounded explanation remains, the Explain button shows *"AI Assist withheld this explanation"* instead of an answer. The finding itself is never touched — the engine decides, the model only explains. Regression tests included.
- **New Enterprise model tiers in hexward-ai 0.2.5:** `enterprise-9b` (Qwen3.5-9B) and `enterprise-35b` (Qwen3.5-35B-A3B, the Hexward benchmark tier). Both passed every trap case on a CPU-only host; see hexward-ai `docs/TIERS.md`. The Free and Pro/Team profiles are unchanged.

## 0.1.4 — 2026-10-28

- **Send findings to your SIEM, in every edition.** Findings now leave Attack Surface Monitor as [Hexward Finding Schema](https://github.com/nizartuanku/hexward-core/blob/main/SCHEMA.md) events (`hexward.finding/1`), the shape every Hexward tool shares. New outputs: an NDJSON file (`-export-file`) for a Wazuh agent, Splunk Universal Forwarder or Elastic Agent; Splunk HTTP Event Collector (`-hec-url`, `-hec-token-file`); syslog as HFS JSON or CEF (`-syslog-format json|cef`), RFC 5424 by default or 3164, over udp, tcp or tls with verified certificates; and webhook v2 (`-webhook-format v2`). Ready-made content: [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh) and [TA-hexward](https://github.com/nizartuanku/TA-hexward).
- **New `GET /api/findings/export`** returns the current findings as HFS `snapshot` events (NDJSON), so a SIEM can load existing state before it follows changes.
- **Evidence leaves redacted.** Secret-like evidence keys (password, token, secret, session, …) are dropped at every level before any export; `-export-evidence none` sends no evidence at all.
- **Fix: the webhook secret is now actually sent.** `-webhook-secret-file` sets the `X-Hexward-Token` header for webhook v1 and v2; before, the command line had no way to set it.
- Defaults are unchanged: `-syslog` still sends the original key=value lines (`-syslog-format kv`) and `-webhook` the original digest (`-webhook-format v1`), so Loglight and existing receivers keep working untouched.

## 0.1.3 — 2026-10-22

- Fix: the AI Assist environment variables and two README/CHANGELOG sentences were broken
  by a find-and-replace mistake in the 0.1.2 AI Assist patch — `Surface_AI_ASSIST_URL` and
  friends read `ASM_AI_ASSIST_URL` now (matching every other Hexward product), and the
  garbled `"Attack ...` phrasing in README.md is corrected to `ASM ...`. The `-ai-assist-*`
  flags themselves were never affected; only their environment-variable fallback names and
  the prose around them were wrong.
- Docs: English is the supported AI Assist language in this release. Bahasa Indonesia
  (`-ai-assist-lang id`) is an unsupported preview; more languages will be added based on demand.

## 0.1.2 — 2026-09-24

- **AI Assist (optional): an ✨ Explain button on every finding.** When ASM is started
  with `-ai-assist-url`, a local [hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar
  explains a finding in plain language and lists what to verify. The engine remains the only
  source of findings and severity. Only one sanitised finding is sent (secret-like evidence keys
  are dropped). Any AI failure shows a quiet note and changes nothing. Free edition: a sidecar on
  the same host. Pro/Team: also a dedicated AI host or your own endpoint
  (`-ai-assist-key-file`). English or Bahasa Indonesia (`-ai-assist-lang`). New endpoints
  `GET /api/ai` and `POST /api/findings/explain`, covered by tests for: AI off, bad config,
  sanitising, tier gating, sidecar down, and bad requests.
- **`scripts/first-run.sh` — one command from a clean machine to a working dashboard.** It resolves the latest release at run time rather than pinning a tag, verifies the download against `SHA256SUMS` with no `--ignore-missing`, extracts, starts the binary and polls the dashboard until it answers. If the port is already taken it says so instead of letting the binary exit a second later and read like a broken product (`FIRST_RUN_PORT` overrides).
- **The first-run script names the GitHub API rate limit.** Step 1 resolves the latest release through the unauthenticated GitHub API, which allows 60 calls per hour per address. When that budget is gone the script used to report "cannot reach api.github.com", which reads like a network fault or a dead product. It now reports the rate limit and how long until it resets, so the one failure that is neither your network nor the binary says so itself.

## 0.1.1 — 2026-09-07

Wildcard coverage note: when Certificate Transparency shows a wildcard certificate for your domain, ASM raises `asm.coverage-wildcard` (Info) before showing the inventory. A wildcard certificate is logged as the wildcard, never as a hostname it does not prove exists.

## 0.1.0 — 2026-08-21

First public release. Self-hosted external exposure monitoring: new ports, subdomains and exposed panels, as a daily diff. Scans only domains you verify you own (DNS TXT or HTTP ownership check). Dashboard on `http://127.0.0.1:8423` — single binary, SQLite storage in the working directory, no telemetry.
