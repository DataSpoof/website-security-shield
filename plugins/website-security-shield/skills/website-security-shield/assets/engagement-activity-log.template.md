# Engagement Activity Log

A running, timestamped record of every active action taken during an authorized test. It exists so you can prove you stayed **in scope and in-window**, reconstruct events if something breaks, feed the report's attack narrative, and drive end-of-engagement cleanup. Keep it next to the engagement notes and the evidence folder; fill rows **as you go**, not from memory afterwards.

Pair it with the signed `engagement-scope.template.md` (authorization) and name evidence artifacts by Finding ID so **log line ↔ finding ↔ evidence** all cross-reference.

## Engagement header
- **Engagement / client:**
- **Tester(s):**
- **Scope file reference (path / signed date):**
- **Testing window (start → end, timezone):**
- **Source IP(s) / tooling host used:** _record each egress IP so log lines tie back to you, not an attacker_
- **Timezone used in this log:**

## Activity

Append one row per active action against an in-scope target. Passive OSINT/browsing and the non-intrusive bundled scripts don't need a row, but logging them does no harm.

| # | Timestamp (TZ) | Source IP | Target host / endpoint | Action / tool | Intent (1 line) | Outcome | Finding ID | Evidence artifact | State change? (cleanup) |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 2026-01-01 09:14 IST | 203.0.113.10 | api.example.com/v1/orders/{id} | Manual IDOR check (2 test accounts) | Confirm object-level authz | Cross-account read confirmed | F-012 | evidence/F-012-req-resp.txt | no |
| 2 | 2026-01-01 09:31 IST | 203.0.113.10 | app.example.com/upload | Upload test file | Check upload validation | Blocked (good) | — | evidence/F-upload-note.txt | yes — test.txt uploaded, delete at cleanup |
| 3 |  |  |  |  |  |  |  |  |  |

**Column notes**
- **Timestamp** — include the timezone; it's what proves "in-window."
- **Outcome** — what actually happened (confirmed / blocked / error / needs-follow-up). Be honest about blocked attempts; they show the control works.
- **Finding ID** — the ID this step produced, matching the report and the evidence filename. `—` if none.
- **Evidence artifact** — path/filename of the stored request-response/screenshot (redacted). See the evidence-pack rule in `pentest-methodology.md`.
- **State change?** — flag anything that created or modified data (uploads, test accounts, config). Everything flagged here goes on the cleanup list below.

## Stop / incident events
Record any pause, any outage you may have caused, and any discovery of a **real** compromise or **real** customer data (stop-and-report conditions from the scope file).

| Timestamp (TZ) | Event | Action taken | Who was notified |
|---|---|---|---|
|  |  |  |  |

## End-of-engagement cleanup checklist
Work through every `State change? = yes` row above.

- [ ] Test accounts created → removed
- [ ] Files uploaded during testing → deleted
- [ ] Config / data changes → reverted
- [ ] Any tooling left running on client systems → stopped and removed
- [ ] Evidence encrypted and stored per scope §7; working copies on the tooling host securely wiped on the agreed date
- [ ] Discovered secrets reported for rotation (never reused to pivot)

_The skill will not provide active-testing steps for a target unless a signed scope entry covers it. This log is how you demonstrate, afterwards, that you honored it._
