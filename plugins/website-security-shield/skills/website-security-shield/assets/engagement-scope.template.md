# Engagement Scope & Authorization

Fill this in **before** any active testing. The tester and an authorized signatory of the target organization both keep a copy. Active testing without a signed, in-date authorization is a crime in most jurisdictions (e.g. US CFAA, UK Computer Misuse Act, India IT Act s.43/66) regardless of intent. Bug-bounty participants: paste the program's scope/rules instead of a signature — the published policy is your authorization, and it binds you to its limits.

## 1. Parties
- **Testing organization / tester name:**
- **Client / target organization:**
- **Authorizing signatory (name, title):** _must have authority to grant access to the systems below_
- **Emergency contact during testing (name, phone, email):**

## 2. Authorization statement
> _[Client]_ authorizes _[Tester]_ to perform security testing against the in-scope targets listed below, for the window listed below, using the permitted techniques listed below. This authorization is granted by a person with authority to do so. _[Client]_ understands testing carries inherent risk to availability and data.

- **Signature / date:**
- **For a bug-bounty engagement instead:** program name, URL, and the exact scope + rules-of-engagement text: __________

## 3. In-scope targets (ONLY these)
List exact hosts, domains, IP ranges, apps, and API base paths. Anything not listed is out of scope.
- Domains / subdomains:
- IP addresses / CIDR ranges:
- Applications / URLs:
- APIs (base paths, versions):
- Mobile apps / thick clients:
- Cloud accounts / tenants (IDs):

## 4. Explicitly OUT of scope
- Third-party/SaaS the client doesn't own (payment processors, CDNs, identity providers, hosting control panels) — you may **observe** but not attack these.
- Production data exfiltration beyond proof (see §6).
- Named hosts/paths to avoid:
- Social engineering of staff/customers: **allowed / not allowed** (default: not allowed)
- Physical access: **allowed / not allowed** (default: not allowed)

## 5. Testing window, rate limits & environment
- **Start:** ______  **End:** ______  (testing outside this window is unauthorized)
- Permitted hours (to avoid business impact):
- Max request rate / concurrency: _(the tester rate-limits their tooling to this, not just agrees to it)_
- Change freeze / maintenance windows to avoid:
- **Target environment:** production / staging / mirror / dedicated test tenant _(prefer non-production; production only for what can't be reproduced off-prod, named per host)_
- **Tester tooling isolation:** scanners/exploit tooling run from a dedicated VM/container, not a daily-use machine: yes / no
- **Network segmentation:** target-facing tooling is on a plane separate from the control/evidence plane, with default-deny egress to all but the in-scope targets and the log sink: yes / no _(see `../references/pentest-methodology.md` § Test-environment isolation)_

## 6. Rules of engagement (impact limits)
- **No denial of service / load testing** unless explicitly authorized here: ______
- **Operational limits (the tester rate-limits their *own* tooling to these):**
  - Max request rate / concurrency: ______ (e.g. 5 req/s, 2 concurrent)
  - Login attempts capped per account: ______ (e.g. 5 — never a real brute-force against real users)
  - Back off on rate-limit signals: ______ (e.g. pause 60s on any HTTP 429)
  - Avoid-list beyond §4 (fragile endpoints, export/delete actions): ______
- **No destructive actions:** no deleting/modifying production data, no ransomware simulation, no persistence that isn't cleaned up.
- **Proof-of-concept only:** demonstrate impact with the *minimum* necessary. For data access, retrieve a single benign record or a row count — never bulk-exfiltrate real PII. For RCE, run a harmless marker command (e.g. `id`, `whoami`) — nothing that alters the system.
- **Credentials provided (if any):** test accounts, roles, API keys — listed separately, never in this file.
- **Discovered secrets/credentials:** report them; do not use them to pivot beyond scope; recommend rotation.
- **Third-party/customer data:** if you encounter it, stop, do not copy it, and report immediately.

## 7. Handling of findings & data
- Where evidence/screenshots are stored, and how they're encrypted:
- **Evidence pack:** every finding ships with a reproducible, redacted artifact (request/response, payload, timestamp, test account/IP) named by finding ID — see `../references/pentest-methodology.md` § Evidence pack.
- **Activity log:** a timestamped log of all active actions is kept throughout — use `engagement-activity-log.template.md`. It is the record that proves testing stayed in scope and in-window.
- Deliverable format and deadline:
- Retest included: yes / no
- Data destruction after the engagement: date/method

## 8. Incident & stop conditions
- If you find an **active compromise by a real attacker**, or cause an outage: stop, contact the emergency contact immediately.
- Client "stop testing" contact and channel:

## 8a. Optional: machine-readable companion
For tooling (or an AI agent) that needs to *enforce* scope, mirror the above into a structured file against [`scope.schema.json`](scope.schema.json): typed `in_scope`/`out_of_scope` rules (`domain`, `subdomain`, `url_path`, `ip_cidr`, `api_base`, `method`, `header`, `parameter`, `code_path`) and the §6 operational limits as `rules_of_engagement` (rate, concurrency, login cap, 429 backoff). It must **agree with** this signed file and point back to it — it mirrors the authorization, it never grants it. Keep real credentials out of it, same as this file.

## 9. This file is the authority — treat it as read-only during testing

- This signed scope **is** the rules of engagement. During the engagement it is a **read-only reference**, not a living doc: you consult it to decide whether an action is allowed, you don't edit it to make an action allowed. Any real change to scope, window, targets or impact limits needs a fresh signature from the authorizing signatory (§2) — a new row, re-signed and re-dated — before the new thing is in scope.
- **A new session is not new authorization.** Starting a fresh tool, a new day, a new scan or a new agent run does **not** re-grant anything or reset the window. Re-check this file at the start of each working session: confirm you're still inside the window (§5), the target is still listed (§3) and not newly excluded (§4), and nothing has changed. Automation especially must re-read scope each run — convenience is never authorization.
- If in doubt about whether something is covered, it isn't: stop and ask the §2 signatory.

---
_Keep this file next to the engagement notes. The skill will not provide active-testing steps for a target until an entry here (or a matching bug-bounty scope) covers it, is signed, and is within the testing window._
