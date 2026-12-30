# Website Security Shield: a Claude skill

![license](https://img.shields.io/badge/license-MIT-blue) ![version](https://img.shields.io/badge/version-1.10.0-green) ![frameworks](https://img.shields.io/badge/mapped%20to-OWASP%20%7C%20ATT%26CK%20%7C%20ATLAS%20%7C%20D3FEND%20%7C%20NIST%20CSF%20%7C%20AI%20RMF%20%7C%20CWE-orange) ![validate](https://github.com/DataSpoof/website-security-shield/actions/workflows/validate.yml/badge.svg)

**Protect any website from getting hacked — and run authorized penetration tests.** This skill makes Claude a website-security assistant for two audiences: owners who want to defend their site in plain language, and authorized pentesters / bug-bounty hunters who want advanced offensive methodology with the fix and detection for every technique.

It's built on OWASP Top 10:2025, the OWASP API Security Top 10, the OWASP Web Security Testing Guide (WSTG), OWASP Automated Threats, MITRE ATT&CK (T1190), CISA guidance, PTES, and the Verizon 2026 DBIR — and every capability is **mapped to industry frameworks** (see below).

> **Authorized use only.** The offensive material is gated behind a signed engagement-scope file (or a published bug-bounty scope). The skill won't help attack systems you don't own or aren't authorized to test, and every exploitation technique is paired with its remediation and detection signature. Testing systems without authorization is illegal (CFAA, UK CMA, India IT Act and equivalents) regardless of intent.

## What it does

| You ask | Claude does |
|---|---|
| "Check my website https://mysite.com, I own it" | Non-intrusive external health check: HTTPS/TLS, certificate expiry, security headers, cookies, CORS, leaked files (`.env`, `.git`, backups, `phpinfo`), verbose errors, directory listing |
| "Review my project's code before launch" | Scans for hard-coded secrets and risky code (SQL injection, command/template injection, unsafe deserialization, SSRF, XSS, weak crypto, JWT/CORS mistakes), then manually checks access control, business logic and CI/CD |
| "I'm not technical, how do I stop my WordPress site getting hacked?" | A plain-language, step-by-step checklist with where-to-click instructions (also covers Shopify, Wix, Squarespace and Webflow) |
| "Help! My site redirects to a spam site" | Incident response in the right order: contain, preserve evidence, change passwords (email first), find the way in, clean up, get the Google warning removed, legal duties |
| "We're adding an AI chatbot. What are the risks?" | Prompt injection (direct and indirect), agent/tool abuse, RAG poisoning, cross-tenant leaks, output exfiltration, cost abuse |
| "We run an MCP server / expose tools to an AI agent" | MCP & AI-tooling hardening: authentication, no arbitrary-exec tools, tool allow-lists, least privilege, egress control, audit logging — and how to run AI-driven security tooling safely |
| "Could an automated/AI bot be attacking my site?" | Detecting & defending against **autonomous AI attack agents** — including the 2026 wave of multi-agent breach engines (ARTEX/CyberStrike/PentAGI), the CAIRN-style blackboard swarms now used in real nation-state intrusions, and a **kill-chain-phase → detection map** for Decepticon-class red-team agents (recon/exploit/auth/C2/persistence, with Sliver/BloodHound/metasploit-class signals): behavioral signatures, tool-fan-out, evidence-re-request and convergent-swarm detection, rate/cost limits, bot management, deception/canaries, C2 detection |
| "Give me a full security plan" | P0/P1 hardening checklist covering identity, authorization, AppSec, APIs, secrets, cloud, detection and backups, with exact config values |
| "Secure-by-design review of this feature" | STRIDE / data-flow threat modeling with trust boundaries and abuse-case tests |
| "Design a layered/adaptive defense architecture" | **VYUHA** (Mahabharata-inspired) defense-in-depth + zero-trust blueprint: Chakravyuha rings, distributed sensing + correlation, zone segmentation, crown-jewel protection, risk-adaptive perimeter, coordinated IR, and bounded deception — mapped onto the skill's controls, with a machine-readable architecture spec |
| "How do we run this as a program?" | Vulnerability-management lifecycle: triage, severity SLAs, risk acceptance, KPIs, portfolio scale |
| "Wire security into our CI/CD" | DevSecOps: pre-commit, security gates, SAST/DAST/SCA/IaC, policy-as-code; `code_scan.py --sarif` into GitHub code scanning and `--fail-on HIGH` as a PR gate (changed-files-scoped) |
| "Map this to PCI DSS / SOC 2 / ISO 27001 / GDPR / HIPAA" | Compliance mapping of findings to audit controls |
| "Pentest this / how would an attacker find and exploit vulns here?" (authorized) | Full WSTG-mapped methodology: recon → discovery → validation with safe PoC → chaining → report — **after** a signed scope file is in place |

Every report has the same parts: **bottom line**, **fix first** (Critical → Low), **attack chains**, **what's already good**, **what wasn't checked**, **how to verify each fix**, and **ongoing habits**.

## Advanced: authorized penetration testing

For professional pentesters and bug-bounty hunters, the skill adds a full offensive methodology — always gated behind authorization:

- **Authorization gate** — a signed [`engagement-scope.template.md`](plugins/website-security-shield/skills/website-security-shield/assets/engagement-scope.template.md) or published bounty scope is required before any active testing. The scope is the **read-only** rules of engagement, and **a new session is not new authorization** — scope and window are re-checked each session. A machine-readable [`scope.schema.json`](plugins/website-security-shield/skills/website-security-shield/assets/scope.schema.json) (typed in/out-of-scope rules + operational RoE: rate, concurrency, login caps, 429 backoff) lets tooling enforce scope.
- **Isolation & accountability** — test-environment isolation and blast-radius control (including **control-plane/target-plane network segmentation** with default-deny egress), a reproducible **evidence pack** for every finding, and a timestamped [`engagement-activity-log.template.md`](plugins/website-security-shield/skills/website-security-shield/assets/engagement-activity-log.template.md) (with a cleanup checklist) that keeps an engagement in-scope and auditable.
- **Recon & discovery** — passive OSINT then authorized active enumeration of the real attack surface.
- **Exploitation methodology** — per bug class (SQLi, XSS, SSRF, SSTI, IDOR/BOLA, XXE, deserialization, request smuggling, CORS, API, prototype pollution): discover → validate with a **minimal safe proof-of-concept** → assess impact → **remediate** → **detect**.
- **Validation discipline & honest CI gating** — every finding is tagged **exploited vs static-hypothesis** ([`finding.schema.json`](plugins/website-security-shield/skills/website-security-shield/assets/finding.schema.json)); CI gates hard-fail only on confirmed findings, and a **partial/errored scan is never a pass**. Plus DAST↔SAST **reconciliation** (dedup the dynamic and code streams, anchor each finding to the source line).
- **Authenticated-testing setup** — a declarative login recipe (placeholders, not secrets) with a **preflight** that verifies login before the run.
- **WAF & filter evasion** — to prove a control is inadequate, then fix it properly.
- **Auth/session testing** — OAuth/OIDC, SAML, JWT, MFA, password-reset and session flaws.
- **Business logic & chaining** — the flaws scanners miss, and turning small bugs into critical impact.
- **Tooling & legal labs** — Burp, ffuf, nuclei, sqlmap, etc., and PortSwigger Academy / HackTheBox / bug-bounty programs to practise legally.
- `pentest_checklist.py` generates a WSTG-mapped test checklist (sends no traffic).

Every offensive technique ships with its remediation and detection signature, so a pentest ends as a security *improvement*.

## Install

### Claude Code (plugin marketplace)
```
/plugin marketplace add DataSpoof/website-security-shield
/plugin install website-security-shield@dataspoof-skills
```

### Claude app (claude.ai / desktop)
1. Download `website-security-shield.skill` from the [latest release](https://github.com/DataSpoof/website-security-shield/releases/latest).
2. Open it in the Claude app and click **Save skill**, or upload it under **Settings → Capabilities → Skills**.

### Manual (Claude Code personal skills)
```bash
git clone https://github.com/DataSpoof/website-security-shield.git
cp -r website-security-shield/plugins/website-security-shield/skills/website-security-shield ~/.claude/skills/
```

## Use it

Just ask in normal words. The skill triggers automatically on website-security questions. In Claude Code you can also call it directly with `/website-security-shield`.

The two bundled scripts need only Python 3.8+ and have no dependencies:
```bash
# External check. Only run it on sites you own or are authorized to test.
python scripts/site_check.py https://yoursite.com --authorized

# Code scan (secrets are redacted in the output)
python scripts/code_scan.py path/to/project
```
Add `--json` to either script for machine-readable output.

## What's inside
```
skills/website-security-shield/
├── SKILL.md                          # workflow, modes, authorization gate, report format
├── references/
│   ├── attack-surface-catalog.md     # 70+ attack categories as threat → defense → verify
│   ├── hardening-checklist.md        # P0/P1 checklist with exact header/cookie/TLS values
│   ├── code-audit-guide.md           # insecure vs secure code patterns, framework settings
│   ├── owner-quick-wins.md           # plain-language checklist for non-technical owners
│   ├── infrastructure-and-cloud.md   # DNS, CDN, cloud IAM, containers, K8s, CI/CD, DDoS
│   ├── ai-llm-security.md            # prompt injection, RAG, agents, tool permissions
│   ├── incident-response.md          # "my site was hacked" playbook
│   ├── vyuha-adaptive-defense.md     # VYUHA layered/adaptive defense architecture (design)
│   ├── pentest-methodology.md        # [pentest] master: phases, gate, WSTG/PTES, reporting
│   ├── recon-and-discovery.md        # [pentest] OSINT + authorized active enumeration
│   ├── exploitation-methodology.md   # [pentest] per bug class: discover→PoC→impact→fix→detect
│   ├── waf-and-filter-evasion.md     # [pentest] proving a control is inadequate
│   ├── auth-session-testing.md       # [pentest] OAuth/OIDC/SAML/JWT/MFA/session
│   ├── business-logic-and-chaining.md# [pentest] logic flaws + chaining
│   └── tooling-and-labs.md           # [pentest] toolchain + legal practice labs
├── assets/
│   ├── engagement-scope.template.md  # [pentest] signed scope that gates active testing
│   ├── engagement-activity-log.template.md # [pentest] timestamped action log + cleanup
│   ├── scope.schema.json             # [pentest] machine-readable scope + rules-of-engagement
│   ├── finding.schema.json           # machine-readable findings (validation, status, CVSS)
│   └── vyuha-architecture.json       # machine-readable VYUHA architecture spec
└── scripts/
    ├── site_check.py                 # non-intrusive external health check
    ├── code_scan.py                  # secret and risky-pattern scanner
    └── pentest_checklist.py          # WSTG-mapped checklist generator (sends no traffic)
```

## Framework mappings

Every capability is mapped to the standards security teams already use, so a finding ties to a recognised technique/control. Machine-readable in [`index.json`](plugins/website-security-shield/skills/website-security-shield/index.json) and the `SKILL.md` frontmatter; human-readable in [`mappings/`](plugins/website-security-shield/skills/website-security-shield/mappings/).

| Framework | Coverage |
|---|---|
| **OWASP Top 10:2025** | A01–A10 (all) — [`mappings/owasp.md`](plugins/website-security-shield/skills/website-security-shield/mappings/owasp.md) |
| **OWASP API Security Top 10 (2023)** | API1–API10 (all) |
| **OWASP WSTG v4.2** | INFO · CONF · IDNT · ATHN · ATHZ · SESS · INPV · ERRH · CRYP · BUSL · CLNT · APIT |
| **MITRE ATT&CK** | 16 techniques anchored on T1190 — [`mappings/mitre-attack.md`](plugins/website-security-shield/skills/website-security-shield/mappings/mitre-attack.md) · visualize with the [ATT&CK Navigator layer](plugins/website-security-shield/skills/website-security-shield/mappings/attack-navigator-layer.json) |
| **MITRE ATLAS** | LLM prompt injection & data leakage (AML.T0051, AML.T0057) |
| **MITRE D3FEND** | Defensive countermeasures (Harden/Isolate/Detect/Restore) — [`mappings/d3fend.md`](plugins/website-security-shield/skills/website-security-shield/mappings/d3fend.md) |
| **NIST CSF 2.0** | Govern · Identify · Protect · Detect · Respond · Recover — [`mappings/nist-csf.md`](plugins/website-security-shield/skills/website-security-shield/mappings/nist-csf.md) |
| **NIST AI RMF 1.0** | Govern · Map · Measure · Manage (AI features) — [`mappings/nist-ai-rmf.md`](plugins/website-security-shield/skills/website-security-shield/mappings/nist-ai-rmf.md) |
| **CWE** | 20 root-cause weakness classes |
| **Compliance** | PCI DSS 4.0 · SOC 2 · ISO/IEC 27001:2022 · GDPR · HIPAA — [`mappings/compliance.md`](plugins/website-security-shield/skills/website-security-shield/mappings/compliance.md) |

The skill folder is self-describing: [`index.json`](plugins/website-security-shield/skills/website-security-shield/index.json) catalogs its reference modules, scripts and mappings, and CI ([`validate.yml`](.github/workflows/validate.yml)) keeps frontmatter, mappings and index in sync on every push. See [`ATTACK_COVERAGE.md`](ATTACK_COVERAGE.md) for an honest coverage summary (and what's deliberately out of scope).

**Works beyond Claude:** the skill is portable to other AI agents (GitHub Copilot, Cursor, Codex CLI, Gemini CLI) via [`AGENTS.md`](AGENTS.md) and [`.github/copilot-instructions.md`](.github/copilot-instructions.md).

## Responsible use

- **Defensive use only.** Test only websites you own or have written permission to test. `site_check.py` refuses to run without `--authorized`.
- The scripts send ordinary requests only: no exploit payloads, no brute force, no load testing.
- The skill never asks for your passwords and redacts any secrets it finds.
- No tool can prove a site is "unhackable". For high-value sites, also get an authorized penetration test.

## Project docs

- [SCOPE.md](SCOPE.md) — authorized-use policy (what the skill will and won't help with)
- [SECURITY.md](SECURITY.md) — how to report a vulnerability in this project
- [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CITATION.cff](CITATION.cff)

## License

MIT. See [LICENSE](LICENSE).
