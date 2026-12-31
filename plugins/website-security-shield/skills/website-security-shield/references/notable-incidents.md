# Learning from notable real-world cyberattacks

This reference turns two decades of famous breaches into defensive lessons: each incident is mapped to its root-cause weakness class, the framework technique it exercised (OWASP / MITRE ATT&CK / CWE), the fix that would have prevented or contained it, and the skill reference where that defense lives. Use it to answer "could this happen to my site?", to justify a control to a stakeholder, or to sanity-check that a hardening plan covers the ways real sites actually get breached.

**Figures are approximate** and vary by source (records vs. accounts vs. people affected). Attribution is as publicly reported ("attributed to", "linked to") — this doc never asserts attribution as fact. This is an educational mapping, not a CVE-by-CVE database, and it does not reproduce exploit code.

## Scope: what this skill can and can't help with

The skill defends **websites, web apps, APIs, CMS platforms, hosting, DNS and cloud**. Most famous breaches share root causes that live squarely in that scope — unpatched web software, stolen credentials without MFA, injection, misconfigured cloud storage, and supply-chain compromise — and the skill addresses those directly.

A few landmark attacks are **adjacent**: they hit industrial control systems, interbank networks, IoT firmware, or operating-system internals. The skill doesn't harden those platforms, but the *principles* (segmentation, least privilege, patch discipline, MFA, egress control) still transfer. Those are listed separately and labelled **[adjacent — principle only]** so the boundary stays honest.

## Web-relevant incidents → root cause → the fix (covered by this skill)

| Incident (year) | What happened | Root-cause class | Framework | The fix | Skill reference |
|---|---|---|---|---|---|
| **TJX** (2006–07) | ~45–94M cards stolen via weak in-store Wi-Fi (WEP) + flat network | Weak crypto + no segmentation | ATT&CK T1190; CWE-326 | Strong transport crypto; segment card environment; PCI scoping | `infrastructure-and-cloud.md`, `hardening-checklist.md` |
| **Heartland** (2008) | ~130M cards via SQL injection | Injection | OWASP A03; CWE-89; T1190 | Parameterized queries; input validation; WAF as backstop | `code-audit-guide.md`, `exploitation-methodology.md` |
| **Sony PSN** (2011) | ~77M accounts; weeks of outage | Unpatched server + weak data protection | OWASP A06/A02; T1190 | Patch cadence; encrypt stored secrets; IR plan | `hardening-checklist.md`, `incident-response.md` |
| **Target** (2013) | ~40M cards via a compromised HVAC vendor pivoting into POS | Third-party access + no segmentation | OWASP A08; T1195/T1199 | Vendor least privilege; network segmentation; egress control | `infrastructure-and-cloud.md`, `threat-modeling.md` |
| **Yahoo** (2013–14) | ~3B accounts; weak hashing (MD5) + forged cookies | Weak crypto + session forgery | OWASP A02/A07; CWE-327 | Strong password hashing (bcrypt/argon2); signed, rotated sessions | `auth-session-testing.md`, `hardening-checklist.md` |
| **eBay** (2014) | ~145M records via compromised employee creds | Phishing / valid accounts | OWASP A07; T1566/T1078 | MFA; phishing-resistant auth; anomaly detection | `auth-session-testing.md` |
| **Anthem** (2015) | ~78.8M health records via phished admin credential | Phishing → valid accounts | OWASP A07; T1566/T1078 | MFA everywhere; segment PHI; privileged-access monitoring | `auth-session-testing.md`, `hardening-checklist.md` |
| **Equifax** (2017) | ~147M people via an **unpatched Apache Struts** flaw | Known-vulnerable component | OWASP A06; CWE-1104; T1190 | SCA + patch SLA; inventory of internet-facing apps; virtual patching | `devsecops-integration.md`, `code-audit-guide.md` |
| **Marriott/Starwood** (2014–18) | ~383–500M guest records; attacker dwelled for years | Poor detection + unmonitored legacy system | OWASP A09; T1078 | Logging/telemetry; detect long dwell; decommission legacy | `hardening-checklist.md`, `vulnerability-management.md` |
| **Capital One** (2019) | ~100M records via SSRF against a misconfigured cloud WAF → instance metadata → S3 | SSRF + cloud misconfig | OWASP A10/A05; CWE-918; T1190 | Block metadata access (IMDSv2); least-privilege IAM; egress control | `exploitation-methodology.md`, `infrastructure-and-cloud.md` |
| **SolarWinds / Sunburst** (2020) | Trojaned Orion update reached ~18,000 orgs (espionage) | Software supply chain | OWASP A08; T1195.002 | Signed/verified builds; SBOM; segment update servers; egress monitoring | `infrastructure-and-cloud.md`, `devsecops-integration.md` |
| **MS Exchange / ProxyLogon** (2021) | Mass exploitation of on-prem Exchange zero-days | Internet-facing unpatched service | OWASP A06; T1190 | Rapid patching; minimize internet-facing surface; WAF | `hardening-checklist.md`, `infrastructure-and-cloud.md` |
| **Colonial Pipeline** (2021) | DarkSide ransomware via a **legacy VPN account without MFA**; fuel shortages | Valid accounts + no MFA → ransomware | OWASP A07; T1078/T1486 | MFA on all remote access; disable unused accounts; backups; segmentation | `auth-session-testing.md`, `incident-response.md` |
| **Kaseya VSA** (2021) | Supply-chain ransomware hit ~1,500 downstream businesses via an RMM zero-day | Supply chain + public-facing app | OWASP A08/A06; T1195/T1190 | Patch/limit management tooling; MSP segmentation; backups | `devsecops-integration.md`, `infrastructure-and-cloud.md` |
| **Log4Shell / Log4j** (2021) | Critical RCE in a ubiquitous logging library; mass exploitation | Known-vulnerable component | OWASP A06; CWE-502/CWE-917; T1190 | SCA + dependency inventory; patch SLA; egress filtering (blocked callbacks) | `devsecops-integration.md`, `code-audit-guide.md` |
| **Uber / Lapsus$** (2022) | MFA-fatigue push-bombing + hard-coded admin creds in a script | MFA fatigue + secrets in code | OWASP A07/A05; CWE-798; T1621 | Number-matching/phishing-resistant MFA; secrets manager; limit MFA prompts | `auth-session-testing.md`, `code-audit-guide.md` |
| **LastPass** (2022) | Dev credential → cloud backup theft of vaults | Valid accounts + key management | OWASP A07/A02; T1078 | Developer least privilege; encrypt backups; rotate on compromise | `infrastructure-and-cloud.md`, `hardening-checklist.md` |
| **MOVEit (Clop)** (2023) | File-transfer SQLi zero-day → data theft at 2,000+ orgs, ~90M+ people | Injection in an internet-facing app | OWASP A03/A06; CWE-89; T1190 | Parameterized queries; patch managed file-transfer fast; minimize exposure | `code-audit-guide.md`, `devsecops-integration.md` |
| **23andMe** (2023) | ~6.9M users via credential stuffing (reused passwords) | Credential stuffing | OWASP A07; T1110.004 | MFA; breached-password checks; rate limits; bot management | `auth-session-testing.md`, `defending-against-ai-attack-agents.md` |
| **Change Healthcare** (2024) | ALPHV ransomware via a **Citrix portal without MFA**; 100M+ people; US claims halted | Valid accounts + no MFA → ransomware | OWASP A07; T1078/T1486 | MFA on every remote entry point; segmentation; tested backups; IR plan | `auth-session-testing.md`, `incident-response.md` |
| **National Public Data** (2024) | ~2.9B records (SSNs) exposed | Excessive data retention + exposure | OWASP A01/A05; CWE-359 | Data minimization; access control; don't hoard PII | `threat-modeling.md`, `hardening-checklist.md` |
| **Snowflake customer breaches** (2024) | Many tenants looted via stolen creds where **MFA wasn't enforced** | Valid accounts + no MFA | OWASP A07; T1078 | Enforce MFA tenant-wide; network allow-lists; rotate exposed tokens | `auth-session-testing.md`, `infrastructure-and-cloud.md` |

## Adjacent landmark attacks — principle only

These are *not* website attacks; the skill doesn't harden these platforms, but the control principle transfers.

| Incident (year) | Platform | Lesson that transfers to web/cloud | Framework |
|---|---|---|---|
| **Stuxnet** (2010) **[adjacent]** | ICS / PLCs (Iran) | Air-gap ≠ safe; signed code & removable-media control; segment OT from IT | T0853/T0831 (ATT&CK ICS) |
| **Ukraine power grid** (2015, 2016) **[adjacent]** | ICS / SCADA | Phishing → IT → OT pivot; segment and monitor cross-zone paths | T1566 → ICS |
| **Bangladesh Bank SWIFT** (2016) **[adjacent]** | Interbank network | Segment high-value transaction systems; out-of-band verification; egress control | T1565 |
| **Mirai / Dyn** (2016) **[adjacent]** | IoT botnet → DDoS | Change default creds; the DDoS *defense* (CDN/scrubbing/rate limits) is in scope | T1498/T1499 |
| **WannaCry** (2017) **[adjacent]** | OS SMB worm (EternalBlue) | Patch OS promptly; block SMB at the edge; segment; the *site* impact is handled via IR | T1210/T1486 |
| **NotPetya** (2017) **[adjacent]** | Destructive wiper via software update | Verify update integrity; offline backups; segment to limit blast radius | T1195/T1485 |
| **Shamoon / Sony Pictures** (2012/2014) **[adjacent]** | Endpoint wipers | Backups + segmentation limit destructive blast radius; strong IR | T1561/T1485 |

## The recurring root causes (what actually breaks sites)

Across the web-relevant incidents above, a handful of causes repeat. Prioritize these — they prevent most of the headlines:

- **Stolen/reused credentials without MFA** (Colonial, Change Healthcare, Snowflake, eBay, Anthem, 23andMe). → Enforce phishing-resistant MFA on *every* entry point, check passwords against breach lists, rate-limit logins. See `auth-session-testing.md`, `hardening-checklist.md`.
- **Known-vulnerable components left unpatched** (Equifax, Log4Shell, ProxyLogon, MOVEit, Kaseya). → Dependency inventory + SCA + a patch SLA for internet-facing software; virtual-patch via WAF while you fix. See `devsecops-integration.md`, `code-audit-guide.md`.
- **Injection** (Heartland, MOVEit SQLi). → Parameterized queries, never string-built SQL/commands; `scripts/code_scan.py` flags the leads. See `code-audit-guide.md`.
- **Supply-chain compromise** (SolarWinds, Kaseya, Log4Shell). → Signed/verified builds, SBOM, segment and monitor update/build infrastructure, default-deny egress. See `infrastructure-and-cloud.md`, `devsecops-integration.md`.
- **Cloud/SSRF misconfiguration** (Capital One). → Block instance-metadata access (IMDSv2), least-privilege IAM, egress control. See `infrastructure-and-cloud.md`, `exploitation-methodology.md`.
- **Flat networks + over-privileged third parties** (Target, TJX). → Segment, least privilege, monitor cross-zone traffic. See `threat-modeling.md`, `vyuha-adaptive-defense.md`.
- **Data hoarding + poor detection** (Yahoo, Marriott, National Public Data). → Data minimization, encryption at rest, logging/telemetry to cut dwell time. See `hardening-checklist.md`, `vulnerability-management.md`.

## How to use this reference

- **"Could X happen to me?"** → find the incident's root-cause class above, then run the matching mode (e.g. credential/MFA → auth review; unpatched component → code audit + DevSecOps; cloud/SSRF → infrastructure review) and confirm the listed control is in place.
- **Justifying a control** → cite the incident + framework ID (e.g. "MFA on remote access, per Colonial Pipeline / ATT&CK T1078") when writing up a finding or hardening plan.
- **Threat modelling** → use the recurring root causes as a checklist of "has this class been designed out?" during a `threat-modeling.md` or `vyuha-adaptive-defense.md` review.
- **After an incident** → `incident-response.md` is the playbook; this reference helps identify the likely class and the control gap to close so it doesn't recur.

> This reference is defensive and educational. It names real incidents to teach prevention and detection; it does not provide exploit code, target lists, or anything that depends on the authorization gate.
