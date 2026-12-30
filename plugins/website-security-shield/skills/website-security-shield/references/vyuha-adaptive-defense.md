# VYUHA — Adaptive Layered-Defense Architecture

A design/methodology reference for building a **multi-layer, adaptive** website defense, framed by the *Vyuha* (battle formations) of the Mahabharata. Use it when an owner, architect or team wants a coherent **architecture** — not just a checklist — for how their controls fit together: how a request is progressively vetted, how components are segmented, how the crown jewels are isolated, how suspicious sessions are contained and deceived, and how it all coordinates into one defense.

**Central principle:** *don't just block attacks — detect, classify, isolate, deceive, contain and recover from them through coordinated defensive layers.*

Two honest framings up front:

- **These are architectural analogies**, not claims that ancient formations were designed with modern security in mind. The Vyuha names are a memorable way to organize sound, well-established defensive engineering (defense-in-depth, zero trust, microsegmentation, deception, SIEM/SOAR correlation).
- **This skill helps you *design and assess* this architecture; it is not itself a deployed runtime.** The skill is a security-assistant and assessment toolkit. The VYUHA engine described here is a target architecture an owner/team builds in their own stack; each layer below maps to concrete controls the skill already covers (see §11), and to a machine-readable spec in [`../assets/vyuha-architecture.json`](../assets/vyuha-architecture.json). Building the full self-adaptive runtime is a substantially larger engineering product than a scanner — adopt it incrementally (§14).

## 1. Formation → security mapping

| Vyuha | Strategic principle | Website-security implementation |
|---|---|---|
| **Chakravyuha** | Concentric defensive layers | Multi-layer security gateway with progressively stricter verification (§2) |
| **Padmavyuha** | Lotus-shaped, distributed structure | Distributed/segmented security zones per application component (§4) |
| **Garudavyuha** | Wide coverage, concentrated centre | Distributed monitoring with a central threat-intelligence engine (§3) |
| **Vajrayuha** | Strong, concentrated defense | Hardened protection around databases, secrets and admin systems (§5) |
| **Suchimukha** | Narrow, focused penetration | Strictly controlled access paths, API gateways, zero-trust auth (§6) |
| **Ardhachandravyuha** | Crescent, adaptive positioning | Adaptive edge filtering and risk-based perimeter (§7) |
| **Makaravyuha** | Layered, coordinated formation | Coordinated detection + response across app, API and infra (§8) |
| **Sarvatobhadra** | Protection from all directions | 360° monitoring of inbound, outbound and internal activity (folded into §3/§8) |
| **Maya-Jaal** (deception) | Illusion / labyrinth | Controlled deception network — decoys, isolated monitoring (§9) |

## 2. Chakravyuha — the layered gateway (start here)

Treat the application as the protected **core**; an incoming request passes progressively stricter **rings**. This is defense-in-depth made explicit.

| Ring | Name | Controls | Skill reference |
|---|---|---|---|
| 1 | **Perimeter** | CDN / reverse proxy, DDoS mitigation, WAF rules, IP/ASN reputation, geo/network anomaly signals | `infrastructure-and-cloud.md` §DDoS & bots; `hardening-checklist.md` |
| 2 | **Identity** | MFA, session integrity, credential-stuffing detection, device/session risk scoring, zero-trust authorization | `auth-session-testing.md`; `hardening-checklist.md` §Identity |
| 3 | **Behaviour** | Request-frequency analysis, browser/API fingerprinting, bot detection, suspicious-navigation and ATO indicators | `defending-against-ai-attack-agents.md` |
| 4 | **Application** | Input validation, SQLi/XSS/SSRF prevention, API schema validation, IDOR/BOLA authorization, RASP where supported | `code-audit-guide.md`; `exploitation-methodology.md` |
| 5 | **Data** | Database least privilege, encryption in transit/at rest, secret management, tenant isolation, audit trails, sensitive-op approval | `hardening-checklist.md` §Secrets; `infrastructure-and-cloud.md` |
|  | **Core** | Critical application data and operations | — |

**Key engineering decision — don't make every request traverse every ring synchronously.** That adds latency. Use a **fast path** for trusted, low-risk traffic and escalate to progressively stronger checks only for suspicious requests (risk-driven routing, §7). Cache policy decisions where safe.

## 3. Garudavyuha — distributed sensing + central correlation

When a site has several attack surfaces (frontend, backend, auth service, REST APIs, admin dashboard, database, cloud, AI/MCP), don't rely on one monitor that must understand everything. Deploy **independent sensors** per surface that feed a **central Threat-Intelligence Engine**, which correlates signals into a shared threat picture, then a **coordinated response engine** decides: *block · challenge · isolate · alert · recover.*

```
                 ┌─────────────────────────────────────────┐
                 │   Central Threat-Intelligence Engine     │
                 │   (correlates signals, risk scoring)     │
                 └───────────────▲─────────────────────────┘
   Frontend · API · Auth · Database · Cloud · AI-Agent sensors
                                 │
                 ┌───────────────▼─────────────────────────┐
                 │   Coordinated Response Engine            │
                 │   Block · Challenge · Isolate · Alert ·  │
                 │   Recover                                │
                 └─────────────────────────────────────────┘
```

**Why correlation beats per-request evaluation:** one request may look harmless, but the *same session* showing auth failures **and** API enumeration **and** attempts to reach resources outside its normal permissions is a strong signal. The sensors send evidence to the centre, which raises the session's risk score. This is the SIEM/SOAR idea, and it is exactly the **aggregate, per-session/per-target** correlation that defeats distributed and swarm attacks (`defending-against-ai-attack-agents.md` §Detection). *Sarvatobhadra* (360°) is this applied to inbound, outbound **and** internal/east-west activity.

## 4. Padmavyuha — segmented security zones

Compartmentalize the application into zones; **compromising one zone must not automatically grant another.**

| Zone | Protected resources | Policy |
|---|---|---|
| **Public** | Landing pages, public APIs | WAF, caching, rate limits |
| **User** | Profiles, account data | Authentication, tenant isolation |
| **Transaction** | Payments, orders | Strong authorization, transaction controls |
| **Administrative** | Admin dashboard | MFA, device verification, privileged access |
| **Internal** | Databases, secrets | Private network, least privilege |
| **AI** | LLMs, RAG, MCP tools | Tool allow-lists, scoped permissions, data controls (`mcp-server-security.md`, `ai-llm-security.md`) |

A compromised public-facing app must **not** yield direct database-admin access. This is microsegmentation + separate credentials + workload identity + network policy. See `infrastructure-and-cloud.md` and `hardening-checklist.md` §Cloud/segmentation.

## 5. Vajrayuha — protect the highest-value assets

Not everything has equal value. Give the crown jewels the strongest protection: **database credentials, payment processing, auth/signing keys, cloud IAM roles, admin accounts, customer PII.**

Controls:
1. Hardware-backed or managed key protection where appropriate.
2. Separate service identities (one leak isn't total).
3. Just-in-time privileged access.
4. Multi-party approval for highly sensitive operations.
5. Immutable audit logs.
6. Database network isolation.

A compromised application component should hold only the **minimum permissions** its function needs. Cross-reference: `hardening-checklist.md` §Secrets/Identity, `code-audit-guide.md` (secret handling).

## 6. Suchimukha — controlled entry points (zero trust)

**Every sensitive resource has a small, explicitly defined set of authorized access paths.** Instead of many components connecting directly to the database, route access through authenticated, authorized services. Concretely:

- Every API has an explicit permission policy.
- Every service has its own identity.
- Every sensitive operation has an authorization check.
- No internal service automatically trusts another (no implicit east-west trust).
- Outbound connections are restricted to approved destinations (egress allow-list — ties to the default-deny egress in `pentest-methodology.md` and `mcp-server-security.md`).

This is the core of a zero-trust architecture. See `auth-session-testing.md` (authz) and `infrastructure-and-cloud.md` (network policy).

## 7. Ardhachandravyuha — adaptive, risk-based perimeter

A static perimeter isn't enough; the response should scale with assessed risk.

| Risk | Response |
|---|---|
| **Normal** | Permit request (fast path) |
| **Low** | Standard rate limits |
| **Medium** | CAPTCHA / additional verification |
| **High** | Step-up authentication, temporary throttling |
| **Critical** | Block the relevant session/credential and initiate containment |

**Guardrail:** never permanently block on a single weak signal. Use **multiple indicators, confidence scores and recovery mechanisms** to limit false positives — a legitimate user who trips a rule must have a safe path back. This is the risk engine that drives Chakravyuha's fast-path routing (§2).

## 8. Makaravyuha — coordinated detection & response

Connect related observations into **one incident** instead of four disconnected alerts. Example chain: suspicious login behaviour → unusual API calls → attempts to read another user's data → abnormal outbound transfer. The engine should correlate these into a single incident, identify affected components, and coordinate containment. This is event correlation + attack-path analysis + automated response workflows — i.e. SOAR. See `incident-response.md` (the human playbook this automates) and `vulnerability-management.md` (tracking).

## 9. Maya-Jaal — adaptive deception network

Introduce **controlled deception** (honeypots/honeytokens/decoys). When a suspicious session touches a decoy resource, the engine can: record behaviour, spin up an isolated deception environment, present synthetic files/accounts/API endpoints, monitor interactions, identify access patterns, keep real data out of reach, and terminate/restrict the session once confidence is high.

```
Incoming suspicious session
        │
   Behaviour & risk analysis  ──►  correlate identity + request + behaviour
        │
   ┌────┴─────┐
Legitimate   Suspicious
   │             │
Normal path   Controlled deception path
                 │
        Isolated monitoring environment
        (synthetic data · instrumentation · audit trail)
                 │
        Security response: Block · Revoke · Contain · Investigate · Recover
```

**Critical safeguards (non-negotiable):**
- **Never secretly hold an attacker indefinitely, never attack their machine, never interfere with unrelated network traffic.** Containment stays within infrastructure you own or administer (this is engineering principle #3, §13, and the skill's standing rule against uncontrolled retaliation).
- The deception environment must be **isolated, reversible, and safe for legitimate users** who trip a false positive — they get a clean path back, not a trap.

This extends the deception/canaries guidance in `defending-against-ai-attack-agents.md` §Defenses. It is detection-and-containment, not offense.

## 10. The combined VYUHA engine

```
┌──────────────────────────────────────────────────────────┐
│                    VYUHA SECURITY ENGINE                   │
│                Multi-layer adaptive defense                │
│                                                            │
│  1. CHAKRAVYUHA      multi-layer security gateway          │
│  2. GARUDAVYUHA      distributed sensing + correlation     │
│  3. PADMAVYUHA       application/workload segmentation     │
│  4. VAJRAYUHA        critical-asset protection             │
│  5. SUCHIMUKHA       strict access paths + authorization   │
│  6. ARDHACHANDRA     adaptive security policies            │
│  7. MAKARAVYUHA      coordinated incident response         │
│  8. MAYA-JAAL        controlled deception + threat intel   │
│                                                            │
│  SECURE APPLICATION ENVIRONMENT                            │
│  Availability · Confidentiality · Integrity · Recovery     │
└──────────────────────────────────────────────────────────┘
```

The layers are **not a rigid sequence.** Garuda sensors observe events across all other layers; the response engine coordinates decisions centrally. Chakravyuha is the structural spine; Garuda is the nervous system; Padma is the segmentation; Maya-Jaal is the deception capability.

## 11. How this maps to the skill's existing capabilities

The architecture isn't a parallel universe — each formation organizes controls the skill already assesses. Use this mapping to turn an assessment into an architecture (and vice-versa):

| Existing skill capability | VYUHA role |
|---|---|
| `scripts/site_check.py` | Chakravyuha perimeter assessment (Ring 1) |
| `scripts/code_scan.py` | Vajrayuha critical-asset & code assessment |
| `scripts/pentest_checklist.py` | Suchimukha access-path verification |
| `references/attack-surface-catalog.md` | Garudavyuha attack-surface intelligence |
| `references/hardening-checklist.md` | Padmavyuha segmentation + per-ring controls |
| `references/incident-response.md` | Makaravyuha coordinated response |
| `references/defending-against-ai-attack-agents.md` | Adaptive threat correlation + Maya-Jaal deception |
| `references/threat-modeling.md` | Choosing zones, trust boundaries and crown jewels |

These are **mappings**, not a claim the skill already runs these as a live engine.

## 12. Vyuha Intelligence Engine (VIE) — the adaptive core

The optional research direction: a central **VIE** that continuously learns from security events and *recommends* changes to the formations. Example: if an attacker repeatedly finds a weakness in one zone, the VIE recommends additional controls, **simulates their impact, validates in staging, and proposes a policy update** — it does not silently change production (principle #5, §13).

Measure effectiveness with: **attack-detection precision, false-positive rate, containment time, request latency, recovery time.** The strongest innovation combines dynamic risk-based defense + distributed threat intel + deception-based detection + graph-based attack-path analysis + policy-constrained autonomous response + self-adaptive policies.

## 13. Five engineering principles (enforce all five)

1. **Fail safely.** A failed security component must not automatically take the whole site down.
2. **Low latency.** Asynchronous analysis and cached policy decisions where safe (the fast path, §2/§7).
3. **No uncontrolled retaliation.** Containment stays within infrastructure you own or administer — never strike back, never touch unrelated traffic.
4. **Explainable decisions.** Every block/challenge/isolation decision carries an evidence trail (ties to the evidence-pack discipline in `pentest-methodology.md`).
5. **Self-improvement with safeguards.** Learn from incidents, but never let an AI model autonomously rewrite production security policy without validation and rollback.

## 14. Incremental adoption roadmap

Build this incrementally — don't attempt all formations at once. Each phase is independently valuable.

| Phase | Build | Priority |
|---|---|---|
| 1 | **Chakravyuha** layered policy engine (the gateway + rings) | Critical |
| 2 | **Garudavyuha** distributed event detection + correlation | Critical |
| 3 | **Padmavyuha** application segmentation / zones | Critical |
| 4 | **Vajrayuha** critical-asset protection | Critical |
| 5 | **Suchimukha** zero-trust access paths | High |
| 6 | **Ardhachandravyuha** adaptive risk engine | High |
| 7 | **Makaravyuha** response orchestration | High |
| 8 | **Maya-Jaal** deception environment (with §9 safeguards) | Advanced |

**Recommended foundation order:** Chakravyuha (foundation) → Garudavyuha (intelligence) → Padmavyuha (segmentation) → Maya-Jaal (deception).

## Proposed engineering module structure (future product, for teams building the runtime)

If a team goes beyond design to build the runtime, the chat's suggested layout keeps it isolated from an assessment skill. This is a **target structure, not files in this skill** — the skill stays a Markdown + stdlib-Python assistant, and never ships a non-functional runtime claiming coverage it doesn't have:

```
architecture/vyuha/
  README.md · architecture.json
  chakravyuha/   perimeter · layered_policy · request_risk
  garudavyuha/   sensor_manager · event_collector · threat_correlation
  padmavyuha/    security_zones · segmentation · tenant_isolation
  vajravyuha/    asset_protection · secrets_manager · privileged_access
  suchimukha/    access_policy · api_authorization
  ardha_chandra/ adaptive_policy · risk_thresholds
  makaravyuha/   incident_orchestrator · response_engine
  maya_jaal/     deception_manager · honeypot_manager · isolation_manager
tests/vyuha/
```

The machine-readable spec of the formations, rings, zones, risk tiers and principles lives in [`../assets/vyuha-architecture.json`](../assets/vyuha-architecture.json) — load it to drive a design review, a gap analysis against the mapping in §11, or (for a team) to seed `architecture/vyuha/architecture.json`.
