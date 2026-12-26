# Threat Modeling (Secure by Design)

Threat modeling finds design flaws **before** code exists, which is where the cheapest and most serious security wins are (OWASP A06 Insecure Design). Use it at design/architecture review, for a new feature or system, or when an enterprise asks "is this secure by design?" It complements the find-the-bug work in the rest of the skill.

Four questions (the Shostack frame): **What are we building? What can go wrong? What are we going to do about it? Did we do a good job?**

## 1. Model the system (data-flow diagram)
Draw the components, data stores, and the flows between them, then mark **trust boundaries** (where data crosses from less-trusted to more-trusted: internet→app, app→DB, tenant→tenant, user→admin, app→third-party/LLM). Threats cluster on boundaries. Note where sensitive data (PII, payment, secrets, ePHI) lives and travels — this also feeds `mappings/compliance.md`.

## 2. Enumerate threats with STRIDE
Per element/flow, ask which of these apply:

| STRIDE | Threat | Property violated | This skill |
|---|---|---|---|
| **S**poofing | Pretending to be another user/service | Authentication | `auth-session-testing.md` |
| **T**ampering | Modifying data/requests/code | Integrity | `exploitation-methodology.md` (injection), supply chain |
| **R**epudiation | Denying an action, no audit trail | Non-repudiation | logging/`hardening-checklist.md` §Detection |
| **I**nformation disclosure | Leaking data | Confidentiality | IDOR/BOLA §7, secrets, SSRF, info leakage |
| **D**enial of service | Exhausting resources | Availability | `attack-surface-catalog.md` §DoS; rate/cost limits |
| **E**levation of privilege | Gaining unauthorized rights | Authorization | BFLA, auth bypass, mass assignment |

For AI/agent features add **LLM/agent threats** (prompt injection, excessive agency, data leakage) from `ai-llm-security.md` and `defending-against-ai-attack-agents.md`; map to MITRE ATLAS.

## 3. Decide what to do (per threat)
**Mitigate** (add a control), **eliminate** (remove the feature/flow), **transfer** (e.g. offload card data to a PCI provider), or **accept** (risk owner signs off — see `vulnerability-management.md`). Prefer design-level mitigations (the right boundary, least privilege, deny-by-default) over bolt-on filters. Each mitigation becomes a requirement/test.

## 4. Validate
Turn mitigations into **abuse cases and tests**: the two-account BOLA test, the parallel-request race test, the injection red-team set, etc. (`exploitation-methodology.md`, `business-logic-and-chaining.md`, `pentest-methodology.md`). Re-model when the design changes materially.

## Lightweight workflow (fits a sprint)
1. 1–2 page DFD of the feature + trust boundaries.
2. One STRIDE pass per boundary; write threats as "an attacker can … because …".
3. Rank by impact × likelihood; pick mitigations; file the top ones as security requirements/stories.
4. Keep the model in the repo next to the design doc; update it when the architecture shifts.

## Methods & references
STRIDE (per-element), **PASTA** (risk-centric, heavier), **LINDDUN** (privacy threats — pairs with GDPR in `mappings/compliance.md`), and **attack trees** for a specific high-value asset. Tools: OWASP Threat Dragon, Microsoft Threat Modeling Tool, or just a diagram + this checklist. Scales from a whiteboard to an enterprise ARB (architecture review board) gate in `devsecops-integration.md`.
