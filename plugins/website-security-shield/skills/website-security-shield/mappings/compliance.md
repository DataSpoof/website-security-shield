# Compliance Mapping

Enterprises report against audit frameworks, not just OWASP/ATT&CK. This maps the skill's coverage to the controls an auditor or GRC team cares about, so a finding can be tied to a compliance requirement and a remediation can be credited to a control. These are **coverage indicators to support an assessment**, not a certification or legal advice — scope and applicability are per-organization.

## PCI DSS 4.0 (card data)
| Requirement area | Req # | Coverage |
|---|---|---|
| Secure configuration / no defaults | 2 | `hardening-checklist.md`; `site_check.py` |
| Protect stored/transmitted data, strong crypto/TLS | 3, 4 | `hardening-checklist.md` §TLS/crypto |
| Secure software & change control (incl. payment-page scripts) | 6, 6.4.3, 11.6 | `code-audit-guide.md`; `attack-surface-catalog.md` §client (Magecart/SRI) |
| Strong authentication & MFA | 8 | `auth-session-testing.md`; `hardening-checklist.md` §Identity |
| Restrict access / least privilege (BOLA/BFLA) | 7 | `exploitation-methodology.md` §7 |
| Vulnerability management & scanning | 6.3, 11.3 | `vulnerability-management.md`; `pentest-methodology.md`; dependency audit |
| Penetration testing | 11.4 | `pentest-methodology.md` (+ signed scope) |
| Logging & monitoring | 10 | `hardening-checklist.md` §Detection; detection notes throughout |
| WAF / public-facing protection | 6.4.1 | `infrastructure-and-cloud.md` §WAF; `waf-and-filter-evasion.md` |

## SOC 2 (Trust Services Criteria)
| TSC | Coverage |
|---|---|
| CC6 Logical & physical access (authn, authz, least privilege) | `auth-session-testing.md`, `exploitation-methodology.md` §7, `hardening-checklist.md` §Identity |
| CC7 System operations (detection, monitoring, incident) | `hardening-checklist.md` §Detection, `defending-against-ai-attack-agents.md`, `incident-response.md` |
| CC8 Change management (secure SDLC) | `devsecops-integration.md` |
| CC3/CC4 Risk assessment & monitoring | `vulnerability-management.md`, `threat-modeling.md` |

## ISO/IEC 27001:2022 (Annex A)
| Control | Coverage |
|---|---|
| A.5.7 Threat intelligence | `attack-surface-catalog.md`, `defending-against-ai-attack-agents.md` |
| A.8.8 Management of technical vulnerabilities | `vulnerability-management.md`, dependency audit, `code_scan.py` |
| A.8.9 Configuration management | `hardening-checklist.md` |
| A.8.25–8.29 Secure development lifecycle, secure coding, security testing | `devsecops-integration.md`, `code-audit-guide.md`, `threat-modeling.md`, `pentest-methodology.md` |
| A.8.15 Logging / A.8.16 Monitoring | `hardening-checklist.md` §Detection |
| A.5.24–5.28 Incident management | `incident-response.md` |
| A.8.12 Data leakage prevention | `code-audit-guide.md` §secrets, `ai-llm-security.md` |

## GDPR / privacy (where personal data is processed)
| Article / theme | Coverage |
|---|---|
| Art. 32 Security of processing (encryption, confidentiality, resilience, testing) | `hardening-checklist.md`, `pentest-methodology.md`, `vulnerability-management.md` |
| Art. 25 Data protection by design & default | `threat-modeling.md`, `devsecops-integration.md` |
| Art. 33/34 Breach notification | `incident-response.md` §Notify |
| Data minimization in AI features / sub-processors | `ai-llm-security.md`, `mappings/nist-ai-rmf.md` |

## HIPAA Security Rule (if ePHI)
| Safeguard | Coverage |
|---|---|
| Access control & authentication (§164.312(a)/(d)) | `auth-session-testing.md`, `exploitation-methodology.md` §7 |
| Transmission security (§164.312(e)) | `hardening-checklist.md` §TLS |
| Audit controls (§164.312(b)) | `hardening-checklist.md` §Detection |
| Risk analysis & management (§164.308(a)(1)) | `vulnerability-management.md`, `threat-modeling.md` |
| Incident procedures (§164.308(a)(6)) | `incident-response.md` |

**Using this in a report:** add a "Compliance impact" line to high-severity findings — e.g. "unauthenticated order access → PCI DSS Req 7 / SOC 2 CC6.1 / ISO A.8.3 gap." It lets a GRC team route and prioritize the fix within their existing control framework.
