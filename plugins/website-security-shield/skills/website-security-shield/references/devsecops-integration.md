# DevSecOps / Secure-SDLC Integration

Enterprises don't audit once; they build security into the pipeline so every change is checked automatically. This is how to **shift left** and wire the skill's checks into a secure SDLC. Use it when the context is CI/CD, "automate this," a platform/DevSecOps team, or secure-by-default engineering.

## Security gates across the SDLC
| Stage | Control | This skill / tools |
|---|---|---|
| **Design** | Threat model; security requirements; ARB gate | `threat-modeling.md` |
| **Code (IDE/local)** | Pre-commit secret scan, linters | gitleaks/trufflehog; `code_scan.py` |
| **Commit / PR** | SAST, SCA (deps), secret scan, IaC scan; branch protection + required review | Semgrep/CodeQL, `npm audit`/`pip-audit`/osv-scanner, `code_scan.py --sarif`, trivy/checkov |
| **Build** | Pin deps/actions to SHAs, SBOM, artifact signing | `infrastructure-and-cloud.md` §CI/CD |
| **Test / staging** | DAST against staging, `site_check.py`, auth/authz tests | `site_check.py`, `pentest-methodology.md` (scoped) |
| **Release** | Policy gate (fail on new Critical/High), approvals | policy-as-code below |
| **Runtime** | WAF, rate/cost limits, logging, agent-attack detection | `hardening-checklist.md`, `defending-against-ai-attack-agents.md` |
| **Operate** | Vuln management, SLAs, re-scan, incident response | `vulnerability-management.md`, `incident-response.md` |

## Pre-commit (catch it before it's committed)
A `.pre-commit-config.yaml` with gitleaks (secrets), a linter, and optionally `code_scan.py` on changed files. A secret caught here never enters git history (and never needs rotating).

## CI security gate (GitHub Actions sketch)
Run on every PR, upload SARIF to code scanning, and **fail the build on new Critical/High**:
```yaml
# .github/workflows/security.yml (illustrative)
on: [pull_request]
jobs:
  appsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Secret + risky-pattern scan (SARIF)
        run: python scripts/code_scan.py . --sarif > results.sarif
      - name: Upload to code scanning
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: results.sarif }
      - name: Dependency audit
        run: pip-audit -r requirements.txt   # or npm audit --omit=dev / osv-scanner -r .
      # Add Semgrep/CodeQL (SAST), trivy/checkov (IaC), and a gate step that
      # fails the job when a new Critical/High finding is introduced.
```
Keep gates **fast and low-false-positive** or developers route around them. Start in warn mode, fix the baseline, then enforce — same as rolling out a CSP.

## Policy as code
Express "no new Critical/High may merge," "secrets block the build," "IaC must pass checkov" as code the pipeline enforces (OPA/Conftest, or the tool's own gate). Pair with **branch protection** + required reviews + CODEOWNERS so gates can't be bypassed. This is the SOC 2 CC8 / ISO A.8.25 change-management control in practice.

## The toolchain (by class)
- **SAST** (code): Semgrep, CodeQL. **SCA** (deps): `pip-audit`, `npm audit`, osv-scanner, Dependabot/Renovate. **Secrets**: gitleaks, trufflehog, GitHub push protection. **IaC/containers**: trivy, checkov, tfsec. **DAST** (running app): OWASP ZAP baseline, `site_check.py`. See `tooling-and-labs.md` for the pentest-side tooling.

## Culture (what actually makes it stick)
Secure **defaults/paved roads** (a hardened framework template beats a hundred lint rules), security champions in each team, blameless post-incident learning, and feeding recurring finding-classes back into the paved road so they stop appearing. Metrics live in `vulnerability-management.md`.
