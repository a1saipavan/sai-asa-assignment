# Prioritised security findings

## Scope and method

The assessment covers the FastAPI API, the shared-link feature, the Node.js notification service, Python and Node dependencies, the OCI image, and the Helm deployment templates. Four required scan categories were run:

- SAST: Bandit 1.9.4 — reports/sast.bandit.json
- Python SCA: pip-audit 2.10.1 — reports/sca.pip-audit.json
- Node SCA: npm audit — reports/sca.npm-audit.json
- Container and IaC: Trivy 0.77.0 — reports/container.trivy.json and reports/iac.trivy.json

The latest verified Security Scans pull-request run on December 8, 2026, scanned source commit `11179880feafb2b97b06e4b3e855192b882f0dea` ([security run](https://github.com/a1saipavan/sai-asa-assignment/actions/runs/47957690561)); the raw reports from that run were committed in follow-on report commit `30aa9b74a03c6dadf7fd1b104d08e8545523050e`. The workflow archives JSON reports for 90 days and commits updated report files on branch pushes. The report files in reports/ are the raw tool outputs; the findings below interpret them in the context of this application.

## Prioritised manual-review findings and remediations

| Finding | Source / scan type | Severity and rationale | Business impact in VulnTracker | Origin | Remediation / status |
|---|---|---|---|---|---|
| JWT verification accepted the none algorithm | Manual | Critical: unsigned tokens must never authenticate | An attacker could forge authenticated requests and view/change vulnerability records | Starter code | Fixed: accept only configured HS256 and require sub and exp |
| JWT signing key and database/internal API credentials were hardcoded | Manual / secret review | Critical: anyone with source access could reuse the credentials | Token forgery, database access, or internal service impersonation | Starter code | Removed from current source config; secret now required from environment/Key Vault. Historical copies still need rotation |
| Search query was interpolated into raw SQL | Manual / SAST | High: user input could alter SQL structure | Search could disclose or manipulate data outside its intended predicate | Starter code | Fixed with SQLAlchemy bound parameters and owner scoping |
| Scan retrieval and search lacked owner isolation | Manual | High: cross-tenant record access | One account could retrieve another customer's vulnerability details and remediation notes | Starter code | Fixed: owner_id filter on get/search; search output omits owner_id |
| Login logs included raw passwords | Manual / SAST | High: logs are widely retained and often broadly readable | A log-reader could obtain a reusable user credential | Starter code | Fixed: only the username is logged |
| API returned stack traces and exception details | Manual / SAST | High: internal details aid attack development | SQL, paths and application internals could be exposed to unauthenticated callers | Starter code | Fixed: generic 500 response; diagnostic detail stays server-side |
| CORS reflected arbitrary origins while allowing credentials | Manual | High: a hostile site could make credentialed browser requests | Customer API data could be exposed across origins | Starter code | Fixed: exact allowlist via ALLOWED_ORIGINS, empty by default |
| Notification management and dispatch endpoints had no authentication | Manual | High: any caller could register, inspect or remove webhooks and trigger delivery | Attackers could abuse customer webhook endpoints or suppress legitimate notifications | Starter code | Fixed: X-Service-Key required and compared in constant time; /health remains public |
| Notification service key was hardcoded | Manual / secret review | Critical: repository readers could impersonate the internal API | Unauthorized event injection and webhook administration | Starter code | Fixed in current config; key now comes from SERVICE_KEY / NOTIFY_API_KEY environment values |
| Webhook registration accepted arbitrary destinations and redirects | Manual | High: the service could become an SSRF proxy to internal endpoints | A registered webhook could target internal services or follow redirects to unintended hosts | Starter code | Fixed with HTTPS-only exact hostname allowlist, IP-literal rejection and redirects disabled. DNS rebinding remains an operational residual risk |
| Share token/password persistence | Manual | High: leaked share credentials expose findings | A leaked link or password would expose scan findings | New feature | Mitigated: 256-bit random token, SHA-256 digest stored, PBKDF2 password hash, 24-hour expiry, owner validation, cache prevention and deletion revocation |
| Share password is accepted in a GET query parameter by the required API contract | Manual | Medium residual risk: URLs can appear in browser/proxy/monitoring logs | A protected report password could be retained outside the application | New feature / contract constraint | HTTPS required; Uvicorn access logs disabled in the container. Redact query strings at ingress/APM; replace with a POST exchange in a future API revision |
| Public password verification has no distributed rate limiter | Manual | Medium residual risk: PBKDF2 is deliberately CPU-intensive | Repeated guessing could consume API resources | New feature | Require ingress/WAF throttling and add a shared rate limiter before production |
| SQLite is single-replica and single-volume | Manual / IaC | Medium availability/scalability limitation | A volume failure or database lock can interrupt scan operations | Deployment design | Helm chart enforces one replica; migrate to managed PostgreSQL with backup/restore and HA before scaling |
| Helm image registry remains a placeholder | Trivy IaC KSV-0125 | Medium: scanner cannot establish that the configured registry is trusted | Deployment could pull an image from an unapproved source if the placeholder is not replaced | Deployment artifact | Replace with the organisation's trusted registry and immutable image digest before deployment |

## Actual scanner results

| Tool | Scan type | Report | Result on latest scan |
|---|---|---|---|
| Bandit 1.9.4 | SAST | reports/sast.bandit.json | 0 findings; no HIGH, MEDIUM or LOW issues returned |
| pip-audit 2.10.1 | Python SCA | reports/sca.pip-audit.json | 0 known advisories across 29 resolved dependencies |
| npm audit | Node SCA | reports/sca.npm-audit.json | 0 advisories (0 info, low, moderate, high or critical) after updating axios, express, uuid and overriding proxy-addr to 2.0.8 |
| Trivy 0.77.0 | Container | reports/container.trivy.json | 0 OS/library vulnerabilities and 0 detected secrets in the Alpine 3.24.4 image |
| Trivy 0.77.0 | IaC | reports/iac.trivy.json | 1 MEDIUM: KSV-0125, trusted-registry check for the Helm image reference; no HIGH/CRITICAL misconfigurations |

The security workflow gate passed for source commit `9bdb222efc9a5348069ed7f1805f2075db20027e`; a later commit only persisted the resulting raw JSON reports. The CI workflow separately passed the Python API suite, Node notification suite using `npm ci`, and Helm 4.3.3 lint/template validation. It also ran a container smoke test that checked `/health` and Docker's `healthy` status. The security gate blocks HIGH SAST issues, any Python dependency advisory, HIGH/CRITICAL Node advisories, and HIGH/CRITICAL container or IaC issues. The remaining MEDIUM trusted-registry finding is documented and must be resolved by replacing the placeholder with the approved production registry and digest. A passing gate does not waive that deployment prerequisite.

## Important interpretation

A clean scan is evidence about the tested commit and scanner databases at run time; it is not proof that the service is vulnerability-free. Historical Git secrets require rotation even though current files and the container scan no longer contain them. Webhook destination allowlists require operational ownership and monitoring, and the Helm chart has not been installed into a live AKS cluster in this task.
