# Remediation plan and residual risk

## Completed code remediations

| Priority | Finding | Action taken | Verification |
|---|---|---|---|
| Critical | JWT accepted an unsigned `none` algorithm | JWT decoder now accepts only the configured HS256 algorithm and requires `sub` and `exp` | Python API regression suite |
| Critical | Hardcoded JWT key and service/database credentials in source | Removed them from the application config; signing key is mandatory from environment/secret manager | Application import fails closed without a 32+ character key; Bandit/Trivy secret reports |
| High | SQL injection in scan search | Replaced string interpolation with SQLAlchemy bound parameters | Search test includes SQL metacharacters |
| High | Cross-user scan IDOR and search exposure | Enforced owner_id in scan retrieval and search queries | API ownership tests |
| High | Login passwords written to logs | Removed password values from all login log statements | Manual code review and test logs |
| High | Verbose exception details returned to clients | Return generic HTTP 500 response; retain server-side diagnostic logging without request query strings | API error response review |
| High | Arbitrary credentialed CORS reflection | Use explicit comma-separated `ALLOWED_ORIGINS`; empty by default | Middleware config review |
| High | Optional notifications always made an outbound request | Notifications are disabled unless `NOTIFY_SERVICE_URL` is explicitly set | Unit and source review |
| High | Shared links stored raw in DB | Store only a SHA-256 token digest; use 256-bit random token | Share model and tests |
| High | Share password stored unsafely | Salted PBKDF2-HMAC-SHA256, constant-time comparison, 8–128 character validation | Share password tests |
| High | Public response could reveal internal owner ID or be cached | Dedicated response model, `no-store`, `noindex`; links revoked when scan deleted | Public share tests |
| Medium | Unbounded list/search inputs | Pagination and search have bounds | API validation |

## Residual risks requiring deployment/operations work

1. **Secrets committed in historical Git commits (Critical until verified).** Removing values from the current working tree does not erase old commits. Rotate any historical JWT signing keys, DB passwords and API keys immediately; verify downstream copies and logs; then decide whether to rewrite Git history with all collaborators coordinated. A history rewrite is intentionally not performed automatically because it changes commit identities and can disrupt other clones.
2. **URL query password (Medium).** The assignment contract requires a password query parameter. HTTPS is mandatory outside localhost. The container disables Uvicorn access logging; the ingress, gateway, APM, CDN and browser telemetry still must be configured to omit query strings. Effort: gateway log policy and an integration test. Longer-term fix: accept a POST password exchange and issue a short-lived session token.
3. **No distributed rate limiting (Medium).** PBKDF2 is computationally expensive by design. Add gateway/WAF request limits per source and token, plus a distributed Redis-backed limiter for password failures. Effort: one ingress policy plus application integration and load tests.
4. **SQLite / single-replica availability (Medium).** The chart is intentionally limited to one replica and uses Recreate strategy with a PVC. Move to managed PostgreSQL, automated backups, restore tests and HA before adding replicas or production workloads.
5. **JWT/session revocation (Medium).** Stateless access tokens remain valid until their 30-minute expiry if a user is disabled after token issuance. Add token versioning or a revocation store if immediate invalidation is required.
6. **Notification egress is disabled by default (Low/Medium functionality trade-off).** If the notification service is needed, set its internal URL and add a narrow egress policy for only its namespace/pod selector and port. Do not open general internet egress.
7. **Kubernetes NetworkPolicy enforcement varies (Medium).** Confirm the AKS CNI and policy engine enforce NetworkPolicy; validate allowed ingress and DNS with an actual cluster test. If not supported, use an enforcing CNI or Azure network controls.

## Acceptance criteria before production

- Confirm all old hardcoded values are rotated and absent from deployed secrets.
- Latest SAST, SCA, image and IaC reports contain no untriaged HIGH/CRITICAL findings.
- The Azure Key Vault ExternalSecret reports Ready=True; no secret value appears in pod specs, ConfigMaps, Helm release values or logs.
- HTTPS ingress and query-string redaction are verified from captured gateway logs.
- NetworkPolicy tests prove only the ingress controller can reach the API and only cluster DNS is permitted outbound.
- Restore a database backup in a separate environment and verify scan/share data integrity.
- Add rate limiting, audit events, metrics and alerting before exposing the public share endpoint.
