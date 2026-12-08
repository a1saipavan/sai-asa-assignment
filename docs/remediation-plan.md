# Remediation plan and residual risk

## Completed high/critical remediations

| Priority | Finding | Action taken | Verification |
|---|---|---|---|
| Critical | JWT accepted unsigned none algorithm | Restrict decoder to HS256 and require sub and exp | Python API CI tests passed |
| Critical | Hardcoded JWT/database/internal service secrets | Remove from current source; require environment key and provide Key Vault External Secrets integration for AKS | Fail-closed config; Bandit and Trivy reports clean. Historical rotation remains outstanding |
| High | SQL injection in search | SQLAlchemy bound parameters; no interpolated SQL | Regression test with SQL metacharacters |
| High | Cross-user scan IDOR/search exposure | Filter all scan read/search paths by authenticated owner | Cross-user and search-scope tests |
| High | Passwords written to logs | Remove secret values from login log statements | Source review and Python tests |
| High | Verbose error responses | Generic 500 response, no stack or exception details in HTTP body | API review and CI |
| High | Arbitrary credentialed CORS reflection | Exact origin allowlist, empty by default | Middleware configuration review |
| High | Unauthenticated notification endpoints | Require environment-driven service key using constant-time comparison | Node tests for unauthenticated requests |
| Critical | Hardcoded notification key | Replace source literal with SERVICE_KEY and NOTIFY_API_KEY environment configuration | Source review; clean current image |
| High | Webhook SSRF and redirect abuse | HTTPS-only exact host allowlist, no IP literal, disable Axios redirects and bound request/response sizes | Node regression tests for HTTP, loopback and unapproved hosts |
| High | Raw share token/password persistence | Random 256-bit token; store only SHA-256 digest; PBKDF2-HMAC-SHA256 salted password hash | Public-link, password, expiry and storage tests |
| High | Share data leakage/caching | Dedicated public schema excludes owner_id, no-store/noindex headers, delete revokes links | Shared-link regression tests |
| Medium | Unbounded list/search input | Bound pagination and search length | API validation tests |

## Verification results

Latest complete GitHub Actions pull-request validation on December 8, 2026, for source commit `9bdb222efc9a5348069ed7f1805f2075db20027e` ([CI](https://github.com/a1saipavan/sai-asa-assignment/actions/runs/47957065080), [security scans](https://github.com/a1saipavan/sai-asa-assignment/actions/runs/47957064999)); raw reports were persisted in follow-on commit `30aa9b74a03c6dadf7fd1b104d08e8545523050e`:

- Python API tests: passed
- Notification service tests: passed using `npm ci` from the committed lockfile
- Docker image smoke test: passed (`/health` returned OK and Docker health status became `healthy`)
- Helm chart lint and template render: passed with Helm 4.3.3
- Bandit SAST: 0 findings
- pip-audit: 0 known Python dependency advisories across 29 dependencies
- npm audit: 0 Node dependency advisories
- Trivy container: 0 vulnerabilities and 0 secrets in the tested image
- Trivy IaC: 1 MEDIUM trusted-registry configuration warning; no HIGH/CRITICAL IaC finding
- Security workflow gate: passed

Raw JSON is committed under `reports/` and uploaded as a 90-day Actions artifact. The current-head scan artifact is attached to the linked workflow run.

## Residual risks and remaining actions

1. **Historical secrets in Git history (Critical until rotated).** Removing hardcoded values from current files does not invalidate previous commits or deployments. Rotate the former JWT signing secret, database password, notification API key and any copied credentials; review logs and downstream copies. Consider a coordinated Git history rewrite only after rotation and team coordination. Do not reuse the historical values.
2. **Medium IaC trusted-registry warning.** The Helm image value is deliberately a placeholder because no production registry namespace was supplied. Before deployment, replace it with the organisation-approved registry, publish the built image, and pin the immutable digest. Rerun Trivy config/image scans against the resolved deployment values.
3. **Password query parameter (Medium).** The assignment contract requires GET /share/{token}?password=.... Use HTTPS, disable query-string logging at ingress, proxy, APM and CDN, and avoid copying full URLs into tickets. Longer term, implement a POST password exchange that issues a short-lived access session.
4. **No distributed share-password throttling (Medium).** Add per-source/per-token rate limiting at ingress and a distributed application limiter. Test lockout/abuse behavior before public use.
5. **Webhook DNS rebinding risk (Medium).** Exact hostname allowlisting, HTTPS and disabled redirects reduce SSRF exposure, but an allowlisted hostname whose DNS answers change to a private address could still be abused. For production, resolve and validate all A/AAAA answers against private, loopback, link-local and metadata ranges at registration and dispatch, pin the validated destination or use a controlled outbound proxy, and revalidate DNS changes.
6. **SQLite single-replica availability (Medium).** Helm enforces one replica with a ReadWriteOnce PVC and Recreate strategy. Before scale-out or HA, migrate to managed PostgreSQL, configure backups, and run restore drills.
7. **Notification persistence (Medium).** The Node service keeps webhook registrations in memory, so they are lost on restart and are not shared across replicas. Add a durable store and transactional delivery/outbox model before production.
8. **NetworkPolicy enforcement (Medium).** Verify the selected AKS CNI/network-policy engine enforces Kubernetes NetworkPolicy in the actual cluster. Test ingress controller access and DNS egress; the chart intentionally disables arbitrary egress and notifications by default.
9. **Stateless JWT revocation (Medium).** A token issued before a user's account is disabled remains valid until its 30-minute expiry. Add token-version checks or a revocation store if immediate invalidation is required.

## Acceptance criteria before production

- Rotate all historical credentials and verify old values are no longer accepted.
- Replace Helm registry placeholder with an approved immutable image reference; rerun Trivy.
- Deploy into a non-production AKS namespace and verify Key Vault ExternalSecret is Ready.
- Verify HTTPS, gateway query redaction, and ingress/network-policy behavior from logs and connectivity tests.
- Add webhook DNS/IP validation, durable webhook storage, and distributed rate limiting.
- Migrate to managed PostgreSQL, enable backup retention and demonstrate restore.
- Keep SAST, SCA, container and IaC scans in CI; triage all new HIGH/CRITICAL findings before release.
