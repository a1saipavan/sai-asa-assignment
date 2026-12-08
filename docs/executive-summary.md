# Executive Summary

## Overall security posture

VulnTracker started as an internal prototype with weaknesses that could expose vulnerability records, credentials and internal services. The review has reduced the most direct application risks: user access is scoped to each owner's scans, search uses bound SQL parameters, passwords are no longer written to logs, JWT verification rejects unsigned tokens, and secrets are no longer embedded in the current source configuration. Shared links use high-entropy random tokens, expire after 24 hours, support optional password protection, and avoid storing raw tokens or passwords. The notification service now authenticates internal management/dispatch calls and restricts registered webhook destinations.

The latest automated checks on December 8, 2026, passed for source commit `11179880feafb2b97b06e4b3e855192b882f0dea` ([CI](https://github.com/a1saipavan/sai-asa-assignment/actions/runs/47957690067), [security scans](https://github.com/a1saipavan/sai-asa-assignment/actions/runs/47957690561)). Bandit, pip-audit, npm audit and the Trivy container scan reported no findings/advisories. The container smoke test reached healthy, and Helm lint/template rendering passed. Trivy IaC reported one MEDIUM trusted-registry warning because the Helm image repository is still a placeholder. This is a stronger code baseline, but it is not yet a production approval: historical credentials must be rotated and deployment-specific controls still need live-cluster validation.

## Three most important residual risks

1. **Previously committed credentials.** Old secrets may still exist in Git history and in deployed systems. They must be rotated and verified in every environment. Removing them from the current files does not revoke them.
2. **Public sharing and webhook abuse.** Passwords are currently supplied as URL query parameters by assignment contract, which may expose them to URL logging. The public share endpoint also needs distributed rate limiting. Webhook host allowlisting reduces SSRF risk but needs DNS/IP validation to protect against DNS rebinding.
3. **Availability and deployment readiness.** The chart uses one SQLite replica; webhook registrations are in memory; the registry value is a placeholder; and AKS NetworkPolicy/Key Vault integration has not been tested in a live cluster. A production service needs managed PostgreSQL, durable webhook storage, verified secret sync, approved registry pinning, backups and network tests.

## Recommended next steps

- Rotate the former JWT, database and notification keys. Check historical commits, downstream copies and logs before production exposure.
- Replace the Helm image placeholder with an approved registry and immutable digest; rerun IaC and image scans.
- Deploy first into non-production AKS. Verify the ExternalSecret, TLS, ingress query-string redaction and NetworkPolicy enforcement.
- Add webhook DNS/IP validation and persistent webhook storage; add rate limits for password-protected shares.
- Migrate SQLite to managed PostgreSQL before scaling; configure encrypted backups and recovery drills.
- Continue SAST, SCA, container and IaC scanning on every change, and triage new findings in context.

## Decision

**Suitable for controlled non-production validation after historical secret rotation. Not approved for unrestricted production exposure until the registry warning and operational controls above are resolved.**
