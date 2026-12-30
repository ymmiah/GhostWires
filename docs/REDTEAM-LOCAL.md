# GhostWires controlled defensive red-team acceptance

Scope: the compiled candidate, loopback-only HTTP, temporary SQLite and synthetic accounts; original pre-fix candidate 35693ff4579ea327656a1f01d40c8e87c5831e8a. The exercise explicitly excludes real customer systems/accounts, live provider APIs, production hosting, external data, denial-of-service load and unauthorised targets.

The test harness runs two isolated instances, provisions four synthetic role/tenant accounts, checks actual HTTP statuses and evidence integrity, and caps test requests. It never tries passwords repeatedly or contacts a real target. A separately bounded readiness loop verifies each local process starts. Temporary records are removed after closing test servers.

## Controls exercised
- Authentication and cookie attributes, missing/invalid/revoked sessions.
- Tenant isolation, viewer/analyst permissions, CSRF, cross-site requests, version and review guards, edited and foreign evidence receipts.
- Target protocol/scope, reserved network targets, missing owner proof, inventory authorisation, bounded crawl parameters, proxy and AI endpoint rejection.
- Malformed/oversized request handling, bounded per-client tracking and optional provider operation concurrency.
- Private database path safety including filesystem aliases; no public workspace database materialisation.
- Optional provider routing and response/stream bounds through mocked transport only.
- Existing deterministic tests for pinned DNS, redirect scope, decompression, CVE evidence, output escaping and secret redaction; hosted browser acceptance uses synthetic data, including actual A4 PDF generation.

The baseline revealed configuration-dependent private database path and development parser error handling problems. Additional provider routing, resource and preview boundaries were hardened. Exact reproduction is confined to the synthetic tests. This proves only the controls exercised; it is not an unrestricted production penetration test or assurance of zero vulnerabilities. The configured live deployment, infrastructure, external provider availability, independent benchmark/precision and current dependency advisory-feed scan remain separate acceptance tasks.

Run after building:
```bash
npm ci
npm run build
node --import tsx tests/redteam-local.mjs
npm test
npm run test:smoke
```

CI retains structured adversarial acceptance results alongside browser evidence. No network target is scanned by these tests.

Local verification (30 December 2026): 95 automated tests passed, 45/45 adversarial HTTP/control assertions passed, 41 scoped requests plus 10 readiness checks in the recorded run, production build and smoke passed. Hosted CI is the separate acceptance record for this revision. The 45 assertions include both successful authorised operations and intentionally rejected requests; they are not 45 vulnerabilities. A runtime dependency audit was attempted offline but had no independently confirmed fresh advisory database; its empty result is not proof of clean dependencies.
