# GhostWires evidence workbench — upgrade roadmap

## Design and evidence requirements
Keep existing authorised public and DNS-verified owner assessment, safety scopes, session separation, no-key operation and existing API contracts. No unverified integration is presented as working, and no claim of perfect detection is made. A completed local test is not a live provider or production acceptance result. No people-search or credential collection.

### Ten-screen design direction
| Screen | Purpose | Acceptance evidence |
|---|---|---|
| Overview | Target, observed findings, advisory candidates, coverage and uncertainty first | No missing feed shown as zero; fixture and empty-state screenshots |
| New assessment | Clearly separate public and verified-owner checks; show scope and external sources | Limits, consent, cancellation and cross-origin tests |
| Findings | Severity, confidence, exact URL/source, CVE, fix and retest | Known positives, negatives, failed checks, escaped untrusted text |
| Technology inventory | Version evidence/conflicts; CVE applicability caveats | Exact and ambiguous version fixtures |
| Network and mail security | DNS/TLS and MX/SPF/DMARC/CAA facts with explicit unknown states | Successful absence vs failed lookup; null MX; malformed records |
| Public presence | Review organisation-owned links and owner-supplied account evidence | No inference that matching names belong to one person |
| Threat intelligence | Advisory/KEV evidence and source freshness; optional approved imports | Failed or stale feeds remain unknown; no live provider claim |
| Hash laboratory | Local SHA-256/384/512 creation and comparison | Independent known vectors, bounded local files, no upload |
| SOC workspace | Existing tenant-isolated reviews, evidence imports, comparison and retest | Tenant, role, redaction, provenance and retention tests |
| Reports and settings | Print-ready findings and coverage; privacy/connection status | Export escaping, redaction, provenance and real screenshots |

## Independent product requirements and originality

The reference material was used only to identify general defensive capabilities. This work uses native TypeScript, React, the browser Web Crypto standard and the existing GhostWires architecture. No external product source, prompts, signatures, datasets, branding, icons, screenshots or UI layouts were copied or installed in this increment. Keep the existing MIT licence and legally required dependency and research attribution; do not represent third-party packages, protocols or public datasets as our own. Descriptive names are not claims of trademark clearance; a commercial release should be separately reviewed.

- **Organisational presence review:** accept only owner-provided, redacted observations; matching usernames do not establish identity. No mass enumeration or identity profiling.
- **Mail posture:** existing native DNS collection checks advertised MX/SPF/DMARC/CAA with separate missing and unavailable states. No SMTP mailbox probing, personal contact enrichment, credential discovery or breach data extraction.
- **Hash laboratory:** local SHA-256/384/512 calculation and comparison; no upload, cracking or authenticity claim.
- **Indicator inspector:** local syntax inspection for standard IP/domain/HTTP(S)/SHA-digest indicators; URLs display origin only, credentials rejected. No reputation, ownership or safety inference.
- **Evidence register:** manually record scoped and redacted security alerts, configuration evidence, organisation presence, remediation and file integrity. Explicit human review state, timestamp, source and optional original digest. Bounded local JSON export/import with SHA-256 integrity check and fresh review on import. No live external sensor or autonomous action, no generic event execution, no raw credentials or breach data. Digest is not signature, provenance or proof of correctness.
- **Future SOC workflows:** controlled comparison and fix-and-retest of supplied organisation evidence; read-only local report and review. Endpoint agents, malware execution, broad network capture and unrelated enterprise incident systems are outside this website assessment scope.

## Delivery order
1. Fix observed evidence accuracy: fabricated timer progress, DNS lookup errors, unrelated CT suffix matching, archive/service availability labels and stale UI. Retain original scanner protections.
2. Redesign shared navigation, input and cards, and add local digest verification. Keep old routes and controls.
3. Improve deterministic evidence collector and reporting; distinguish error/missing/not applicable and candidate/observed, add controlled positive and negative fixtures. Do not silently infer security from successful HTTP or missing records.
4. Extend existing owner workspace with safe evidence import, comparison and remediation history. Review each external schema or integration before enabling it.
5. Test typecheck, unit and integration, compiled server, responsive browser workflows and independent held-out controls; record genuine test outcomes and screenshots. Open reviewable PR, leave main and deployment unchanged.

This first candidate implements the first two packages in part, including local hash utility and a revised shell. It also includes a standalone print-ready HTML export (browser print to PDF), with escaped structured findings, CVE and coverage. Remaining screens/integrations are roadmap items until separately implemented and verified.


### Local acceptance
The candidate was tested with Node 24: 71 automated tests passed, typecheck, production build and compiled-server smoke passed. Browser acceptance could not complete locally because the system Chromium binary was absent and the official Playwright download was denied HTTP 403. The hosted workflow is configured to run the pinned browser suite and retain actual fixture screenshots and the report. The prior candidate hosted run 52771786322 succeeded and retained five actual screenshots and one fixture report. New changes require a new run. No real target was scanned and no live vendor was contacted by these tests.

### Use the candidate
Select Assessment, enter an authorised web target, choose scope and explicitly opt in to AI if wanted. While the server is busy, the activity log says the real request is pending, not which modules supposedly ran. After completion, review coverage before drawing conclusions. Under Evidence tools, select SHA-256/384/512, enter text or select a local file, calculate and compare with an expected hexadecimal digest. From a report, choose Print-ready HTML and use the browser's print dialog for PDF. The report contains defensive structured findings and coverage, and excludes raw contact lists, AI narratives and workspace receipts.


The native evidence subviews are deliberately standalone and use no new dependencies or APIs. Test a malformed indicator, invalid digest, corrupt bundle, duplicated record ID, missing fields, personal/credential-like free text and a clean round trip before accepting. A locally imported bundle is not trusted as evidence of a confirmed issue: all review states reset to unreviewed. No data is persisted or transmitted by the tools, and raw strings must be manually redacted before entry. A malicious author can recompute an unsigned digest, so it is not an authentication mechanism.

Local validation for the native evidence workbench increment: 74 automated tests passed on Node 24, including strict evidence validation, bundle tampering, bounded data and indicator syntax controls. Browser acceptance is separately required on this revision.


## Native assessment workbench and original visual identity

The original cyber-console look is retained: green/cyan accent palette, grid background, subtle scanlines, animated title and actual waiting indicator. Evidence tables and long prose remain legible; no simulated module progress.

Six connected native workflows in the assessment's Evidence analysis tab:

1. **Root cause:** exact recorded asset, check ID, evidence, confidence, matching check coverage, advisory and recommended verification. A public response cannot establish source-code line, actual deployed configuration or compromise. Unproven root cause is explicitly unknown.
2. **Exposure map:** relationship cards from collected DNS response, pinned connection address, certificate and technology evidence. CT associations are not ownership, network topology or proof of current reachability; failed CT results omitted.
3. **Mail defence:** existing DNS MX/SPF/DMARC/CAA states, plus local inspection of supplied DKIM TXT record syntax. No email, DNS expansion, signature or public-key validation in this view.
4. **Fix tracker:** local, bounded SHA-256 checked comparison baseline, kept between scans in the tab or exported/imported. Exact same recorded origin, mode and earlier baseline time required; query-bearing or cross-origin assets rejected rather than silently normalised. Only previous and current completed exact response evidence plus recognised detector ID permits "not observed on recheck." Advisory absence is not remediation proof. New/unchanged observations and not-rechecked states remain explicit. Imported digest proves internal consistency, not origin/authenticity.
5. **Security timeline:** recorded scan and finding times, baseline observation, plus existing saved workspace reviews and native evidence register for separately imported human observations. Not a live endpoint telemetry or incident-occurrence feed.
6. **Report studio:** standalone escaped HTML print/PDF, full JSON export and comparable baseline results included in HTML. No raw contact data or AI narrative in the printable report.

Exact response coverage now records the response asset and treats blocked/error/non-success status as incomplete. No broad exploit checks were added. New fixture tests cover unknown provenance, same/different asset, failed rechecks, advisory absence, import tampering, DKIM syntax, and failed CT evidence.


## Deep core and output audit

The core review traced target input through scope validation, HTTP and DNS, TLS, response detectors, advisory matching, evidence grouping and the report/GUI. Corrected: public target and crawler cross-origin redirects block before connection; automatic sitemap candidates remain exact-origin; unreachable robots or excessive delay blocks crawling; DNS/CT uses exact host rather than an estimated parent domain; strict TLS inspection requires the already validated public IP; basic header validity uses exact recognised syntax and does not claim effective protection; unsupported relevant CPE constraints mark advisory coverage partial; missing coverage is unknown rather than zero; incomplete or non-HTML content does not acquire a confident accessibility score. No new live targets, external data submissions or scope expansion.

The scanner remains bounded observational assessment, not source-code analysis or a complete vulnerability scanner. Advisory matching cannot establish dispatch/runtime use or exploit prerequisites; no detection-accuracy percentage is claimed. The browser suite prints a genuine A4 synthetic fixture PDF via the actual production report and verifies it is a PDF; genuine screenshots and reports are retained as CI artifacts.

Additional privacy checks: AI fact digest excludes raw contacts and page text, uses unavailable states rather than zero counts, and masks common email/credential patterns; optional AI remains advisory only. Automatic image previews and vision requests remain same-origin, links accept HTTP(S) without URL credentials, and truncated/non-raster proxy output is not treated as a valid image. No live AI provider was exercised.

Local deep-review validation: 89 deterministic automated tests, typecheck, production build and compiled-server smoke. Tests use synthetic or mocked inputs; this is not an independent live vulnerability recall/precision study. The preceding six-workflow candidate hosted run 52774591326 passed and its genuine desktop/mobile artifacts were visually inspected. This hardened revision requires its own hosted run and PDF review.
