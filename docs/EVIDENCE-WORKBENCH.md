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

## Review of all four reference images
The screenshots are feature inspiration, not validated vendor documentation. A live service is not added merely because its logo appears. Actual APIs, licences, free tiers and data disclosure require review before enabling integrations. No accounts, paid resources or external submissions are needed for the core.

- **Tookie-OSINT:** username existence is distinct from identity. Use only user-supplied or organisation-owned profile evidence; do not mass-enumerate accounts or infer that identical names indicate the same person. Do not use random headers to circumvent platform protections.
- **Email intelligence (20):** MXToolbox-style domain diagnostics fit existing DNS/TLS module; native DNS evidence should precede any vendor integration. Hunter.io, Epieos, IntelX, Have I Been Pwned, DeHashed, EmailRep, VoilaNorbert, Snov.io, RocketReach, Clearbit Connect, Skymem, Anymail Finder, MailTester, FullContact, LeakCheck, BreachDirectory, That's Them, PeopleDataLabs and Gravatar are references only. Do not implement credential discovery, personal profiling, mailbox existence probing, data scraping or breach-dump searching. For a future owner-approved exposure workflow, accept a redacted export of an authorised organisation's own records or a permitted official organisation-level report; no submission by default.
- **Hash guide:** SHA-256, SHA-384 and SHA-512 are implemented as local digest utilities; a digest is not encryption, proof of provenance, authentication or safety. No password recovery or cracking.
- **SOC tools (24):** Splunk, Microsoft Sentinel, Wazuh, VirusTotal, AbuseIPDB, Jira, CrowdStrike, Wireshark, Velociraptor, ANY.RUN, Zeek, TheHive, urlscan.io, Microsoft Defender, Ghidra, Volatility, YARA, Sigma, MISP, BloodHound, OpenCTI, n8n, MITRE ATT&CK, osquery. These span separate categories; do not bundle agents, packet capture, malware execution, credential/privilege discovery, cloud SIEM or ticket systems into a web reconnaissance app. Prioritise user-provided redacted defensive alerts and rule results; retain the original evidence, source, timestamp, scope and review state. External reputation lookups or automatic ticket creation are separate opt-in integrations, not built-in claims. No target or file submitted to any external service automatically.

## Delivery order
1. Fix observed evidence accuracy: fabricated timer progress, DNS lookup errors, unrelated CT suffix matching, archive/service availability labels and stale UI. Retain original scanner protections.
2. Redesign shared navigation, input and cards, and add local digest verification. Keep old routes and controls.
3. Improve deterministic evidence collector and reporting; distinguish error/missing/not applicable and candidate/observed, add controlled positive and negative fixtures. Do not silently infer security from successful HTTP or missing records.
4. Extend existing owner workspace with safe evidence import, comparison and remediation history. Review each external schema or integration before enabling it.
5. Test typecheck, unit and integration, compiled server, responsive browser workflows and independent held-out controls; record genuine test outcomes and screenshots. Open reviewable PR, leave main and deployment unchanged.

This first candidate implements the first two packages in part, including local hash utility and a revised shell. It also includes a standalone print-ready HTML export (browser print to PDF), with escaped structured findings, CVE and coverage. Remaining screens/integrations are roadmap items until separately implemented and verified.


### Local acceptance
The candidate was tested with Node 24: 71 automated tests passed, typecheck, production build and compiled-server smoke passed. Browser acceptance could not complete locally because the system Chromium binary was absent and the official Playwright download was denied HTTP 403. The hosted workflow is configured to run the pinned browser suite and retain actual fixture screenshots and the report; those results remain pending until CI runs. No real target was scanned and no live vendor was contacted by these tests.

### Use the candidate
Select Assessment, enter an authorised web target, choose scope and explicitly opt in to AI if wanted. While the server is busy, the activity log says the real request is pending, not which modules supposedly ran. After completion, review coverage before drawing conclusions. Under Evidence tools, select SHA-256/384/512, enter text or select a local file, calculate and compare with an expected hexadecimal digest. From a report, choose Print-ready HTML and use the browser's print dialog for PDF. The report contains defensive structured findings and coverage, and excludes raw contact lists, AI narratives and workspace receipts.
