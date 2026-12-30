# GhostWires: controlled detection-accuracy benchmark

**Date:** 30 December 2026
**Baseline:** `cb59cedb2825e98a343e294d7a2b68676ba6962e` (merged red-team PR #4)
**Scope:** passive response observations, basic HTTP header hygiene, DNS mail-record interpretation and CPE applicability. No real sites, account data, payloads, or live feeds were contacted. This is a developer-authored controlled benchmark, not an independently labelled evaluation or a claim of production exploitability.

## Recorded results

| Stage | Cases passed | Correct positive observations | False alarms | Missed observations | Coverage/state mismatches |
|---|---:|---:|---:|---:|---:|
| Frozen corpus on main | 74 / 83 | 47 | 8 | 1 | 0 |
| First remediation, additional challenge (before its fixes) | 18 / 25 | 12 | 3 | 3 | 4 |
| Final candidate, original corpus | 83 / 83 | 48 | 0 | 0 | 0 |
| Final candidate, additional challenge | 25 / 25 | 15 | 0 | 0 | 0 |

The initial corpus yielded 85.45% precision and 97.92% recall on the labelled positive observations. The first-remediation challenge yielded 80% precision and 80% recall. The final candidate has 63 expected positive observations and zero false or missed observations across these 108 **known, tuned synthetic cases**. Do not extrapolate these results to the public internet or a universal detection rate. No independent holdout was used after the second remediation.

## What was wrong and what changed

* Response classification (`server/assessment/detect.ts`): a product name in a title was enough to declare an exposed administration interface, even on documentation and access-denied pages. Require a successful response, recognisable title, and corroborating product UI or login structure. Example config embedded in HTML and repeated assignment names no longer count as raw environment disclosure. PHP source requires raw PHP opening syntax; PHP diagnostic pages require configuration/runtime markers rather than a mention of `phpinfo()` alone.
* Header classification (`server/headersAudit.ts`): unsafe inline styles were treated as an unsafe script policy, and unknown referrer policies received full presence credit. Evaluate recognised CSP directives, separate script/element/attribute rules, flag unqualified inline scripts or unsafe evaluation, and use the last recognised referrer-policy token. This remains a basic hygiene check, not a browser security proof.
* Advisory applicability (`server/assessment/technologyAdvisories.ts`): CPE AND configurations were flattened, producing candidate matches without the required OS or other conditions. Multi-operand conjunctions and unknown operators now produce incomplete evidence instead of an unqualified match. Independent OR branches may still establish a candidate; incomplete neighbouring branches remain visible. No new live feed or product coverage was added.

## Reproduce and inspect

```sh
npm ci --no-audit --no-fund
npm run test:benchmark
npm test
```

The runner verifies the corpus SHA-256, uses a fixed evaluation date, refuses `fetch` calls, evaluates the existing production functions with plain local inputs, and exits nonzero if any labelled case differs. The original corpus is frozen at SHA-256 `8a2c52c8dc548c3871ef63b319543a7800eaac7fd792227f41ab5bdd5785456d`; the additional challenge is frozen at SHA-256 `d942765f99003670e60fad0f6f32ee78823c91b68b1225a689ec3652d02e6366`. JSON reports include each case's expected/actual result, positive matches, false/missed observations and coverage comparison. CI saves fresh results as artifacts; the checked-in [original baseline](evidence/accuracy-benchmark/baseline-main.json) and [first-remediation challenge](evidence/accuracy-benchmark/challenge-first-remediation.json) retain failed cases. The latter was a working-tree snapshot, not a separately committed revision. Candidate reports also record the four exact implementation file hashes.

Precision = matched positive observations / all returned positive observations. Recall = matched positive observations / all expected positive observations. Missing/weak header states count as distinct positive observation types. CPE `match` means version-applicability candidate, not confirmed vulnerability. DNS unknown states are tested separately from missing records. The aggregate combines several decision types and is descriptive of this corpus only; each group is also shown separately. Negative cases include known benign and deliberately incomplete inputs, not proven-secure sites. A case passes only when all exact expected values match. User-facing reports must preserve uncertainty, sources and limitations.

## Still outstanding

The benchmark does not test arbitrary sites, full browser CSP enforcement, all DNS permutations, all software versions or data feeds, exploitability, live TLS/CT/Wayback, physical user workflows or the production deployment. The next credible accuracy claim needs a separate, independently labelled authorised test set which is not used to tune detection rules. Keep its labels hidden from implementation until scoring.
