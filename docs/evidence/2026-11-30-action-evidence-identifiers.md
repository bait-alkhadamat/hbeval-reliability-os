# Action evidence identifiers, November 30, 2026

The [production binding record](2026-11-28-production-binding-and-carrier.md) verifies the observed read path from the deployed gateway to the Supabase project referenced by the Vercel client. The [scope digest results](2026-11-29-scope-digests.md) establish the baseline for this check.

On [a38b406](https://github.com/bait-alkhadamat/hbeval-reliability-os/commit/a38b406f339f7b9390f822df751fe56221f6311b), refund and shipment assessment both returned APPLIES when the recorded and observed receipts were both whitespace or both the integer 7. A missing, blank or non-string required-test identifier gave RETEST. These cases can be reproduced using the added test module with the baseline implementation.

The assessors now require nonblank strings for both identifiers before comparing scopes. Identifiers are compared exactly. A complete record naming a different test still requires RETEST. A missing or malformed identifier produces UNKNOWN even when the candidate scope also changed. The change addresses assessment of supplied evidence. The caller remains responsible for obtaining the receipt from the independent tool ledger.

## Isolated verification

Python 3.12.14 and pytest 9.2.0. The isolated directory contained the two source modules and the focused test files listed below. Payment and carrier ledgers were local fixtures.

| Run | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Existing tests at the baseline | 40 | 0 | 0 |
| Added tests against the baseline | 6 | 12 | 0 |
| Combined tests after the change | 58 | 0 | 0 |

The combined run also passed the eight previously registered subtests. The new cases are development regressions. To reproduce the combined run from the repository root with Bash:

```bash
python -m pytest -q --noconftest tests/test_{action_evidence_identifiers,action_scope_digest,refund_dispatch,refund_evidence,refund_waiting_worker,refund_worker_restart,registered_cases,shipment_carrier_restart,shipment_evidence}.py
```
