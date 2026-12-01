# Action evidence v1 scope validation, November 29, 2026

The [November 28 production read record](2026-11-28-production-binding-and-carrier.md) covers the platform and gateway binding. This change concerns the refund and shipment assessment functions on the [PR 26 baseline](https://github.com/bait-alkhadamat/hbeval-reliability-os/commit/cc02bee77c35f2f6194bddbb6890bd3b31c45538).

Both functions previously accepted matching, nonempty scope labels such as `latest` as APPLIES when the action and ledger receipt matched. Such labels cannot identify the tested dependency and condition versions. Both the recorded and candidate scope must now satisfy the lowercase SHA-256 representation produced by `dependency_scope`. A malformed scope yields UNKNOWN. Two different well-formed scopes with matching action and receipt still yield RETEST. The format check does not establish who produced the digest.

## Isolated results

Python 3.12.14 and pytest 9.2.0. Six existing action-contract test modules and their imported action_evidence.py were copied from the pinned baseline into a clean directory. Only these modules and the new regression were exercised. From an equivalent checkout, with pytest installed:

```sh
python -m pytest -q --noconftest tests/test_{refund_evidence,refund_waiting_worker,refund_worker_restart,registered_cases,shipment_evidence,shipment_carrier_restart,action_scope_digest}.py
```

| Run | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Existing contract tests on the baseline | 10 | 0 | 0 |
| New regressions alone on the baseline | 2 | 8 | 0 |
| Existing and new tests after the change | 20 | 0 | 0 |

The registered test also reported eight passing subtests before and after the change. New development cases cover five malformed values on each of two actions. Each candidate test checks both malformed scopes together, then one malformed side at a time. Two legacy fixtures now supply valid digest strings for their original APPLIES and RETEST scenarios. The frozen evaluation inputs are unchanged. No production requests or external tool effects were required.
