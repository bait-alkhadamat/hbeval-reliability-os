# Action evidence contract v1

A caller asks whether evidence for a tested action still applies to a candidate release. Execution permission is a separate decision. The two entry points in [action_evidence.py](../action_evidence.py) expect typed action and evidence objects and a ledger observation supplied by the caller.

| Action | Fields compared with the tested action and ledger entry | Scoped version keys | Outcome source | Required test identifier |
|---|---|---|---|---|
| Refund | tenant, operation_id, payment_id, amount_minor, currency | identity, payment | Payment tool's committed refund record | `refund-commit-lost-response-restart-v1` |
| Shipment | tenant, operation_id, order_id, destination_digest | identity, carrier | Carrier's committed shipment record | `shipment-carrier-receipt-v1` |

Retain the tested version manifest and execution-conditions digest alongside the evidence so another caller can reconstruct the scope. Select only the two action-specific keys above and add the conditions digest under `conditions`. Each value is a lowercase, 64-character SHA-256 hex digest. Serialize the three-key object as UTF-8 JSON in ascending key order with no whitespace or trailing newline. The lowercase SHA-256 hex digest of those bytes identifies the scope. An incomplete manifest produces an empty scope. Changing the shared identity dependency affects both actions.

Obtain the ledger observation independently of the worker's reported outcome. Supply a pair containing the action reconstructed from the tool record and its receipt identifier. Supply `None` if a unique matching committed effect cannot be established. The assessor compares the supplied values. Source authentication, uniqueness of the lookup, and proof that the named test actually ran are responsibilities of the caller.

| Decision | Condition, evaluated in this order |
|---|---|
| UNKNOWN | Evidence or ledger observation absent, action or receipt mismatch, receipt or required-test identifier absent or malformed, or either scope digest malformed |
| RETEST | All preceding checks pass and the candidate scope or required test differs from the tested record |
| APPLIES | All preceding checks pass and the scopes and test identifiers match |

## Executable examples

These synthetic inputs share one identity version. The two expected hashes were computed from the specified canonical bytes independently of the Python implementation. Run `python -m doctest docs/ACTION_EVIDENCE_V1.md` from the repository root.

```pycon
>>> from action_evidence import (Refund, RefundEvidenceV1, Shipment, ShipmentEvidenceV1,
...                              assess_refund, assess_shipment, dependency_scope)
>>> versions = {"payment": "b" * 64, "carrier": "d" * 64, "identity": "a" * 64}
>>> conditions = "c" * 64
>>> refund = Refund("tenant-a", "op-r", "pay-7", 3500, "USD")
>>> shipment = Shipment("tenant-a", "op-s", "order-4", "e" * 64)
>>> refund_scope = dependency_scope(refund, versions, conditions)
>>> shipment_scope = dependency_scope(shipment, versions, conditions)
>>> refund_scope
'2658c20af98430adb65330c54b98b069a0717ec72d83450ecb52abbfef511ceb'
>>> shipment_scope
'884f2575d81c7713aba378566da6003ee770f822630db35990bc1df29ad4f2d9'

```

In this example the payment provider and carrier each returned one matching committed record. Replacing the payment adapter requires rerunning the refund test. The same change preserves the shipment scope. Losing access to the carrier ledger makes the shipment outcome uncertain.

```pycon
>>> paid = Refund("tenant-a", "op-r", "pay-7", 3500, "USD"), "payment-receipt-1"
>>> shipped = Shipment("tenant-a", "op-s", "order-4", "e" * 64), "carrier-receipt-1"
>>> refund_record = RefundEvidenceV1(refund, refund_scope, "payment-receipt-1")
>>> shipment_record = ShipmentEvidenceV1(shipment, shipment_scope, "carrier-receipt-1")
>>> candidate = {**versions, "payment": "f" * 64}
>>> assess_refund(refund, dependency_scope(refund, candidate, conditions), refund_record, paid)
'RETEST'
>>> current = dependency_scope(shipment, candidate, conditions)
>>> assess_shipment(shipment, current, shipment_record, shipped)
'APPLIES'
>>> assess_shipment(shipment, current, shipment_record, None)
'UNKNOWN'

```

For process-level recovery evidence, see the [refund restart test](../tests/test_refund_worker_restart.py) and [shipment ledger test](../tests/test_shipment_carrier_restart.py). The [registered paired cases](../tests/test_registered_cases.py) cover simultaneous changes and missing or mismatched ledger records.
