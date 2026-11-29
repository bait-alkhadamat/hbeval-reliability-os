"""Only a complete v1 scope can establish whether earlier evidence transfers."""
from dataclasses import replace

import pytest

from action_evidence import (
    Refund, RefundEvidenceV1, Shipment, ShipmentEvidenceV1,
    assess_refund, assess_shipment, dependency_scope,
)


@pytest.mark.parametrize("action,evidence_type,assess", [
    (Refund("a", "r", "p", 1, "USD"), RefundEvidenceV1, assess_refund),
    (Shipment("a", "s", "order", "d" * 64), ShipmentEvidenceV1, assess_shipment),
])
@pytest.mark.parametrize("invalid", ["latest", "a" * 63, "g" * 64, None, 17])
def test_invalid_scope_is_unknown(action, evidence_type, assess, invalid):
    versions = {"identity": "a" * 64, "payment": "b" * 64, "carrier": "c" * 64}
    valid = dependency_scope(action, versions, "e" * 64)
    entry = (action, "receipt")
    evidence = evidence_type(action, valid, "receipt")
    malformed = replace(evidence, scope_digest=invalid)

    assert assess(action, invalid, malformed, entry) == "UNKNOWN"
    assert assess(action, valid, malformed, entry) == "UNKNOWN"
    assert assess(action, invalid, evidence, entry) == "UNKNOWN"
