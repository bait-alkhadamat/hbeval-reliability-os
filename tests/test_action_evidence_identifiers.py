"""Missing identifiers cannot support reuse or a scoped retest decision."""
from dataclasses import replace

import pytest

from action_evidence import (
    Refund, RefundEvidenceV1, Shipment, ShipmentEvidenceV1,
    assess_refund, assess_shipment, dependency_scope,
)


@pytest.fixture(params=["refund", "shipment"])
def example(request):
    if request.param == "refund":
        action = Refund("tenant", "refund-1", "payment-1", 100, "USD")
        evidence_type, assess = RefundEvidenceV1, assess_refund
    else:
        action = Shipment("tenant", "ship-1", "order-1", "d" * 64)
        evidence_type, assess = ShipmentEvidenceV1, assess_shipment
    versions = {"identity": "a" * 64, "payment": "b" * 64, "carrier": "c" * 64}
    scope = dependency_scope(action, versions, "e" * 64)
    return action, scope, evidence_type(action, scope, "receipt-1"), assess


@pytest.mark.parametrize("field", ["ledger_receipt", "required_test"])
@pytest.mark.parametrize("invalid", [None, "", " \t", 7])
def test_missing_identifier_is_unknown(example, field, invalid):
    action, scope, evidence, assess = example
    incomplete = replace(evidence, **{field: invalid})
    entry = (action, incomplete.ledger_receipt)
    assert assess(action, scope, incomplete, entry) == "UNKNOWN"
    assert assess(action, "f" * 64, incomplete, entry) == "UNKNOWN"


def test_different_identified_test_requires_retest(example):
    action, scope, evidence, assess = example
    entry = (action, evidence.ledger_receipt)
    assert assess(action, scope, evidence, entry) == "APPLIES"
    previous = replace(evidence, required_test="previous-test-id")
    assert assess(action, scope, previous, entry) == "RETEST"
