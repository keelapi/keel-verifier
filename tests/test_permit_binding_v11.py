"""Permit binding v11: Keel signs that a replay receipt was recorded with the decision."""

import json
from pathlib import Path

import pytest

import permit_binding_v11_vectors
from keel_verifier.canonical.permit_binding import canonical_binding_payload_v11
from keel_verifier.verifier import _adjudicate_permit_decision_v1, _permit_decision_context_view

VECTORS = Path(__file__).parent / "vectors" / "permit_binding_v11" / "vectors.json"
DATA = json.loads(VECTORS.read_text())


def test_vectors_are_reproducible():
    assert VECTORS.read_bytes() == permit_binding_v11_vectors.render()


@pytest.mark.parametrize("case", DATA["cases"], ids=lambda case: case["name"])
def test_v11_vectors(case):
    claim = _adjudicate_permit_decision_v1(
        export_document={"permit_decision": case["evidence"]}, key_manifest_source=None,
        expected_public_key=DATA["public_key"],
    )
    [subject] = claim.subjects
    expected = case["expected"]
    assert (subject.verdict, subject.reason_code) == (expected["verdict"], expected["reason_code"]), subject.message
    if expected["verdict"] == "supported":
        view = _permit_decision_context_view(case["evidence"]["canonical_payload"])
        assert view["status"] == expected["decision_context"]
        assert "recorded this decision with a replay receipt" in subject.message
        assert "does not look for the receipt" in subject.message
    if case["name"] == "unknown_binding_version":
        assert "binding_version must be one of" in subject.message


@pytest.mark.parametrize("value", [False, None, 1, "true"])
def test_the_builder_signs_only_true(value):
    with pytest.raises(ValueError, match="replay receipt is due"):
        canonical_binding_payload_v11(replay_receipt_due=value)
