"""Inputs on which JSON canonicalizers in different languages disagreed.

``vectors/canonicalization/edge_cases_v1.json`` states for each one the exact
bytes, or that it must be refused. Other implementations can run the same file.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from keel_verifier import strict_json, verifier
from keel_verifier.canonical.permit_binding import canonical_binding_bytes

ROOT = Path(__file__).resolve().parent
VECTORS = json.loads((ROOT / "vectors/canonicalization/edge_cases_v1.json").read_text("utf-8"))
GOLDEN = json.loads(
    (ROOT / "fixtures/permit_decision_binding_golden_vectors_v1_v7.json").read_text("utf-8")
)
REFUSED = [c for c in VECTORS["cases"] if not c["expected"]["v9"]["accepted"]]


@pytest.mark.parametrize("version", ["v4", "v9"])
@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["id"])
def test_edge_case(case, version):
    text = '{"binding_version":"%s","value":%s}' % (version, case["value"])
    expected = case["expected"][version]
    if not expected["accepted"]:
        with pytest.raises(ValueError):
            canonical_binding_bytes(version, strict_json.loads(text))
        return
    data = canonical_binding_bytes(version, strict_json.loads(text))
    assert data.decode("utf-8") == expected["canonical"]
    assert hashlib.sha256(data).hexdigest() == expected["sha256"]


@pytest.mark.parametrize("field", ["canonical_payload", "resource_attributes_json"])
@pytest.mark.parametrize("version", ["v4", "v6"])
@pytest.mark.parametrize("case", REFUSED, ids=lambda c: c["id"])
def test_permit_decision_with_such_a_value_is_refused_not_crashed(case, version, field):
    evidence = copy.deepcopy(
        next(v["artifact"] for v in GOLDEN["vectors"] if v["binding_version"] == version)
    )
    if not isinstance(evidence.get(field), dict):
        pytest.skip(f"{version} evidence carries no {field}")
    evidence[field]["constraints"] = json.loads(case["value"])
    claim = verifier._adjudicate_permit_decision_v1(
        export_document={"permit_decision": evidence}, key_manifest_source=None
    )
    assert claim.aggregate_verdict != "supported"


def test_attributes_given_as_text_with_a_repeated_name_are_refused():
    evidence = copy.deepcopy(
        next(v["artifact"] for v in GOLDEN["vectors"] if v["binding_version"] == "v6")
    )
    text = json.dumps(evidence["resource_attributes_json"])
    evidence["resource_attributes_json"] = text.replace("{", '{"operation":"a","operation":"b",', 1)
    claim = verifier._adjudicate_permit_decision_v1(
        export_document={"permit_decision": evidence}, key_manifest_source=None
    )
    assert claim.reason_code == "permit.binding.resource_attributes_json_invalid"
    assert "repeats the name" in claim.message
