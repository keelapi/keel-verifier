from copy import deepcopy
import hashlib
import json
from pathlib import Path

import rfc8785

from keel_verifier import verify_dispatch_attempt
from keel_verifier.canonical import permit_binding
from keel_verifier.verifier import _adjudicate_permit_decision_v1


VECTOR = Path(__file__).parent / "fixtures" / "decision_binding_v9.json"


def test_v9_exact_action_and_dispatch_attempt_vector():
    data = json.loads(VECTOR.read_text())
    decision = data["decision"]
    attempt = data["dispatch_attempt"]
    public_key = data["public_key"]
    payload = decision["canonical_payload"]
    fields = dict(payload)
    fields.pop("binding_version")
    assert permit_binding.canonical_binding_payload(binding_version="v9", **fields) == payload
    assert hashlib.sha256(rfc8785.dumps(payload)).hexdigest() == decision["binding_canonical_hash"]
    assert verify_dispatch_attempt(attempt, decision=decision, public_key=public_key).ok

    for field, value in attempt["record"].items():
        changed = deepcopy(attempt)
        changed["record"][field] = (
            not value if type(value) is bool else value + 1 if type(value) is int else value + "x"
        )
        assert not verify_dispatch_attempt(changed, decision=decision, public_key=public_key).ok, field

    for field in payload["exact_action"]:
        changed = deepcopy(decision)
        changed["canonical_payload"]["exact_action"][field] = None
        verdict = _adjudicate_permit_decision_v1(
            export_document={"permit_decision": changed},
            key_manifest_source=None,
            expected_public_key=public_key,
        )
        assert verdict.aggregate_verdict != "supported", field

    wrong_decision = deepcopy(decision)
    wrong_decision["expected_decision"] = "deny"
    assert not verify_dispatch_attempt(attempt, decision=wrong_decision, public_key=public_key).ok


def test_v9_cross_agent_handoff_checks_signed_parent_grant_and_depth():
    from keel_verifier import verify_decision_handoff
    from standing_approval_vectors import sign_payload

    data = json.loads(VECTOR.read_text())
    key = data["public_key"]
    parent = data["decision"]
    child_payload = dict(parent["canonical_payload"])
    child_payload["permit_id"] = "a0000000-0000-4000-8000-000000000000"
    child_payload["parent_permit_id"] = parent["canonical_payload"]["permit_id"]
    child_payload["subject_id"] = "a0000000-0000-4000-8000-000000000001"
    authority = {
        "project_id": child_payload["project_id"],
        "leaf_principal_id": child_payload["subject_id"],
        "edge_digests": ["1" * 64, "2" * 64],
    }
    child_payload["authority_chain_digest"] = hashlib.sha256(rfc8785.dumps(authority)).hexdigest()
    attrs = {
        "decision_delegation_depth": 1,
        "decision_authority_v1": {"chain": authority},
        "decision_handoff_v1": {
            "parent_decision_digest": f"sha256:{parent['binding_canonical_hash']}",
            "grant_digest": authority["edge_digests"][-1],
            "depth": 1,
        },
    }

    def sign_child(attributes):
        child_payload["resource_attributes_canonical_hash"] = (
            permit_binding.canonical_resource_attributes_payload(attributes)
        )
        child = sign_payload(child_payload)
        child["resource_attributes_json"] = attributes
        return child

    assert verify_decision_handoff(parent, sign_child(attrs), public_key=key).ok
    for field in ("parent_decision_digest", "grant_digest", "depth"):
        invalid = deepcopy(attrs)
        invalid["decision_handoff_v1"][field] = None
        assert not verify_decision_handoff(parent, sign_child(invalid), public_key=key).ok
