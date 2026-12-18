"""Permit binding v10 with its signed decision context, and legacy bindings without one."""

import json
from pathlib import Path

import pytest

import permit_binding_v10_vectors
from keel_verifier.verifier import _adjudicate_permit_decision_v1, _permit_decision_context_view

VECTORS = Path(__file__).parent / "vectors" / "permit_binding_v10" / "vectors.json"
DATA = json.loads(VECTORS.read_text())


def test_vectors_are_reproducible():
    assert VECTORS.read_bytes() == permit_binding_v10_vectors.render()


@pytest.mark.parametrize("case", DATA["cases"], ids=lambda case: case["name"])
def test_v10_vectors(case):
    claim = _adjudicate_permit_decision_v1(
        export_document={"permit_decision": case["evidence"]}, key_manifest_source=None,
        expected_public_key=DATA["public_key"],
    )
    [subject] = claim.subjects
    assert (subject.verdict, subject.reason_code) == (case["expected"]["verdict"], case["expected"]["reason_code"]), \
        subject.message
    expected_context = case["expected"].get("decision_context")
    if expected_context is not None:
        view = _permit_decision_context_view(case["evidence"]["canonical_payload"])
        assert view["status"] == expected_context
        if expected_context == "not_recorded":
            assert view["statement"] == ["Online binding verified. Decision context was not recorded."]
        else:
            assert view["version"] == "keel.permit_decision_context.v2"
            assert view["statement"][0].startswith("Decided online by Keel's hosted service")
            assert "Decision context: Decided online" in subject.message


KEEL_API = json.loads((VECTORS.parent / "keel-api-7b86aadf3.json").read_text())


@pytest.mark.parametrize("vector", KEEL_API["vectors"], ids=lambda vector: vector["id"])
def test_keel_api_v10_fixtures_bind_and_carry_their_context(vector):
    """keel-api's own v10 bindings (test key): same bytes, a valid signature, a valid signed context."""

    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from keel_verifier.canonical.permit_binding import compute_canonical_binding_hash
    from keel_verifier.verifier import _permit_decision_schema_error

    payload = vector["canonical_payload"]
    canonical_hash = compute_canonical_binding_hash(payload)
    assert canonical_hash == vector["binding_canonical_hash"]
    public = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(KEEL_API["binding_public_key"].removeprefix("ed25519:")))
    public.verify(base64.b64decode(vector["binding_signature"].removeprefix("ed25519:")), canonical_hash.encode())
    evidence = {key: vector[key] for key in ("canonical_payload", "binding_canonical_hash", "binding_signature")}
    evidence.update(artifact_type="permit_decision_binding", artifact_version="permit.decision.v1",
                    binding_issued_at=payload["issued_at"])
    assert _permit_decision_schema_error(evidence) is None
    assert _permit_decision_context_view(payload)["status"] == "recorded"
    evidence["resource_attributes_json"] = vector["resource_attributes_json"]
    claim = _adjudicate_permit_decision_v1(export_document={"permit_decision": evidence}, key_manifest_source=None,
                                           expected_public_key=KEEL_API["binding_public_key"])
    [subject] = claim.subjects
    assert (subject.verdict, subject.reason_code) == ("supported", "PERMIT_DECISION_SUPPORTED"), subject.message
    assert "Decision context: Decided online" in subject.message
