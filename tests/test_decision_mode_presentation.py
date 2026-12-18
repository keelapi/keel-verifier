"""Decision-mode wording comes from keel-permit's presentation registry v29, pinned by digest."""

import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

from keel_verifier import decision_context, decision_mode, offline_observation, permit_presentation

REGISTRIES = Path(decision_mode.__file__).parent / "data" / "permit_to_x" / "presentation_registry"
V29_SCHEMA_SHA256 = "f52a66202ad291655af80884ba5293b8e013f15e8361b59013f49a7663877b69"


def _json(name):
    return json.loads((REGISTRIES / name).read_text())


def test_v29_is_keel_permits_bytes():
    assert hashlib.sha256((REGISTRIES / "v29.json").read_bytes()).hexdigest() == decision_mode.REGISTRY_SHA256
    assert hashlib.sha256((REGISTRIES / "v29.schema.json").read_bytes()).hexdigest() == V29_SCHEMA_SHA256
    jsonschema.validate(_json("v29.json"), _json("v29.schema.json"))


def test_v29_adds_only_the_decision_mode_block_to_v28():
    v28, v29 = _json("v28.json"), _json("v29.json")
    assert v29["semantic_registry_version"] == "keel.semantic_selector_registry.v26"
    for key in ("profiles", "fallback_profiles", "allowed_evidence_sections", "allowed_leading_fields",
                "semantic_registry_version"):
        assert v29[key] == v28[key]
    contract = dict(v29["human_artifact_contract"])
    contract.pop("decision_mode_presentation")
    assert contract == v28["human_artifact_contract"]


def test_renderers_use_the_registry_wording():
    block = decision_mode.presentation()
    assert block["verdict_wording"] == "same_for_online_and_offline"
    assert block["line_order"] == ["Decision", "Mode", "Context"]
    assert permit_presentation.MODE_LABELS == block["mode_labels"]
    assert permit_presentation.DECISION_PROVENANCE == block["decision_provenance"]
    assert permit_presentation.REVOCATION_UNKNOWN == block["revocation_unknown"]
    assert decision_context.NOT_RECORDED == block["context_statements"]["legacy_binding_not_recorded"]
    assert decision_context.UNKNOWN == block["context_statements"]["unknown"]
    assert offline_observation.DECISION_CONTEXT_NOT_RECORDED == block["context_statements"]["not_recorded"]
    assert offline_observation.RESULT_TEXT == block["offline_result_text"]
    assert block["legacy_binding_versions"] == [f"v{n}" for n in range(1, 10)]


def test_a_changed_registry_file_is_refused(monkeypatch):
    monkeypatch.setattr(decision_mode, "REGISTRY_SHA256", "0" * 64)
    decision_mode.presentation.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="pinned digest"):
            decision_mode.presentation()
    finally:
        monkeypatch.undo()
        decision_mode.presentation.cache_clear()
    assert decision_mode.presentation()["mode_labels"]["offline"] == "Offline"


def test_offline_provenance_names_only_a_verified_enforcer():
    assert decision_mode.decision_provenance("online") == "Attested by Keel"
    assert decision_mode.decision_provenance("offline", enforcer_id="ops-site-1") == "Signed by site enforcer ops-site-1"
    assert decision_mode.decision_provenance("offline") == "Signed by site enforcer (ID not verified)"
