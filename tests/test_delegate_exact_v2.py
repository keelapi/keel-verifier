"""Delegate exact facts v2: vendored bytes, issuance registries and verdicts."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

import test_permit_exact_v2 as exact
from keel_verifier import work_chain_v2
from keel_verifier.permit_exact_v2 import adjudicate_permit_exact_v2_body
from keel_verifier.permit_presentation import resolve_permit_presentation

PTX = Path(__file__).resolve().parents[1] / "keel_verifier" / "data" / "permit_to_x"
SEMANTIC = "keel.action.agent_delegate.v1"
V1_PROFILE = "keel.facts.delegate_exact.v1"
V2_PROFILE = "keel.facts.delegate_exact.v2"
SCHEMA = "schemas/delegate-exact-facts-v2.schema.json"
VECTORS = "test_vectors/fact_profiles/delegate-v2.json"

# Vendored path -> sha256, equal to keel-permit's
# artifact-manifests/permit-to-x-v1.json entries.
ARTIFACTS = {
    "semantic_registry/v27.json": (
        "a57db0c77e943f2960005c49a465ffe9d062e18297a58a9761f998236a2d75a0"
    ),
    "semantic_registry/v27.schema.json": (
        "9f0c19b489ba51daa9d2a906bba17c622c7b5da3ed2edbfd37a4defee9439ef6"
    ),
    "fact_profiles/v24.json": (
        "335024d8436e54d39f80ef69910808702cee3ce0c4f608af7e959c3df7528438"
    ),
    "fact_profiles/v24.schema.json": (
        "67569e56420fcd37aca48897043ff23d8979691808a914e08d65914b9394386e"
    ),
    "schemas/delegate-exact-facts-v2.schema.json": (
        "b13229192159d5cdabae8885156f79d328389d4db0a0b4e30215f53984325ca1"
    ),
    "test_vectors/fact_profiles/delegate-v2.json": (
        "69d961840a7c0385ac61d40ca93ff312d76edd256429d899bd7a314e332eb110"
    ),
}


def _json(relative: str) -> dict:
    return json.loads((PTX / relative).read_text(encoding="utf-8"))


def _case(kind: str, name: str) -> dict:
    return copy.deepcopy(
        next(case["facts"] for case in _json(VECTORS)[kind] if case["name"] == name)
    )


def _body(
    facts: dict,
    *,
    profile: str = V2_PROFILE,
    selector: str = "v27.json",
    registry: str = "v24.json",
) -> dict:
    return exact._v4_body(
        semantic_id=SEMANTIC,
        fact_profile_id=profile,
        facts=copy.deepcopy(facts),
        action_name="authority.grant",
        operation="agent.delegate",
        governed_surface="agent_delegation",
        source_kind="agent_delegation_service",
        presentation_profile_id="permit_to_delegate.r1",
        selector_registry_file=selector,
        fact_registry_file=registry,
    )


def _adjudicate(body: dict):
    return adjudicate_permit_exact_v2_body(body, decision_verdict="supported")


@pytest.mark.parametrize("vendored", sorted(ARTIFACTS))
def test_vendored_artifact_matches_the_canonical_digest(vendored: str) -> None:
    assert hashlib.sha256((PTX / vendored).read_bytes()).hexdigest() == ARTIFACTS[vendored]


def test_v27_and_v24_change_only_the_delegate_contract() -> None:
    before = _json("semantic_registry/v26.json")["entries"]
    after = _json("semantic_registry/v27.json")["entries"]
    changed = [(old, new) for old, new in zip(before, after, strict=True) if old != new]
    ((old, new),) = changed
    assert old["semantic_id"] == SEMANTIC and old["fact_profile_id"] == V1_PROFILE
    assert new == {**old, "fact_profile_id": V2_PROFILE}
    assert (
        _json("fact_profiles/v24.json")["profiles"][:-1]
        == _json("fact_profiles/v23.json")["profiles"]
    )


def test_every_version_consumer_knows_the_new_registries() -> None:
    assert "keel.semantic_selector_registry.v27" in work_chain_v2._SELECTOR_FILES
    assert "keel.fact_profile_registry.v24" in work_chain_v2._FACT_PROFILE_FILES


@pytest.mark.parametrize("name", [case["name"] for case in _json(VECTORS)["valid"]])
def test_valid_v2_facts_are_supported_and_say_their_limits(name: str) -> None:
    facts = _case("valid", name)
    result = _adjudicate(_body(facts))
    claims = exact._claim_map(result)
    assert result.fact_profile_id == V2_PROFILE
    for claim in ("permit.type.v1", "permit.exact_target.v1", "permit.material_request.v1"):
        assert claims[claim].verdict == "supported", claims[claim]
    shown = result.verifier_safe_facts
    for field in (
        "has_budget_partition", "allocated_usd_micros", "allocated_calls", "has_tool_limits", "delegated_tools",
    ):
        assert (field in shown) == (field in facts)
        if field in facts:
            assert shown[field] == facts[field]
            assert type(shown[field]) is type(facts[field])
    assert "delegated_resources" not in shown
    assert "delegated_endpoints" not in shown


@pytest.mark.parametrize("name", [case["name"] for case in _json(VECTORS)["invalid"]])
def test_invalid_v2_facts_are_never_supported(name: str) -> None:
    facts = _case("invalid", name)
    assert not jsonschema.Draft202012Validator(_json(SCHEMA)).is_valid(facts)
    claims = exact._claim_map(_adjudicate(_body(facts)))
    assert claims["permit.exact_target.v1"].verdict != "supported"
    assert claims["permit.material_request.v1"].verdict != "supported"


@pytest.mark.parametrize(
    ("profile", "selector", "registry"),
    [(V1_PROFILE, "v4.json", "v3.json"), (V2_PROFILE, "v27.json", "v24.json")],
)
def test_both_versions_keep_the_delegate_title(profile, selector, registry) -> None:
    facts = _case("valid", "money_and_calls")
    binding = _body(facts, profile=profile, selector=selector, registry=registry)[
        "semantic_binding"
    ]
    assert resolve_permit_presentation(binding)["customer_title"] == "AI Permit-to-Delegate"
