"""Generate Text v2 (selector v26, fact profiles v23, presentation v28).

keel-permit publishes Generate Text v2, an exact model-call Permit that needs
no certified adapter: its facts bind the provider, model, exact request digest
and the managed adapter that shaped the request, with no ``certification_id``.
Selector v26 is v25 with the Generate Text v1 selector replaced by v2.  These
tests pin the vendored bytes, adjudicate a v2 Permit through the exact pack
path with the standard type, target and request claims, and prove v1, the
certified-boundary claim and every older selector behave exactly as before.

A model call's body is final only at the gateway's pre-dispatch seal, so the
v2 fact profile binds its exact request to the decision's signed
``final_request_hash`` (``material_request_source:
sealed_final_request_hash``) instead of a request fact.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

import test_permit_exact_v2 as exact
from keel_verifier import permit_exact_v2, permit_presentation, work_chain_v2
from keel_verifier.permit_exact_v2 import adjudicate_permit_exact_v2_body
from keel_verifier.permit_presentation import resolve_permit_presentation


REPO_ROOT = Path(__file__).resolve().parents[1]
PTX = REPO_ROOT / "keel_verifier" / "data" / "permit_to_x"

# Vendored path -> sha256, equal to keel-permit's
# artifact-manifests/permit-to-x-v1.json entries.
GENERATE_TEXT_V2_ARTIFACTS = {
    "semantic_registry/v26.json": (
        "d569626239a6ec74b2c0b3f1102a89bd6151712b41fb4265cf3fdc266c819cee"
    ),
    "semantic_registry/v26.schema.json": (
        "8a2f535cd11b3c29a3ef2d1ff3ab8d979ebf66b31aca3037601de1be971e8d27"
    ),
    "fact_profiles/v23.json": (
        "7530ae8dbffbced2588a6a2e9ae19d88182be18d00effedb699ceaf0583c3a7e"
    ),
    "fact_profiles/v23.schema.json": (
        "42ae51eeb0bbd4545fac8185b08944e2841286a85317e9355b8954908e3bb650"
    ),
    "presentation_registry/v28.json": (
        "f64415555f74d39cd7be0d12d47e0f35f7f632169c166dd1781759d4f8dc08fb"
    ),
    "presentation_registry/v28.schema.json": (
        "864e2c0cdccd5114770cd800ee2729d7cd8a6baa0b88413c6eef43e6b5171833"
    ),
    "schemas/generate-text-exact-facts-v2.schema.json": (
        "e3b323b15561a7bc35431705a6651ccbca9c9f4bc7fa8fba02f735265be478e7"
    ),
    "test_vectors/fact_profiles/generate-text-v2.json": (
        "9557d90d7f6f32c55453356c506be381f5e9098289403b2729fa1220b98d469b"
    ),
}

V1_SEMANTIC = "keel.action.generate_text.v1"
V2_SEMANTIC = "keel.action.generate_text.v2"
V2_PROFILE = "keel.facts.generate_text_exact.v2"
V2_SCHEMA = "schemas/generate-text-exact-facts-v2.schema.json"
VECTORS = "test_vectors/fact_profiles/generate-text-v2.json"


def _json(relative: str) -> dict:
    return json.loads((PTX / relative).read_text(encoding="utf-8"))


def _facts(index: int = 0) -> dict:
    return copy.deepcopy(_json(VECTORS)["cases"][index]["facts"])


SEALED = "ab" * 32


def _seal(body: dict, final_hash: str = SEALED) -> dict:
    body["permit_decision"]["canonical_payload"]["final_request_hash"] = final_hash
    return body


def _body(facts: dict | None = None) -> dict:
    facts = _facts() if facts is None else facts
    body = exact._v4_body(
        semantic_id=V2_SEMANTIC,
        fact_profile_id=V2_PROFILE,
        facts=copy.deepcopy(facts),
        action_name="ai.generate",
        operation="generate.text",
        governed_surface="model_provider",
        presentation_profile_id="permit_to_generate_text.r3",
        selector_registry_file="v26.json",
        fact_registry_file="v23.json",
    )
    return body


def _claims(body: dict) -> dict:
    return exact._claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )


# --- vendored bytes and version consumers ---------------------------------------------


@pytest.mark.parametrize("vendored", sorted(GENERATE_TEXT_V2_ARTIFACTS))
def test_vendored_generate_text_v2_artifact_matches_canonical_digest(vendored: str) -> None:
    digest = hashlib.sha256((PTX / vendored).read_bytes()).hexdigest()
    assert digest == GENERATE_TEXT_V2_ARTIFACTS[vendored]


def test_selector_v26_replaces_only_the_generate_text_v1_selector() -> None:
    v25 = {entry["semantic_id"]: entry for entry in _json("semantic_registry/v25.json")["entries"]}
    v26 = {entry["semantic_id"]: entry for entry in _json("semantic_registry/v26.json")["entries"]}
    assert set(v26) == (set(v25) - {V1_SEMANTIC}) | {V2_SEMANTIC}
    for semantic_id, entry in v25.items():
        if semantic_id != V1_SEMANTIC:
            assert v26[semantic_id] == entry, semantic_id
    successor = dict(v26[V2_SEMANTIC])
    predecessor = dict(v25[V1_SEMANTIC])
    assert successor.pop("semantic_id") == V2_SEMANTIC
    assert successor.pop("fact_profile_id") == V2_PROFILE
    predecessor.pop("semantic_id")
    predecessor.pop("fact_profile_id")
    assert successor == predecessor


def test_fact_profiles_v23_keep_every_v22_profile_and_add_one() -> None:
    v22 = _json("fact_profiles/v22.json")["profiles"]
    v23 = _json("fact_profiles/v23.json")["profiles"]
    assert v23[: len(v22)] == v22
    (added,) = v23[len(v22) :]
    assert added["fact_profile_id"] == V2_PROFILE
    assert added["semantic_ids"] == [V2_SEMANTIC]
    assert added["target_fact_paths"] == ["/provider", "/model"]
    assert added["material_request_fact_paths"] == []
    assert added["material_request_source"] == "sealed_final_request_hash"
    paths = {field["path"] for field in added["fields"]}
    assert "/certification_id" not in paths and "/request_digest" not in paths
    assert all("material_request_source" not in profile for profile in v22)


def test_every_version_consumer_names_the_generate_text_v2_registries() -> None:
    assert permit_presentation._SEMANTIC_REGISTRY_BY_VERSION[
        "keel.semantic_selector_registry.v26"
    ] == "semantic_registry/v26.json"
    assert work_chain_v2._SELECTOR_FILES["keel.semantic_selector_registry.v26"].endswith(
        "semantic_registry/v26.json"
    )
    assert work_chain_v2._FACT_PROFILE_FILES["keel.fact_profile_registry.v23"].endswith(
        "fact_profiles/v23.json"
    )
    sync_source = (REPO_ROOT / "scripts" / "sync_permit_to_x_artifacts.py").read_text(
        encoding="utf-8"
    )
    for vendored in GENERATE_TEXT_V2_ARTIFACTS:
        assert f'"permit_to_x/{vendored}"' in sync_source


# --- schema --------------------------------------------------------------------------


@pytest.mark.parametrize("index", range(3))
def test_canonical_vectors_match_the_v2_schema(index: int) -> None:
    jsonschema.Draft202012Validator(_json(V2_SCHEMA)).validate(_facts(index))


@pytest.mark.parametrize(
    "field,value",
    [
        ("certification_id", "keel.adapter.generate-text.openai.v1"),
        ("prompt", "raw prompt text"),
        ("request_digest", "sha256:" + "e" * 64),
    ],
)
def test_v2_schema_refuses_extra_facts(field: str, value: str) -> None:
    facts = _facts()
    facts[field] = value
    assert not jsonschema.Draft202012Validator(_json(V2_SCHEMA)).is_valid(facts)


def test_v2_schema_refuses_an_unmanaged_adapter() -> None:
    facts = _facts()
    facts["adapter_id"] = "byo.custom.adapter"
    assert not jsonschema.Draft202012Validator(_json(V2_SCHEMA)).is_valid(facts)


# --- exact Permit adjudication ------------------------------------------------------


@pytest.mark.parametrize("index", range(3), ids=["anthropic", "openai", "google"])
def test_sealed_v2_permit_verifies_without_a_certified_adapter(index: int) -> None:
    result = adjudicate_permit_exact_v2_body(
        _seal(_body(_facts(index))), decision_verdict="supported"
    )
    claims = exact._claim_map(result)

    assert result.semantic_id == V2_SEMANTIC
    assert result.fact_profile_id == V2_PROFILE
    assert result.authorized_action == "ai.generate"
    for name in ("permit.type.v1", "permit.exact_target.v1", "permit.material_request.v1"):
        assert claims[name].verdict == "supported", (name, claims[name])


def test_unsealed_v2_permit_has_insufficient_request_evidence() -> None:
    claims = _claims(_body())

    assert claims["permit.type.v1"].verdict == "supported"
    assert claims["permit.exact_target.v1"].verdict == "supported"
    request = claims["permit.material_request.v1"]
    assert request.verdict == "insufficient_evidence", request
    assert request.reason_code == "PERMIT_MATERIAL_REQUEST_NOT_SEALED"


@pytest.mark.parametrize("final_hash", ["AB" * 32, "ab" * 31, "sha256:" + "ab" * 32, ""])
def test_malformed_seal_is_not_request_evidence(final_hash: str) -> None:
    claims = _claims(_seal(_body(), final_hash))

    assert claims["permit.material_request.v1"].verdict == "insufficient_evidence"


@pytest.mark.parametrize("carrier", ["bounded_use_transitions", "provider_receipts"])
def test_dispatch_evidence_naming_another_request_is_disproved(carrier: str) -> None:
    body = _seal(_body())
    body[carrier] = [{"exact_request_digest": "sha256:" + "cd" * 32}]

    request = _claims(body)["permit.material_request.v1"]

    assert request.verdict == "disproved", request
    assert request.reason_code == "PERMIT_MATERIAL_REQUEST_MISMATCH"


def test_dispatch_evidence_naming_the_sealed_request_is_supported() -> None:
    body = _seal(_body())
    body["provider_receipts"] = [{"exact_request_digest": "sha256:" + SEALED}]

    assert _claims(body)["permit.material_request.v1"].verdict == "supported"


def test_v2_compact_pins_resolve_from_bundled_v26_v23() -> None:
    body = _seal(_body())
    body["profile"] = permit_exact_v2.PROFILE_V4
    body["profile_version"] = 4
    for pin in body["contract_pins"].values():
        if isinstance(pin, dict):
            pin.pop("content_base64", None)

    claims = _claims(body)

    assert claims["permit.type.v1"].verdict == "supported", claims["permit.type.v1"]


def test_v2_permit_with_changed_facts_does_not_verify() -> None:
    body = _seal(_body())
    forged = _facts()
    forged["model"] = "another-model"
    body["authorization_facts"] = forged

    claims = _claims(body)

    assert claims["permit.type.v1"].verdict != "supported", claims["permit.type.v1"]


def test_existing_profiles_keep_their_request_facts() -> None:
    """Fact profiles without a source keep binding the request in their facts."""

    for profile in _json("fact_profiles/v23.json")["profiles"][:-1]:
        assert profile["material_request_fact_paths"], profile["fact_profile_id"]


def test_v2_permit_carrying_a_certification_id_does_not_verify() -> None:
    facts = _facts()
    facts["certification_id"] = "keel.adapter.generate-text.openai.v1"
    body = _body()
    exact._replace_authorization_facts(body, facts)

    claims = _claims(body)

    assert claims["permit.type.v1"].verdict != "supported", claims["permit.type.v1"]


def test_v2_semantic_cannot_be_bound_under_selector_v25() -> None:
    body = _body()
    raw = (PTX / "semantic_registry/v25.json").read_bytes()
    pin = body["contract_pins"]["semantic_selector_registry"]
    pin["content_base64"] = base64.b64encode(raw).decode("ascii")
    pin["sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()

    claims = _claims(body)

    assert claims["permit.type.v1"].verdict != "supported", claims["permit.type.v1"]


def test_certified_boundary_claim_still_names_only_v1() -> None:
    claim = permit_exact_v2.GENERATE_TEXT_EXACT_REQUEST_CLAIM
    assert claim == "permit.generate_text_exact_request.v1"
    body = exact._with_consequence_claim(_body(), claim)

    claims = _claims(body)

    assert claims[claim].verdict == "disproved", claims[claim]
    assert claims[claim].reason_code == "GENERATE_TEXT_EXACT_REQUEST_MISMATCH"


# --- presentation --------------------------------------------------------------------


def test_selector_v26_binding_resolves_to_ai_ptgt_through_presentation_v28() -> None:
    resolved = resolve_permit_presentation(_body()["semantic_binding"])

    assert resolved["resolution"] == "trusted_signed_semantic"
    assert resolved["customer_title"] == "AI Permit-to-Generate Text"
    assert resolved["acronym"] == "AI-PTGT"
    assert resolved["presentation_registry_version"] == "keel.presentation_registry.v28"


def test_v28_is_v27_plus_generate_text_v2_scoped_to_selector_v26() -> None:
    v27 = _json("presentation_registry/v27.json")
    v28 = _json("presentation_registry/v28.json")
    assert v28["semantic_registry_version"] == "keel.semantic_selector_registry.v26"
    assert v28["profiles"][: len(v27["profiles"])] == v27["profiles"]
    (added,) = v28["profiles"][len(v27["profiles"]) :]
    assert added["semantic_id"] == V2_SEMANTIC
    assert added["presentation_profile_id"] == "permit_to_generate_text.r3"
    assert "certified_adapter_boundary" in added["does_not_establish"]
    assert v28["fallback_profiles"] == v27["fallback_profiles"]


@pytest.mark.parametrize("selector", [None, *range(1, 26)])
def test_no_older_selector_reaches_presentation_v28(selector: int | None) -> None:
    """Bundling v28 retitles nothing issued under selector v1-v25."""

    selector_version = (
        None if selector is None else f"keel.semantic_selector_registry.v{selector}"
    )
    for profile in _json("presentation_registry/v28.json")["profiles"]:
        binding = {
            "version": "keel.permit_semantic_binding.v2",
            "semantic_id": profile["semantic_id"],
            "non_authorizing_presentation_profile_id": profile["presentation_profile_id"],
        }
        if selector_version is not None:
            binding["selector_registry_version"] = selector_version
        registry, _raw = permit_presentation._presentation_registry_for(binding)
        assert registry["version"] != "keel.presentation_registry.v28", (
            selector,
            profile["presentation_profile_id"],
        )


@pytest.mark.parametrize(
    "selector_file,fact_file,registry",
    [("v25.json", "v22.json", "v27"), ("v26.json", "v23.json", "v28")],
    ids=["selector-v25", "selector-v26"],
)
def test_live_v2_okta_grant_keeps_its_title_under_selector_v25_and_v26(
    selector_file: str, fact_file: str, registry: str
) -> None:
    import test_live_environment_exact_v2 as live

    body = live._body(
        live.OKTA_GROUP_GRANT,
        live._case("identity.group_access.grant", "live"),
        selector_registry_file=selector_file,
        fact_registry_file=fact_file,
    )

    resolved = resolve_permit_presentation(body["semantic_binding"])

    assert resolved["resolution"] == "trusted_signed_semantic"
    assert resolved["presentation_registry_version"] == f"keel.presentation_registry.{registry}"
    assert resolved["customer_title"] == "AI Permit-to-Grant-Group-Access"
    assert resolved["acronym"] == "AI-PTGGA"
    assert _claims(body)["permit.type.v1"].verdict == "supported"
