"""Stripe payout-account change exact action (selector v24, fact profiles v21).

keel-permit b137704c (PR #70) adds one exact action as an additive successor:
selector registry v24 preserves every v23 entry, fact profile registry v21
preserves every v20 profile, and the new profile binds the
``stripe-payout-account-change-exact-facts-v1`` schema.  These tests pin the
vendored bytes to that canonical commit, prove the predecessors are untouched,
and adjudicate the action through the exact Permit pack path.  The facts are
the canonical synthetic schema example, not an issued Permit or provider
evidence.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

import test_permit_exact_v2 as exact
from keel_verifier import permit_exact_v2, work_chain_v2
from keel_verifier.permit_exact_v2 import adjudicate_permit_exact_v2_body
from keel_verifier.permit_presentation import resolve_permit_presentation


REPO_ROOT = Path(__file__).resolve().parents[1]
PTX = REPO_ROOT / "keel_verifier" / "data" / "permit_to_x"


def _main_checkout() -> Path:
    common = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "--path-format=absolute", "--git-common-dir"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return Path(common).parent if common else REPO_ROOT


CANONICAL_PERMIT_CANDIDATES = (
    REPO_ROOT.parent / "keel-permit",
    _main_checkout().parent / "keel-permit",
)
CANONICAL_COMMIT = "b137704cf72bf25ed4a23804dfe967df0970f32b"

# Vendored path under keel_verifier/data/permit_to_x -> (keel-permit path, sha256).
PAYOUT_ARTIFACTS = {
    "semantic_registry/v24.json": (
        "semantic_registry/v24.json",
        "cfcd397eb0c9992d53eca04950fcee63a8090020d78ebdad47270b7c355dfa38",
    ),
    "semantic_registry/v24.schema.json": (
        "semantic_registry/v24.schema.json",
        "175751b88c192f558322ae073b6f589705c37cb765b34454bbd395b3a064a400",
    ),
    "fact_profiles/v21.json": (
        "fact_profiles/v21.json",
        "3146e2b24d3aa43761a41bfd26f3e4372fa20af80c6893a575bae8666481a899",
    ),
    "fact_profiles/v21.schema.json": (
        "fact_profiles/v21.schema.json",
        "446b8007f553228bd5d0634408e64350404b2886b43894bbd4aacecb4782e3e9",
    ),
    "schemas/stripe-payout-account-change-exact-facts-v1.schema.json": (
        "schemas/stripe-payout-account-change-exact-facts-v1.schema.json",
        "52d3ecf6e7bd59923365a3a30bcbf6a1b484d5d5b7a27fff4e8b0541125b06d3",
    ),
    # Optional synthetic conformance fixture (not runtime-required).
    "test_vectors/fact_profiles/stripe-payout-account-change-v1.json": (
        "fact_profiles/test-vectors/stripe-payout-account-change-v1.json",
        "1673d9caa9bba7ce0a96886e273a1adb7380a0acc23f9b02bce541a3d576752a",
    ),
}
# The predecessors stay byte-identical: v23 / v20 as shipped since 3.34.0.
HISTORICAL_PREDECESSORS = {
    "semantic_registry/v23.json": (
        "42022f73fbd8e59f79cec80d2857c21922f051cd48f33f559db0cd2435ce09c8"
    ),
    "fact_profiles/v20.json": (
        "f72e8d8f7f7c57ea9e70bb9bc0b80097c2f23fc901513d95652bb709a77e5b0f"
    ),
}

ACTION = "stripe.external_account.create"
SEMANTIC_ID = "keel.action.stripe_connect_payout_account_change.v1"
PROFILE_ID = "keel.facts.stripe_payout_account_change_exact.v1"
SCHEMA = "schemas/stripe-payout-account-change-exact-facts-v1.schema.json"
# Inside the fixture's [preflight_observed_at, preflight_expires_at) window.
ISSUED_AT = "2026-11-27T18:02:00Z"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json(relative: str) -> dict:
    return json.loads((PTX / relative).read_text(encoding="utf-8"))


def _vector_facts() -> dict:
    cases = _json("test_vectors/fact_profiles/stripe-payout-account-change-v1.json")["cases"]
    (case,) = [case for case in cases if case["action"] == ACTION]
    return copy.deepcopy(case["facts"])


def payout_body(facts: dict | None = None, *, issued_at: str = ISSUED_AT) -> dict:
    """Bind the canonical fixture as an issuer stamps a payout-account Permit.

    The issuer has no presentation profile for this semantic, so the signed
    binding carries no ``non_authorizing_presentation_profile_id``.
    """

    signed_facts = facts if facts is not None else _vector_facts()
    body = exact._v4_body(
        semantic_id=SEMANTIC_ID,
        fact_profile_id=PROFILE_ID,
        facts=copy.deepcopy(signed_facts),
        action_name=ACTION,
        operation="call.tools",
        governed_surface="mcp_tool",
        presentation_profile_id="unused",
        selector_registry_file="v24.json",
        fact_registry_file="v21.json",
    )
    binding = body["semantic_binding"]
    binding.pop("non_authorizing_presentation_profile_id")
    binding["chain_role"] = "action_child"
    for projection in (
        body["permit_decision"]["resource_attributes_json"],
        body["permit_receipt"]["action"]["resource_attributes_json"],
    ):
        projection["permit_semantic_binding_v2"] = copy.deepcopy(binding)
    body["permit_decision"]["canonical_payload"]["issued_at"] = issued_at
    body["permit_decision"]["canonical_payload"]["expires_at"] = "2026-11-27T18:03:30Z"
    exact._replace_authorization_facts(body, signed_facts)
    return body


def _claims(body: dict) -> dict:
    return exact._claim_map(adjudicate_permit_exact_v2_body(body, decision_verdict="supported"))


# --- canonical parity -------------------------------------------------------


@pytest.mark.parametrize("vendored", sorted(PAYOUT_ARTIFACTS))
def test_vendored_payout_artifact_matches_canonical_digest(vendored: str) -> None:
    _canonical, expected = PAYOUT_ARTIFACTS[vendored]
    assert _sha256(PTX / vendored) == expected


def _canonical_bytes(path: str) -> bytes:
    """Read ``path`` at the pinned keel-permit commit, or skip without it."""

    env_root = os.getenv("KEEL_PERMIT_PTX_ROOT")
    if env_root:
        candidate = Path(env_root).expanduser() / path
        head = subprocess.run(
            ["git", "-C", str(Path(env_root).expanduser()), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        if candidate.is_file() and head in ("", CANONICAL_COMMIT):
            return candidate.read_bytes()
    for root in CANONICAL_PERMIT_CANDIDATES:
        shown = subprocess.run(
            ["git", "-C", str(root), "show", f"{CANONICAL_COMMIT}:{path}"],
            capture_output=True,
            check=False,
        )
        if shown.returncode == 0:
            return shown.stdout
    message = (
        f"keel-permit {CANONICAL_COMMIT} is not available next to keel-verifier "
        f"({', '.join(map(str, CANONICAL_PERMIT_CANDIDATES))}); set KEEL_PERMIT_PTX_ROOT"
    )
    if os.getenv("KEEL_REQUIRE_GOLDEN_CORPUS"):
        raise FileNotFoundError(message)
    pytest.skip(message)


@pytest.mark.parametrize("vendored", sorted(PAYOUT_ARTIFACTS))
def test_vendored_payout_artifact_is_byte_identical_to_keel_permit(vendored: str) -> None:
    canonical, _expected = PAYOUT_ARTIFACTS[vendored]
    assert (PTX / vendored).read_bytes() == _canonical_bytes(canonical)


@pytest.mark.parametrize("relative", sorted(HISTORICAL_PREDECESSORS))
def test_historical_predecessor_registries_are_unchanged(relative: str) -> None:
    assert _sha256(PTX / relative) == HISTORICAL_PREDECESSORS[relative]


def test_selector_v24_and_profiles_v21_are_strictly_additive() -> None:
    for directory, old, new, field, identity, expected in (
        ("semantic_registry", 23, 24, "entries", "semantic_id", {SEMANTIC_ID}),
        ("fact_profiles", 20, 21, "profiles", "fact_profile_id", {PROFILE_ID}),
    ):
        before = _json(f"{directory}/v{old}.json")
        after = _json(f"{directory}/v{new}.json")
        previous = {entry[identity]: entry for entry in before[field]}
        current = {entry[identity]: entry for entry in after[field]}
        assert len(current) == len(after[field])
        assert all(current[key] == value for key, value in previous.items())
        assert set(current) - set(previous) == expected
    assert (
        _json("fact_profiles/v21.json")["disclosure_contract"]
        == _json("fact_profiles/v20.json")["disclosure_contract"]
    )


def test_payout_profile_pins_the_vendored_facts_schema() -> None:
    profiles = {p["fact_profile_id"]: p for p in _json("fact_profiles/v21.json")["profiles"]}
    profile = profiles[PROFILE_ID]
    assert profile["authorized_action"] == ACTION
    assert profile["semantic_ids"] == [SEMANTIC_ID]
    assert profile["facts_schema"] == SCHEMA
    assert profile["facts_schema_digest"] == "sha256:" + PAYOUT_ARTIFACTS[SCHEMA][1]


# --- version consumers -----------------------------------------------------------


def test_every_version_consumer_names_the_payout_registries() -> None:
    from keel_verifier import permit_presentation

    assert (
        permit_presentation._SEMANTIC_REGISTRY_BY_VERSION["keel.semantic_selector_registry.v24"]
        == "semantic_registry/v24.json"
    )
    assert work_chain_v2._SELECTOR_FILES["keel.semantic_selector_registry.v24"].endswith(
        "semantic_registry/v24.json"
    )
    assert work_chain_v2._FACT_PROFILE_FILES["keel.fact_profile_registry.v21"].endswith(
        "fact_profiles/v21.json"
    )
    sync_source = (REPO_ROOT / "scripts" / "sync_permit_to_x_artifacts.py").read_text(
        encoding="utf-8"
    )
    for vendored, (canonical, _digest) in PAYOUT_ARTIFACTS.items():
        assert f'"{canonical}"' in sync_source
        assert f'"permit_to_x/{vendored}"' in sync_source


# --- semantic binding -------------------------------------------------------


def test_payout_exact_permit_verifies_from_canonical_fixture() -> None:
    result = adjudicate_permit_exact_v2_body(payout_body(), decision_verdict="supported")
    claims = exact._claim_map(result)

    assert result.semantic_id == SEMANTIC_ID
    assert result.fact_profile_id == PROFILE_ID
    assert result.authorized_action == ACTION
    for name in ("permit.type.v1", "permit.exact_target.v1", "permit.material_request.v1"):
        assert claims[name].verdict == "supported", (name, claims[name])


def test_payout_compact_pins_resolve_from_bundled_v24_v21() -> None:
    body = payout_body()
    body["profile"] = permit_exact_v2.PROFILE_V4
    body["profile_version"] = 4
    for pin in body["contract_pins"].values():
        if isinstance(pin, dict):
            pin.pop("content_base64", None)

    claims = _claims(body)

    assert claims["permit.type.v1"].verdict == "supported", claims["permit.type.v1"]
    assert all(
        claim.reason_code != "PERMIT_CONTRACT_PIN_UNSUPPORTED" for claim in claims.values()
    )


def test_payout_semantic_cannot_be_bound_under_selector_v23() -> None:
    body = payout_body()
    selector_path = PTX / "semantic_registry/v23.json"
    raw = selector_path.read_bytes()
    pin = body["contract_pins"]["semantic_selector_registry"]
    pin["content_base64"] = base64.b64encode(raw).decode("ascii")
    pin["sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()

    claims = _claims(body)

    assert claims["permit.type.v1"].verdict != "supported", claims["permit.type.v1"]


# --- fail-closed facts ------------------------------------------------------------


def test_stale_payout_preflight_is_disproved() -> None:
    # Authorized after the gateway snapshot expired: the five-minute
    # signed-snapshot window applies to this action as to the Goal 3A tools.
    claims = _claims(payout_body(issued_at="2026-11-27T18:05:00Z"))

    reasons = {claim.reason_code for claim in claims.values()}
    assert "PERMIT_PREFLIGHT_WINDOW_INVALID" in reasons, reasons
    assert claims["permit.type.v1"].verdict != "supported"


@pytest.mark.parametrize(
    "field,value",
    [
        ("connector_identity", "adyen"),
        ("provider_environment", "provider_live"),
        ("default_for_currency", False),
        ("max_uses", 2),
        ("routing_number", "110000000"),
    ],
)
def test_payout_facts_outside_the_schema_do_not_verify(field: str, value: object) -> None:
    facts = _vector_facts()
    facts[field] = value

    claims = _claims(payout_body(facts))

    assert claims["permit.type.v1"].verdict != "supported", (field, claims["permit.type.v1"])


# --- presentation -----------------------------------------------------------------


def test_payout_permit_falls_back_to_the_generic_title() -> None:
    resolved = resolve_permit_presentation(payout_body()["semantic_binding"])

    assert resolved["customer_title"] == "AI Permit"
    assert resolved["resolution"] == "generic_profile_missing"
    assert resolved["presentation_registry_version"] == "keel.presentation_registry.v24"
