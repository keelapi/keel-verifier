"""Live-capable v2 exact contracts (selector v25, fact profiles v22).

keel-permit e0ae1c4 publishes a v2 exact contract for 54 actions whose v1
contract pinned a provider sandbox, developer-test portal or dedicated demo
account.  A v2 fact set records ``provider_environment`` and admits
``provider_live``; its schema ties the demo-target flags and
``stripe_livemode`` to the environment (live => non-demo values, sandbox =>
every v1 value).  These tests pin the vendored bytes, run the canonical
synthetic vectors through the schemas and the family invariants, adjudicate a
Stripe transfer and an Okta group grant through the exact Permit pack path,
and prove v1 facts and older selectors behave exactly as before.  The vectors
are synthetic schema examples, not issued Permits or provider evidence.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jsonschema
import pytest

import test_permit_exact_v2 as exact
from keel_verifier import permit_exact_v2, permit_presentation, work_chain_v2
from keel_verifier.permit_exact_v2 import _AdjudicationError, adjudicate_permit_exact_v2_body
from keel_verifier.permit_presentation import resolve_permit_presentation


REPO_ROOT = Path(__file__).resolve().parents[1]
PTX = REPO_ROOT / "keel_verifier" / "data" / "permit_to_x"

# Vendored path -> sha256, equal to keel-permit e0ae1c4's
# artifact-manifests/permit-to-x-v1.json entries.
LIVE_ENVIRONMENT_ARTIFACTS = {
    "semantic_registry/v25.json": (
        "a0f1b56b1ac0e8f2ea6c1fe55c20a4b30e32a77ae2067bd23d5268bec2cc6095"
    ),
    "semantic_registry/v25.schema.json": (
        "90c80f4caa0ccbce69cbc4de5c5114bda2347ae6c0c21652bc1c3535d6adc76a"
    ),
    "fact_profiles/v22.json": (
        "25bc5c22910ec093a5a1a283d4a7f50435be6aeef8b26d0938743ef74f41f000"
    ),
    "fact_profiles/v22.schema.json": (
        "dc8d4a0206326ad9f78f9fc63882fd90586dc12db2be5a043ed0362a9fc1ef77"
    ),
    "consequence_registry/v14.json": (
        "43f00fd3a0d6b0db8c7bb85d1aeb7ba1d09666c98e9df9ffb2cbf1944fb9c8f7"
    ),
    "consequence_registry/v14.schema.json": (
        "72b4b19978be930ef8a171ae137ce9094ab1070654d72cef0ba7ee0db8ade4f5"
    ),
    "presentation_registry/v27.json": (
        "82cffe22462a73d1c44a11afbb452b9dcdab938b2f320d74e3d7ac1fe59e9ff8"
    ),
    "presentation_registry/v27.schema.json": (
        "c0d97adf54c5e8950cc21d6c7b2a3e9290a8d36afeb177c7f8ef4f25f033946b"
    ),
    "review_document_templates/v4.json": (
        "619630f5a1e2973d0ec487201025297ae055ca6b6b1b4abbba6c3abcf3cf1bc2"
    ),
    "review_document_templates/v4.schema.json": (
        "36613c1fa6a77ed10c5256c6e2d14ff4edc6da4182dc041da017a63e44fbe304"
    ),
    "schemas/coding-workspace-exact-facts-v2.schema.json": (
        "c5f01d83b59bb7f6319b2af4dc1fbe5ef094350f7c81d2d95b10f7e587aa26e2"
    ),
    "schemas/collections-exact-facts-v2.schema.json": (
        "414ef054e62479f16f8b596d0ff306b96d039ab6eac719b3ec60368eef5c554c"
    ),
    "schemas/commerce-regulated-exact-facts-v2.schema.json": (
        "5fd8ef6138e5838c6b5db2b3418de7f1f81044e65eaa8130f7954029f1d56f9a"
    ),
    "schemas/erp-crm-exact-facts-v2.schema.json": (
        "3a20f9a53762728dba6710eeea5c39c8d7890e1292dd8265a5de9af6931ef0b0"
    ),
    "schemas/goal3a-portfolio-exact-facts-v2.schema.json": (
        "84142704d99b5ea3274d0b0275fd8f705263b5bfcbff740000f49499c090759c"
    ),
    "schemas/identity-security-exact-facts-v2.schema.json": (
        "3e42d5b31de71584e2e550df954dc8cfc3e252ccc4de1d304d46a59d8d73d1ff"
    ),
    "schemas/insurance-claims-exact-facts-v2.schema.json": (
        "8bd492973026e796b6d71348a01d23053232abdbcb79a73b33cccdb2b018e668"
    ),
    "schemas/procurement-ap-exact-facts-v2.schema.json": (
        "aae62c3d805e58fb6c4cae1132bede1a814bcf53d31020916eaf3b0a832ff75c"
    ),
    "schemas/release-exact-facts-v2.schema.json": (
        "bc492a2dbb110ac9cc745e6ecc6e8a4a32c6253b5a352684885412413f4206f8"
    ),
    "schemas/stripe-payout-account-change-exact-facts-v2.schema.json": (
        "0c8fda76552655d988a61d364658d12078dfc3caefa640a6c97deae5f4332956"
    ),
    "schemas/wave5-breadth-exact-facts-v2.schema.json": (
        "1c858c962f66eb348de7b1a404549167271f342fab4d15349f9082d45897cc14"
    ),
    "test_vectors/fact_profiles/live-environment-v2.json": (
        "1b8178583579d72232e928ee0b820b59258a805e7615ab5642e2bc035d45a489"
    ),
}

VECTORS = "test_vectors/fact_profiles/live-environment-v2.json"

# The flags each family's invariant function re-checks (the schema checks all).
INVARIANT_CHECKED_FLAGS = {
    "target_is_dedicated_demo": {
        "keel.goal3a_portfolio_exact_facts.v2",
        "keel.wave5_breadth_exact_facts.v2",
    },
    "record_is_synthetic": {
        "keel.erp_crm_exact_facts.v2",
        "keel.procurement_ap_exact_facts.v2",
        "keel.commerce_regulated_exact_facts.v2",
    },
    "recipient_is_dedicated_demo": {
        "keel.collections_exact_facts.v2",
        "keel.insurance_claims_exact_facts.v2",
        "keel.wave5_breadth_exact_facts.v2",
    },
}


def _json(relative: str) -> dict:
    return json.loads((PTX / relative).read_text(encoding="utf-8"))


def _cases() -> list[dict]:
    return _json(VECTORS)["cases"]


def _case(action: str, environment: str, *, valid: bool = True) -> dict:
    (case,) = [
        case
        for case in _cases()
        if case["action"] == action
        and case["environment"] == environment
        and case["valid"] is valid
        and (valid or "v1 facts version" not in case["reason"])
    ]
    return copy.deepcopy(case["facts"])


def _validator(schema_path: str) -> jsonschema.Draft202012Validator:
    schema = _json(schema_path)
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())


def _run_invariants(facts: dict) -> None:
    for check in (
        permit_exact_v2._verify_transactional_cx_invariants,
        permit_exact_v2._verify_release_invariants,
        permit_exact_v2._verify_identity_security_invariants,
        permit_exact_v2._verify_coding_workspace_invariants,
        permit_exact_v2._verify_collections_invariants,
        permit_exact_v2._verify_insurance_claims_invariants,
        permit_exact_v2._verify_erp_crm_invariants,
        permit_exact_v2._verify_procurement_ap_invariants,
        permit_exact_v2._verify_commerce_regulated_invariants,
        permit_exact_v2._verify_wave5_breadth_invariants,
        permit_exact_v2._verify_goal3a_portfolio_invariants,
    ):
        check(facts)


def _to_v1(facts: dict) -> dict:
    value = copy.deepcopy(facts)
    value["version"] = value["version"].removesuffix(".v2") + ".v1"
    value["fact_profile_id"] = value["fact_profile_id"].removesuffix(".v2") + ".v1"
    return value


def _v1_schema(schema_path: str) -> str:
    return schema_path.replace("-exact-facts-v2.schema.json", "-exact-facts-v1.schema.json")


# --- vendored bytes -------------------------------------------------------------


@pytest.mark.parametrize("vendored", sorted(LIVE_ENVIRONMENT_ARTIFACTS))
def test_vendored_live_environment_artifact_matches_canonical_digest(vendored: str) -> None:
    assert hashlib.sha256((PTX / vendored).read_bytes()).hexdigest() == (
        LIVE_ENVIRONMENT_ARTIFACTS[vendored]
    )


def test_selector_v25_replaces_exactly_the_54_v1_selectors_in_place() -> None:
    v24 = _json("semantic_registry/v24.json")["entries"]
    v25 = _json("semantic_registry/v25.json")["entries"]
    assert len(v24) == len(v25)
    replaced = 0
    for before, after in zip(v24, v25):
        if before == after:
            continue
        replaced += 1
        assert after["semantic_id"] == before["semantic_id"].removesuffix(".v1") + ".v2"
        assert after["fact_profile_id"] == (
            before["fact_profile_id"].removesuffix(".v1") + ".v2"
        )
        assert {k: v for k, v in after.items() if k not in {"semantic_id", "fact_profile_id"}} == {
            k: v for k, v in before.items() if k not in {"semantic_id", "fact_profile_id"}
        }
    assert replaced == 54
    v2_actions = {
        action
        for actions in permit_exact_v2._LIVE_CAPABLE_V2_ACTIONS.values()
        for action in actions
    }
    assert len(v2_actions) == 54
    assert v2_actions == {case["action"] for case in _cases()}


def test_fact_profiles_v22_keep_every_v21_profile_and_add_54_v2_profiles() -> None:
    v21 = _json("fact_profiles/v21.json")
    v22 = _json("fact_profiles/v22.json")
    assert v22["profiles"][: len(v21["profiles"])] == v21["profiles"]
    added = v22["profiles"][len(v21["profiles"]) :]
    assert len(added) == 54
    assert v22["disclosure_contract"] == v21["disclosure_contract"]
    versions = set()
    for profile in added:
        schema = _json(profile["facts_schema"])
        assert profile["facts_schema_digest"] == "sha256:" + hashlib.sha256(
            (PTX / profile["facts_schema"]).read_bytes()
        ).hexdigest()
        for ref in schema["oneOf"]:
            definition = schema["$defs"][ref["$ref"].removeprefix("#/$defs/")]
            versions.add(definition["properties"]["version"]["const"])
    assert versions == set(permit_exact_v2._LIVE_CAPABLE_V2_FACTS_VERSIONS)


def test_every_version_consumer_names_the_live_environment_registries() -> None:
    assert permit_presentation._SEMANTIC_REGISTRY_BY_VERSION[
        "keel.semantic_selector_registry.v25"
    ] == "semantic_registry/v25.json"
    assert work_chain_v2._SELECTOR_FILES["keel.semantic_selector_registry.v25"].endswith(
        "semantic_registry/v25.json"
    )
    assert work_chain_v2._FACT_PROFILE_FILES["keel.fact_profile_registry.v22"].endswith(
        "fact_profiles/v22.json"
    )
    sync_source = (REPO_ROOT / "scripts" / "sync_permit_to_x_artifacts.py").read_text(
        encoding="utf-8"
    )
    for vendored in LIVE_ENVIRONMENT_ARTIFACTS:
        assert f'"permit_to_x/{vendored}"' in sync_source


# --- canonical vectors: schema + family invariants --------------------------------


@pytest.mark.parametrize(
    "index", range(len(_cases())), ids=lambda i: f"{_cases()[i]['action']}-{i}"
)
def test_canonical_vector_schema_and_invariants_agree(index: int) -> None:
    case = copy.deepcopy(_cases()[index])
    facts = case["facts"]
    schema_valid = _validator(case["schema"]).is_valid(facts)
    assert schema_valid is case["valid"], case.get("reason")
    if case["valid"]:
        _run_invariants(facts)
        return
    if "v1 facts version" in case["reason"]:
        return
    # A live fact set that keeps a demo value: the family invariant repeats
    # the schema's environment tie wherever it checks that flag.
    flag = case["reason"].rsplit(" ", 1)[-1]
    if facts["version"] in INVARIANT_CHECKED_FLAGS.get(flag, set()):
        with pytest.raises(_AdjudicationError):
            _run_invariants(facts)


@pytest.mark.parametrize(
    "action",
    sorted({case["action"] for case in _cases()}),
)
def test_v1_facts_naming_provider_live_still_fail(action: str) -> None:
    """A v1 fact set cannot borrow the live environment v2 admits."""

    (live,) = [
        case
        for case in _cases()
        if case["action"] == action and case["environment"] == "live" and case["valid"]
    ]
    v1_facts = _to_v1(live["facts"])
    assert not _validator(_v1_schema(live["schema"])).is_valid(v1_facts)
    # Families whose invariants check the environment or a demo flag reject it
    # on their own; the v1 behaviour there is unchanged.
    sandbox_v1 = _to_v1(_case(action, "sandbox"))
    assert _validator(_v1_schema(live["schema"])).is_valid(sandbox_v1)
    _run_invariants(sandbox_v1)


@pytest.mark.parametrize(
    "action",
    [
        "stripe.transfer.create",
        "cloud.machine.restart",
        "commerce.merchant.pay",
        "ap.invoice.payment.release",
        "crm.quote.create",
        "commerce.item.purchase",
        "collections.notice.send",
        "insurance.claim.notice.send",
    ],
)
def test_v1_invariants_reject_provider_live(action: str) -> None:
    with pytest.raises(_AdjudicationError):
        _run_invariants(_to_v1(_case(action, "live")))


@pytest.mark.parametrize(
    "field,value",
    [
        ("provider_environment", "dedicated_demo"),
        ("target_is_dedicated_demo", True),
    ],
)
def test_v2_live_mixed_with_sandbox_values_fails_invariants(field: str, value: object) -> None:
    facts = _case("stripe.transfer.create", "live")
    facts[field] = value
    with pytest.raises(_AdjudicationError):
        _run_invariants(facts)


def test_v2_sandbox_keeps_every_v1_value() -> None:
    facts = _case("stripe.transfer.create", "sandbox")
    facts["target_is_dedicated_demo"] = False
    with pytest.raises(_AdjudicationError):
        _run_invariants(facts)
    settlement = _case("insurance.claim.settlement.set", "sandbox")
    settlement["terms_template_id"] = "tenant-settlement-terms"
    with pytest.raises(_AdjudicationError):
        _run_invariants(settlement)
    live_settlement = _case("insurance.claim.settlement.set", "live")
    live_settlement["terms_template_id"] = "tenant-settlement-terms"
    _run_invariants(live_settlement)


def test_v2_version_is_refused_for_an_action_without_a_v2_contract() -> None:
    facts = _case("commerce.merchant.pay", "sandbox")
    facts["action"] = "benefits.payment.issue"
    with pytest.raises(_AdjudicationError):
        _run_invariants(facts)


# --- exact Permit pack path ---------------------------------------------------------

STRIPE_TRANSFER = (
    "stripe.transfer.create",
    "keel.action.stripe_connect_transfer_send.v2",
    "keel.facts.stripe_transfer_create_exact.v2",
    "stripe_connect_transfer_send.r2",
)
OKTA_GROUP_GRANT = (
    "identity.group_access.grant",
    "keel.action.identity_group_access_grant.v2",
    "keel.facts.identity_group_access_grant_exact.v2",
    "identity_group_access_grant.r2",
)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _body(
    contract: tuple[str, str, str, str],
    facts: dict,
    *,
    selector_registry_file: str = "v25.json",
    fact_registry_file: str = "v22.json",
) -> dict:
    action, semantic_id, profile_id, presentation_id = contract
    body = exact._v4_body(
        semantic_id=semantic_id,
        fact_profile_id=profile_id,
        facts=copy.deepcopy(facts),
        action_name=action,
        operation="call.tools",
        governed_surface="mcp_tool",
        presentation_profile_id=presentation_id,
        selector_registry_file=selector_registry_file,
        fact_registry_file=fact_registry_file,
    )
    binding = body["semantic_binding"]
    binding["chain_role"] = "action_child"
    for projection in (
        body["permit_decision"]["resource_attributes_json"],
        body["permit_receipt"]["action"]["resource_attributes_json"],
    ):
        projection["permit_semantic_binding_v2"] = copy.deepcopy(binding)
    observed = datetime.fromisoformat(facts["preflight_observed_at"].replace("Z", "+00:00"))
    payload = body["permit_decision"]["canonical_payload"]
    payload["issued_at"] = _iso(observed + timedelta(seconds=30))
    payload["expires_at"] = _iso(observed + timedelta(seconds=120))
    exact._replace_authorization_facts(body, facts)
    return body


def _claims(body: dict) -> dict:
    return exact._claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )


@pytest.mark.parametrize("contract", [STRIPE_TRANSFER, OKTA_GROUP_GRANT], ids=["stripe", "okta"])
@pytest.mark.parametrize("environment", ["sandbox", "live"])
def test_v2_permit_verifies_in_sandbox_and_live(
    contract: tuple[str, str, str, str], environment: str
) -> None:
    facts = _case(contract[0], environment)
    result = adjudicate_permit_exact_v2_body(_body(contract, facts), decision_verdict="supported")
    claims = exact._claim_map(result)

    assert result.semantic_id == contract[1]
    assert result.fact_profile_id == contract[2]
    assert result.authorized_action == contract[0]
    for name in ("permit.type.v1", "permit.exact_target.v1", "permit.material_request.v1"):
        assert claims[name].verdict == "supported", (name, claims[name])


@pytest.mark.parametrize("contract", [STRIPE_TRANSFER, OKTA_GROUP_GRANT], ids=["stripe", "okta"])
def test_v2_compact_pins_resolve_from_bundled_v25_v22(
    contract: tuple[str, str, str, str],
) -> None:
    body = _body(contract, _case(contract[0], "live"))
    body["profile"] = permit_exact_v2.PROFILE_V4
    body["profile_version"] = 4
    for pin in body["contract_pins"].values():
        if isinstance(pin, dict):
            pin.pop("content_base64", None)

    claims = _claims(body)

    assert claims["permit.type.v1"].verdict == "supported", claims["permit.type.v1"]


def test_live_stripe_transfer_claiming_a_dedicated_demo_target_does_not_verify() -> None:
    facts = _case("stripe.transfer.create", "live", valid=False)
    assert facts["provider_environment"] == "provider_live"
    assert facts["target_is_dedicated_demo"] is True

    claims = _claims(_body(STRIPE_TRANSFER, facts))

    assert claims["permit.type.v1"].verdict != "supported", claims["permit.type.v1"]


def test_live_stripe_transfer_with_test_mode_flag_does_not_verify() -> None:
    facts = _case("stripe.transfer.create", "live")
    facts["provider_environment"] = "provider_sandbox"

    claims = _claims(_body(STRIPE_TRANSFER, facts))

    # Sandbox values must all be v1 values: target_is_dedicated_demo is false.
    assert claims["permit.type.v1"].verdict != "supported", claims["permit.type.v1"]


@pytest.mark.parametrize("contract", [STRIPE_TRANSFER, OKTA_GROUP_GRANT], ids=["stripe", "okta"])
def test_v1_permit_naming_provider_live_does_not_verify(
    contract: tuple[str, str, str, str],
) -> None:
    action, semantic_id, profile_id, presentation_id = contract
    v1_contract = (
        action,
        semantic_id.removesuffix(".v2") + ".v1",
        profile_id.removesuffix(".v2") + ".v1",
        presentation_id.removesuffix(".r2") + ".r1",
    )
    facts = _to_v1(_case(action, "live"))

    claims = _claims(
        _body(
            v1_contract,
            facts,
            selector_registry_file="v24.json",
            fact_registry_file="v21.json",
        )
    )

    assert claims["permit.type.v1"].verdict != "supported", claims["permit.type.v1"]


@pytest.mark.parametrize("contract", [STRIPE_TRANSFER, OKTA_GROUP_GRANT], ids=["stripe", "okta"])
def test_v1_sandbox_permit_still_verifies_under_selector_v24(
    contract: tuple[str, str, str, str],
) -> None:
    action, semantic_id, profile_id, presentation_id = contract
    v1_contract = (
        action,
        semantic_id.removesuffix(".v2") + ".v1",
        profile_id.removesuffix(".v2") + ".v1",
        presentation_id.removesuffix(".r2") + ".r1",
    )
    claims = _claims(
        _body(
            v1_contract,
            _to_v1(_case(action, "sandbox")),
            selector_registry_file="v24.json",
            fact_registry_file="v21.json",
        )
    )

    assert claims["permit.type.v1"].verdict == "supported", claims["permit.type.v1"]


@pytest.mark.parametrize("contract", [STRIPE_TRANSFER, OKTA_GROUP_GRANT], ids=["stripe", "okta"])
def test_stale_v2_preflight_is_disproved(contract: tuple[str, str, str, str]) -> None:
    facts = _case(contract[0], "live")
    body = _body(contract, facts)
    expires = datetime.fromisoformat(facts["preflight_expires_at"].replace("Z", "+00:00"))
    body["permit_decision"]["canonical_payload"]["issued_at"] = _iso(expires)
    body["permit_decision"]["canonical_payload"]["expires_at"] = _iso(
        expires + timedelta(seconds=60)
    )
    exact._replace_authorization_facts(body, facts)

    claims = _claims(body)

    reasons = {claim.reason_code for claim in claims.values()}
    assert "PERMIT_PREFLIGHT_WINDOW_INVALID" in reasons, reasons


def test_v2_family_invariant_runs_in_the_pack_path() -> None:
    facts = _case("identity.group_access.grant", "live")
    facts["projected_group_member_count"] = facts["current_group_member_count"] + 2
    assert _validator("schemas/identity-security-exact-facts-v2.schema.json").is_valid(facts)

    claims = _claims(_body(OKTA_GROUP_GRANT, facts))

    reasons = {claim.reason_code for claim in claims.values()}
    assert "PERMIT_IDENTITY_SECURITY_INVARIANT_INVALID" in reasons, reasons


def test_v2_semantic_cannot_be_bound_under_selector_v24() -> None:
    body = _body(STRIPE_TRANSFER, _case("stripe.transfer.create", "live"))
    raw = (PTX / "semantic_registry/v24.json").read_bytes()
    pin = body["contract_pins"]["semantic_selector_registry"]
    pin["content_base64"] = base64.b64encode(raw).decode("ascii")
    pin["sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()

    claims = _claims(body)

    assert claims["permit.type.v1"].verdict != "supported", claims["permit.type.v1"]


# --- presentation ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "contract,title,acronym",
    [
        (STRIPE_TRANSFER, "AI Permit-to-Transfer", "AI-PTT"),
        (OKTA_GROUP_GRANT, "AI Permit-to-Grant-Group-Access", "AI-PTGGA"),
    ],
    ids=["stripe", "okta"],
)
def test_selector_v25_binding_resolves_through_presentation_v27(
    contract: tuple[str, str, str, str], title: str, acronym: str
) -> None:
    binding = _body(contract, _case(contract[0], "live"))["semantic_binding"]

    resolved = resolve_permit_presentation(binding)

    assert resolved["resolution"] == "trusted_signed_semantic"
    assert resolved["customer_title"] == title
    assert resolved["acronym"] == acronym
    assert resolved["presentation_registry_version"] == "keel.presentation_registry.v27"


def test_v2_payout_account_change_falls_back_to_v27_generic_title() -> None:
    binding = {
        "version": "keel.permit_semantic_binding.v2",
        "semantic_id": "keel.action.stripe_connect_payout_account_change.v2",
        "selector_registry_version": "keel.semantic_selector_registry.v25",
    }
    registry, _raw = permit_presentation._presentation_registry_for(binding)
    assert registry["version"] == "keel.presentation_registry.v27"


def test_v27_is_v26_plus_v2_profiles_scoped_to_selector_v25() -> None:
    v26 = _json("presentation_registry/v26.json")
    v27 = _json("presentation_registry/v27.json")
    assert v27["semantic_registry_version"] == "keel.semantic_selector_registry.v25"
    assert v27["profiles"][: len(v26["profiles"])] == v26["profiles"]
    added = v27["profiles"][len(v26["profiles"]) :]
    assert len(added) == 53
    assert all(profile["semantic_id"].endswith(".v2") for profile in added)
    assert v27["fallback_profiles"] == v26["fallback_profiles"]


@pytest.mark.parametrize("selector", [None, *range(1, 25)])
def test_no_older_selector_reaches_presentation_v27(selector: int | None) -> None:
    """Bundling v27 retitles nothing issued under selector v1-v24."""

    selector_version = (
        None if selector is None else f"keel.semantic_selector_registry.v{selector}"
    )
    for profile in _json("presentation_registry/v27.json")["profiles"]:
        binding = {
            "version": "keel.permit_semantic_binding.v2",
            "semantic_id": profile["semantic_id"],
            "non_authorizing_presentation_profile_id": profile["presentation_profile_id"],
        }
        if selector_version is not None:
            binding["selector_registry_version"] = selector_version
        registry, _raw = permit_presentation._presentation_registry_for(binding)
        assert registry["version"] != "keel.presentation_registry.v27", (
            selector,
            profile["presentation_profile_id"],
        )


def test_selector_v25_alias_profile_keeps_the_canonical_identity_registry() -> None:
    binding = {
        "version": "keel.permit_semantic_binding.v2",
        "semantic_id": "keel.action.payment_execute.v1",
        "non_authorizing_presentation_profile_id": "permit_to_pay.r1",
        "selector_registry_version": "keel.semantic_selector_registry.v25",
    }
    registry, _raw = permit_presentation._presentation_registry_for(binding)
    assert registry["version"] == "keel.presentation_registry.v24"
