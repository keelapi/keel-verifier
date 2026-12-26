from __future__ import annotations

import base64
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

import rfc8785
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import as_trust_root
from keel_verifier.canonical.permit_binding import (
    canonical_resource_attributes_payload,
)
from keel_verifier.permit_exact_v2 import (
    DELEGATE_CHILD_LINKAGE_CLAIM,
    ENFORCEMENT_REGIME_AT_DISPATCH_CLAIM,
    ENFORCEMENT_REGIME_AT_ISSUANCE_CLAIM,
    ENFORCEMENT_REGIME_CLAIMS,
    GENERATE_TEXT_EXACT_REQUEST_CLAIM,
    REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM,
    UNIVERSAL_CLAIMS,
    _compose_universal_semantics,
    adjudicate_permit_exact_v2_body,
)
from keel_verifier.verifier import (
    _adjudicate_permit_exact_v2,
    _permit_claim,
    _verify_permit_exact_v2_signed_artifact,
)


ROOT = Path(__file__).resolve().parents[1] / "keel_verifier" / "data"
PTX = ROOT / "permit_to_x"


@pytest.mark.parametrize("initial", ["deny", "challenge", "review", "throttle"])
@pytest.mark.parametrize("version", [2, 3, 4])
def test_final_allow_cannot_override_signed_decision(initial: str, version: int) -> None:
    body = _body()
    body.update(profile=f"keel.permit_exact/v{version}", profile_version=version)
    body["permit_decision"]["canonical_payload"]["decision"] = initial
    body["declared_claims"] = ["permit.decision.v1", "permit.type.v1"]
    result = adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    assert result.claims
    assert all(claim.verdict != "supported" for claim in result.claims)


def test_omitted_authorization_baseline_is_still_checked() -> None:
    body = _body()
    body["declared_claims"] = ["permit.decision.v1"]
    body["permit_receipt"]["action"]["resource_attributes_json"] = {}
    result = adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    claims = _claim_map(result)
    assert set(claims) == {
        "permit.type.v1", "permit.exact_target.v1", "permit.material_request.v1"
    }
    assert claims["permit.exact_target.v1"].verdict == "disproved"


def _digest_bytes(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _digest_object(value: dict) -> str:
    return _digest_bytes(rfc8785.dumps(value))


def _pin(
    path: Path,
    *,
    artifact_id: str,
    version: str | None = None,
) -> dict:
    raw = path.read_bytes()
    payload = json.loads(raw)
    return {
        "artifact_id": artifact_id,
        "version": str(version or payload.get("version") or "draft-2020-12"),
        "sha256": _digest_bytes(raw),
        "media_type": "application/json",
        "content_base64": base64.b64encode(raw).decode("ascii"),
    }


def _signed_shape(fields: dict) -> dict:
    canonical_hash = _digest_object(fields)
    return {
        **fields,
        "canonical_hash": canonical_hash,
        "signature": "ed25519:"
        + base64.b64encode(b"s" * 64).decode("ascii"),
    }


def _real_signed_shape(fields: dict, private_key: Ed25519PrivateKey) -> dict:
    canonical_hash = _digest_object(fields)
    signature = private_key.sign(canonical_hash.encode("utf-8"))
    return {
        **fields,
        "canonical_hash": canonical_hash,
        "signature": "ed25519:" + base64.b64encode(signature).decode("ascii"),
    }


def _body() -> dict:
    selector_path = PTX / "semantic_registry/v3.json"
    selector_registry = json.loads(selector_path.read_text(encoding="utf-8"))
    selector_entry = next(
        entry
        for entry in selector_registry["entries"]
        if entry["semantic_id"] == "keel.action.payment_execute.v1"
    )
    fact_path = PTX / "fact_profiles/v2.json"
    fact_registry = json.loads(fact_path.read_text(encoding="utf-8"))
    fact_profile = fact_registry["profiles"][0]
    facts_schema_path = PTX / "schemas/payment-exact-facts-v1.schema.json"
    classification_corpus = json.loads(
        (
            PTX / "test_vectors/action_classification_derivation/v1/corpus.json"
        ).read_text(encoding="utf-8")
    )
    facts = {
        "version": "keel.payment_exact_facts.v1",
        "fact_profile_id": "keel.facts.payment_exact.v1",
        "action": "payment.execute",
        "amount_minor": 5000,
        "currency": "USD",
        "recipient_reference_commitment": {
            "method": "keel.salted_sha256_jcs.v1",
            "digest": "sha256:" + "a" * 64,
        },
        "payment_rail": "stripe.payment_intent",
        "request_digest": "sha256:" + "6" * 64,
    }
    claim_path = ROOT / "claim_registry/v2.json"
    universal_path = ROOT / "semantics/permit/universal_verification_v1.json"
    provider_semantics_path = ROOT / "semantics/permit/provider_receipt_state_v1.json"
    binding = {
        "version": "keel.permit_semantic_binding.v2",
        "semantic_id": "keel.action.payment_execute.v1",
        "selector_registry_version": selector_registry["version"],
        "selector_registry_digest": _digest_bytes(selector_path.read_bytes()),
        "selector_entry_digest": _digest_object(selector_entry),
        "trusted_source_kind": "action_verb_execute",
        "chain_role": "action_child",
        "action_name": "payment.execute",
        "operation": "payment.execute",
        "governed_surface": "payment_rail",
        "non_authorizing_presentation_profile_id": "permit_to_pay.r1",
        "claim_registry_version": "verifier-claims.v2",
        "claim_registry_digest": _digest_bytes(claim_path.read_bytes()),
        "universal_semantics_id": "keel.permit.universal_verification.v1",
        "universal_semantics_digest": _digest_bytes(universal_path.read_bytes()),
        "fact_profile_id": "keel.facts.payment_exact.v1",
        "fact_profile_registry_version": fact_registry["version"],
        "fact_profile_registry_digest": _digest_bytes(fact_path.read_bytes()),
        "fact_profile_entry_digest": _digest_object(fact_profile),
        "authorization_facts_schema_digest": _digest_bytes(
            facts_schema_path.read_bytes()
        ),
        "authorization_facts_digest": _digest_object(facts),
        "authorization_facts_canonicalization": "rfc8785",
        "derived_at": "2026-07-30T12:00:00Z",
    }
    attributes = {
        "permit_semantic_binding_v2": binding,
        "permit_authorization_facts_v1": facts,
        "payment_classification_v1": classification_corpus["vectors"][0]["facts"],
    }
    permit_id = "permit_test"
    project_id = "project_test"
    return {
        "profile": "keel.permit_exact/v2",
        "profile_version": 2,
        "generated_at": "2026-07-30T12:20:00Z",
        "permit_id": permit_id,
        "project_id": project_id,
        "declared_claims": ["permit.decision.v1", *UNIVERSAL_CLAIMS],
        "semantic_binding": binding,
        "authorization_facts": facts,
        "contract_pins": {
            "claim_registry": _pin(
                claim_path,
                artifact_id="keel.verifier_claim_registry.v2",
            ),
            "semantic_selector_registry": _pin(
                selector_path,
                artifact_id="keel.permit.semantic_selector_registry",
            ),
            "semantic_selector_entry_digest": _digest_object(selector_entry),
            "fact_profile_registry": _pin(
                fact_path,
                artifact_id="keel.permit.fact_profile_registry",
            ),
            "fact_profile_entry_digest": _digest_object(fact_profile),
            "authorization_facts_schema": _pin(
                facts_schema_path,
                artifact_id="keel.permit.payment_exact_facts.v1.schema",
            ),
            "universal_semantics": _pin(
                universal_path,
                artifact_id="keel.permit.universal_verification.v1",
            ),
            "provider_receipt_semantics": _pin(
                provider_semantics_path,
                artifact_id="keel.provider.receipt_state.v1",
            ),
        },
        "permit_decision": {
            "canonical_payload": {
                "permit_id": permit_id,
                "project_id": project_id,
                "decision": "allow",
                "issued_at": "2026-07-30T12:00:00Z",
                "expires_at": "2026-07-30T13:00:00Z",
                "constraints": {},
                "resource_attributes_canonical_hash": (
                    canonical_resource_attributes_payload(attributes)
                ),
            },
            "resource_attributes_json": copy.deepcopy(attributes),
        },
        "permit_receipt": {
            "action": {"resource_attributes_json": copy.deepcopy(attributes)}
        },
        "decision_state": {"decision": "allow", "status": "active"},
        "review_transition": {"status": "not_present"},
        "bounded_use_transitions": [],
        "provider_receipts": [],
        "selective_disclosures": [],
        "scope_evidence": [],
        "does_not_establish": ["external real-world outcome"],
    }


def _body_with_claim_registry_v7_and_recipe(version: str) -> dict:
    body = _body()
    claim_path = ROOT / "claim_registry/v7.json"
    universal_path = (
        ROOT / f"semantics/permit/universal_verification_{version}.json"
    )
    universal = json.loads(universal_path.read_text(encoding="utf-8"))
    artifact_id = str(universal["id"])
    binding = body["semantic_binding"]
    binding.update(
        {
            "claim_registry_version": "verifier-claims.v7",
            "claim_registry_digest": _digest_bytes(claim_path.read_bytes()),
            "universal_semantics_id": artifact_id,
            "universal_semantics_digest": _digest_bytes(
                universal_path.read_bytes()
            ),
        }
    )
    body["contract_pins"]["claim_registry"] = _pin(
        claim_path,
        artifact_id="keel.verifier_claim_registry.v7",
    )
    body["contract_pins"]["universal_semantics"] = _pin(
        universal_path,
        artifact_id=artifact_id,
    )
    attributes = body["permit_decision"]["resource_attributes_json"]
    attributes["permit_semantic_binding_v2"] = copy.deepcopy(binding)
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(
        attributes
    )
    body["permit_decision"]["canonical_payload"][
        "resource_attributes_canonical_hash"
    ] = canonical_resource_attributes_payload(attributes)
    return body


def test_universal_recipe_v7_is_the_exact_released_extension() -> None:
    v6_path = ROOT / "semantics/permit/universal_verification_v6.json"
    v7_path = ROOT / "semantics/permit/universal_verification_v7.json"
    v6 = json.loads(v6_path.read_text(encoding="utf-8"))
    v7 = json.loads(v7_path.read_text(encoding="utf-8"))

    assert hashlib.sha256(v6_path.read_bytes()).hexdigest() == (
        "d84bb5543c60d461ff0fdf1f2155199fb69adb877bd9e081ce364221d56d0bf2"
    )
    assert hashlib.sha256(v7_path.read_bytes()).hexdigest() == (
        "90aa59f07c6907c246b7b783381ac69c7ba8066f6b80e41690426233ff9771ff"
    )
    assert v7["id"] == "keel.permit.universal_verification.v7"
    assert v7["version"] == "v7"
    assert v7["status"] == "released"
    assert v7["extends"] == {
        "artifact_id": "keel.permit.universal_verification.v6",
        "version": "v6",
        "sha256": hashlib.sha256(v6_path.read_bytes()).hexdigest(),
    }
    assert v7["body"] == v6["body"]


def test_v7_adjudicates_identically_while_v6_remains_supported() -> None:
    results = {}
    for version in ("v6", "v7"):
        result = adjudicate_permit_exact_v2_body(
            _body_with_claim_registry_v7_and_recipe(version),
            decision_verdict="supported",
        )
        results[version] = [
            (claim.name, claim.verdict, claim.reason_code)
            for claim in result.claims
        ]

    assert results["v7"] == results["v6"]
    assert results["v7"]


def test_v7_refuses_a_claim_registry_other_than_v7() -> None:
    body = _body_with_claim_registry_v7_and_recipe("v7")
    claim_path = ROOT / "claim_registry/v6.json"
    binding = body["semantic_binding"]
    binding["claim_registry_version"] = "verifier-claims.v6"
    binding["claim_registry_digest"] = _digest_bytes(claim_path.read_bytes())
    body["contract_pins"]["claim_registry"] = _pin(
        claim_path,
        artifact_id="keel.verifier_claim_registry.v6",
    )
    attributes = body["permit_decision"]["resource_attributes_json"]
    attributes["permit_semantic_binding_v2"] = copy.deepcopy(binding)
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(
        attributes
    )
    body["permit_decision"]["canonical_payload"][
        "resource_attributes_canonical_hash"
    ] = canonical_resource_attributes_payload(attributes)

    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
    )

    assert result.claims
    assert {claim.reason_code for claim in result.claims} == {
        "PERMIT_CONTRACT_PIN_VERSION_MISMATCH"
    }


def _v3_work_body(*, runtime_version: int | None = 2) -> dict:
    body = _body()
    claim_path = ROOT / "claim_registry/v5.json"
    universal_path = ROOT / "semantics/permit/universal_verification_v4.json"
    body.update(
        {
            "profile": "keel.permit_exact/v3",
            "profile_version": 3,
            "declared_claims": [
                *body["declared_claims"],
                *ENFORCEMENT_REGIME_CLAIMS,
            ],
        }
    )
    binding = body["semantic_binding"]
    binding.update(
        {
            "claim_registry_version": "verifier-claims.v5",
            "claim_registry_digest": _digest_bytes(claim_path.read_bytes()),
            "universal_semantics_id": "keel.permit.universal_verification.v4",
            "universal_semantics_digest": _digest_bytes(
                universal_path.read_bytes()
            ),
        }
    )
    body["contract_pins"]["claim_registry"] = _pin(
        claim_path,
        artifact_id="keel.verifier_claim_registry.v5",
    )
    body["contract_pins"]["universal_semantics"] = _pin(
        universal_path,
        artifact_id="keel.permit.universal_verification.v4",
    )
    issuance_state = {
        "version": "keel.permit_enforcement_state.v1",
        "surface": "work",
        "effective_mode": "shadow",
        "global_ceiling": "enforce",
        "project_rung": "shadow",
        "mapping_version": "keel.enforcement_rung_mapping.v1",
        "resolved_at": "2026-07-30T12:00:00Z",
        "enforcement_surface_key": "program:work",
    }
    attributes = body["permit_decision"]["resource_attributes_json"]
    attributes["permit_semantic_binding_v2"] = copy.deepcopy(binding)
    attributes["permit_enforcement_state_v1"] = issuance_state
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(
        attributes
    )
    body["permit_decision"]["canonical_payload"][
        "resource_attributes_canonical_hash"
    ] = canonical_resource_attributes_payload(attributes)
    if runtime_version is None:
        body["enforcement_evidence"] = None
        return body

    certification = _signed_shape(
        {
            "version": "keel.adapter_certification.v1",
            "certification_id": "cert_work_test",
            "adapter_id": "keel.test.payment",
            "adapter_version": "1.0.0",
            "semantic_ids": ["keel.action.payment_execute.v1"],
            "governed_surfaces": ["payment_rail"],
            "conformance_vector_set_digest": "sha256:" + "1" * 64,
            "negative_test_results_digest": "sha256:" + "2" * 64,
            "anti_bypass_requirements": ["all effects cross the final gate"],
            "issued_at": "2026-07-30T11:00:00Z",
            "expires_at": "2026-08-30T11:00:00Z",
            "revoked_at": None,
            "revocation_event_digest": None,
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "cert_key",
        }
    )
    deployment = _signed_shape(
        {
            "version": "keel.deployment_assurance.v1",
            "assurance_id": "assurance_work_test",
            "project_id": "project_test",
            "deployment_id": "deployment_work_test",
            "deployment_revision": "revision_test",
            "adapter_certification_id": certification["certification_id"],
            "adapter_certification_digest": certification["canonical_hash"],
            "adapter_id": certification["adapter_id"],
            "adapter_version": certification["adapter_version"],
            "governed_surface": "payment_rail",
            "semantic_ids": ["keel.action.payment_execute.v1"],
            "anti_bypass_evidence_digest": "sha256:" + "3" * 64,
            "verified_at": "2026-07-30T11:05:00Z",
            "expires_at": "2026-08-15T11:05:00Z",
            "revoked_at": None,
            "revocation_event_digest": None,
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "deployment_key",
        }
    )
    runtime_fields = {
        "version": f"keel.runtime_enforcement_proof.v{runtime_version}",
        "proof_id": "proof_work_test",
        "permit_id": "permit_test",
        "project_id": "project_test",
        "dispatch_id": "dispatch_work_test",
        "semantic_id": "keel.action.payment_execute.v1",
        "exact_request_digest": "sha256:" + "6" * 64,
        "adapter_certification_id": certification["certification_id"],
        "adapter_certification_digest": certification["canonical_hash"],
        "deployment_assurance_id": deployment["assurance_id"],
        "deployment_assurance_digest": deployment["canonical_hash"],
        "gate_id": "final_dispatch_gate",
        "gate_revision": "revision_test",
        "gate_result": "allow",
        "pre_effect": True,
        "evaluated_at": "2026-07-30T12:10:00Z",
        "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
        "issuer_key_id": "runtime_key",
    }
    if runtime_version == 2:
        runtime_fields.update(
            {
                "effective_mode": "enforce",
                "global_ceiling": "enforce",
                "project_rung": "enforce",
                "mapping_version": "keel.enforcement_rung_mapping.v1",
                "dispatch_attempted": True,
                "upstream_called": True,
                "enforcement_surface_key": "program:work",
            }
        )
    body["enforcement_evidence"] = {
        "adapter_certification": certification,
        "deployment_assurance": deployment,
        "runtime_enforcement_proof": _signed_shape(runtime_fields),
    }
    return body


def _compact_exact_v4_body() -> dict:
    body = _v3_work_body()
    body["profile"] = "keel.permit_exact/v4"
    body["profile_version"] = 4
    for pin in body["contract_pins"].values():
        if isinstance(pin, dict):
            pin.pop("content_base64", None)
    return body


def _v4_body(
    *,
    semantic_id: str,
    fact_profile_id: str,
    facts: dict,
    action_name: str,
    operation: str,
    governed_surface: str,
    source_kind: str = "action_verb_execute",
    presentation_profile_id: str,
    selector_registry_file: str = "v4.json",
    fact_registry_file: str = "v3.json",
) -> dict:
    """Rebind the canonical pack fixture to one released exact profile."""

    body = _body()
    selector_path = PTX / "semantic_registry" / selector_registry_file
    selector_registry = json.loads(selector_path.read_text(encoding="utf-8"))
    selector_entry = next(
        entry
        for entry in selector_registry["entries"]
        if entry["semantic_id"] == semantic_id
    )
    fact_path = PTX / "fact_profiles" / fact_registry_file
    fact_registry = json.loads(fact_path.read_text(encoding="utf-8"))
    fact_profile = next(
        profile
        for profile in fact_registry["profiles"]
        if profile["fact_profile_id"] == fact_profile_id
    )
    facts_schema_path = PTX / str(fact_profile["facts_schema"])
    binding = body["semantic_binding"]
    binding.update(
        {
            "semantic_id": semantic_id,
            "selector_registry_version": selector_registry["version"],
            "selector_registry_digest": _digest_bytes(selector_path.read_bytes()),
            "selector_entry_digest": _digest_object(selector_entry),
            "trusted_source_kind": source_kind,
            "action_name": action_name,
            "operation": operation,
            "governed_surface": governed_surface,
            "non_authorizing_presentation_profile_id": presentation_profile_id,
            "fact_profile_id": fact_profile_id,
            "fact_profile_registry_version": fact_registry["version"],
            "fact_profile_registry_digest": _digest_bytes(fact_path.read_bytes()),
            "fact_profile_entry_digest": _digest_object(fact_profile),
            "authorization_facts_schema_digest": _digest_bytes(
                facts_schema_path.read_bytes()
            ),
            "authorization_facts_digest": _digest_object(facts),
        }
    )
    attributes = {
        "permit_semantic_binding_v2": copy.deepcopy(binding),
        "permit_authorization_facts_v1": copy.deepcopy(facts),
    }
    body["authorization_facts"] = copy.deepcopy(facts)
    body["permit_decision"]["resource_attributes_json"] = copy.deepcopy(attributes)
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(
        attributes
    )
    body["permit_decision"]["canonical_payload"][
        "resource_attributes_canonical_hash"
    ] = canonical_resource_attributes_payload(attributes)
    body["contract_pins"].update(
        {
            "semantic_selector_registry": _pin(
                selector_path,
                artifact_id="keel.permit.semantic_selector_registry",
            ),
            "semantic_selector_entry_digest": _digest_object(selector_entry),
            "fact_profile_registry": _pin(
                fact_path,
                artifact_id="keel.permit.fact_profile_registry",
            ),
            "fact_profile_entry_digest": _digest_object(fact_profile),
            "authorization_facts_schema": _pin(
                facts_schema_path,
                artifact_id=f"{fact_profile_id}.schema",
            ),
        }
    )
    return body


def _claim_map(result) -> dict[str, object]:
    return {claim.name: claim for claim in result.claims}


def _with_consequence_claim(body: dict, claim_name: str) -> dict:
    """Upgrade one exact fixture to the v4/v3 consequence-claim contract."""

    claim_path = ROOT / "claim_registry/v4.json"
    universal_path = ROOT / "semantics/permit/universal_verification_v3.json"
    body["contract_pins"]["claim_registry"] = _pin(
        claim_path,
        artifact_id="keel.verifier_claim_registry.v4",
    )
    body["contract_pins"]["universal_semantics"] = _pin(
        universal_path,
        artifact_id="keel.permit.universal_verification.v3",
    )
    binding = body["semantic_binding"]
    binding.update(
        {
            "claim_registry_version": "verifier-claims.v4",
            "claim_registry_digest": _digest_bytes(claim_path.read_bytes()),
            "universal_semantics_id": "keel.permit.universal_verification.v3",
            "universal_semantics_digest": _digest_bytes(
                universal_path.read_bytes()
            ),
        }
    )
    for projection in (
        body["permit_decision"]["resource_attributes_json"],
        body["permit_receipt"]["action"]["resource_attributes_json"],
    ):
        projection["permit_semantic_binding_v2"] = copy.deepcopy(binding)
    body["permit_decision"]["canonical_payload"][
        "resource_attributes_canonical_hash"
    ] = canonical_resource_attributes_payload(
        body["permit_decision"]["resource_attributes_json"]
    )
    body["declared_claims"].append(claim_name)
    return body


def _generate_claim_body() -> dict:
    facts = {
        "version": "keel.generate_text_exact_facts.v1",
        "fact_profile_id": "keel.facts.generate_text_exact.v1",
        "action": "ai.generate",
        "operation": "generate.text",
        "provider": "openai",
        "model": "gpt-test",
        "request_digest": "sha256:" + "1" * 64,
        "adapter_id": "managed.openai.chat_completions",
        "adapter_version": "v1",
        "certification_id": "keel.adapter.generate-text.openai.v1",
    }
    body = _with_consequence_claim(
        _v4_body(
            semantic_id="keel.action.generate_text.v1",
            fact_profile_id="keel.facts.generate_text_exact.v1",
            facts=facts,
            action_name="ai.generate",
            operation="generate.text",
            governed_surface="model_provider",
            presentation_profile_id="permit_to_generate_text.r2",
        ),
        GENERATE_TEXT_EXACT_REQUEST_CLAIM,
    )
    certification = _signed_shape(
        {
            "version": "keel.adapter_certification.v1",
            "certification_id": facts["certification_id"],
            "adapter_id": facts["adapter_id"],
            "adapter_version": facts["adapter_version"],
            "semantic_ids": ["keel.action.generate_text.v1"],
            "governed_surfaces": ["model_provider"],
            "conformance_vector_set_digest": "sha256:" + "2" * 64,
            "negative_test_results_digest": "sha256:" + "3" * 64,
            "anti_bypass_requirements": ["all effects cross the final gate"],
            "issued_at": "2026-07-30T11:00:00Z",
            "expires_at": "2026-08-30T11:00:00Z",
            "revoked_at": None,
            "revocation_event_digest": None,
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "cert_key",
        }
    )
    deployment = _signed_shape(
        {
            "version": "keel.deployment_assurance.v1",
            "assurance_id": "assurance_generate_test",
            "project_id": "project_test",
            "deployment_id": "deployment_generate_test",
            "deployment_revision": "revision_test",
            "adapter_certification_id": certification["certification_id"],
            "adapter_certification_digest": certification["canonical_hash"],
            "adapter_id": certification["adapter_id"],
            "adapter_version": certification["adapter_version"],
            "governed_surface": "model_provider",
            "semantic_ids": ["keel.action.generate_text.v1"],
            "anti_bypass_evidence_digest": "sha256:" + "4" * 64,
            "verified_at": "2026-07-30T11:05:00Z",
            "expires_at": "2026-08-15T11:05:00Z",
            "revoked_at": None,
            "revocation_event_digest": None,
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "deployment_key",
        }
    )
    runtime = _signed_shape(
        {
            "version": "keel.runtime_enforcement_proof.v1",
            "proof_id": "proof_generate_test",
            "permit_id": "permit_test",
            "project_id": "project_test",
            "dispatch_id": "dispatch_generate_test",
            "semantic_id": "keel.action.generate_text.v1",
            "exact_request_digest": facts["request_digest"],
            "adapter_certification_id": certification["certification_id"],
            "adapter_certification_digest": certification["canonical_hash"],
            "deployment_assurance_id": deployment["assurance_id"],
            "deployment_assurance_digest": deployment["canonical_hash"],
            "gate_id": "final_dispatch_gate",
            "gate_revision": "revision_test",
            "gate_result": "allow",
            "pre_effect": True,
            "evaluated_at": "2026-07-30T12:10:00Z",
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "runtime_key",
        }
    )
    body["enforcement_evidence"] = {
        "adapter_certification": certification,
        "deployment_assurance": deployment,
        "runtime_enforcement_proof": runtime,
    }
    return body


def _refund_claim_body() -> dict:
    commitment = {
        "method": "keel.salted_sha256_jcs.v1",
        "digest": "sha256:" + "a" * 64,
    }
    facts = {
        "version": "keel.refund_exact_facts.v1",
        "fact_profile_id": "keel.facts.refund_exact.v1",
        "action": "payment.refund",
        "original_payment_reference_commitment": commitment,
        "maximum_amount_minor": 5000,
        "currency": "USD",
        "payer_reference_commitment": commitment,
        "payment_rail": "stripe.refund",
        "reason_commitment": commitment,
        "idempotency_digest": "sha256:" + "2" * 64,
        "request_digest": "sha256:" + "3" * 64,
        "max_uses": 1,
        "expires_at": "2026-07-30T13:00:00Z",
    }
    body = _with_consequence_claim(
        _v4_body(
            semantic_id="keel.action.payment_refund.v1",
            fact_profile_id="keel.facts.refund_exact.v1",
            facts=facts,
            action_name="payment.refund",
            operation="payment.refund",
            governed_surface="payment_rail",
            presentation_profile_id="permit_to_refund.r1",
        ),
        REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM,
    )
    body["permit_decision"]["canonical_payload"]["constraints"] = {
        "usage_limits": {"max_calls": 1}
    }
    return body


def _database_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v5.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    return _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v6.json",
        fact_registry_file="v4.json",
    )


def _payment_ledger_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v6.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    return _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v7.json",
        fact_registry_file="v5.json",
    )


def _transactional_cx_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v7.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v8.json",
        fact_registry_file="v6.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-10T12:00:30Z"
    )
    return body


def _release_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v8.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v9.json",
        fact_registry_file="v7.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-10T12:00:30Z"
    )
    return body


def _identity_security_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v9.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v10.json",
        fact_registry_file="v8.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-10T12:00:30Z"
    )
    return body


def _coding_workspace_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v10.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v11.json",
        fact_registry_file="v9.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-10T12:00:30Z"
    )
    return body


def _collections_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v11.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v12.json",
        fact_registry_file="v10.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-10T12:00:30Z"
    )
    return body


def _insurance_claims_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v12.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v13.json",
        fact_registry_file="v11.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-10T12:00:30Z"
    )
    return body


def _erp_crm_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v13.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v14.json",
        fact_registry_file="v12.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-11T01:00:30Z"
    )
    return body


def _procurement_ap_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v14.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v15.json",
        fact_registry_file="v13.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-11T03:00:30Z"
    )
    return body


def _commerce_regulated_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v15.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v16.json",
        fact_registry_file="v14.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-11T04:00:30Z"
    )
    return body


def _wave5_breadth_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v16.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v17.json",
        fact_registry_file="v15.json",
    )
    body["permit_decision"]["canonical_payload"]["issued_at"] = (
        "2026-08-11T05:00:30Z"
    )
    return body


def _goal3a_portfolio_body_from_vector(vector: dict) -> dict:
    presentation = json.loads(
        (PTX / "presentation_registry/v17.json").read_text(encoding="utf-8")
    )
    presentation_profile_id = next(
        profile["presentation_profile_id"]
        for profile in presentation["profiles"]
        if profile["semantic_id"] == vector["expected_semantic_id"]
    )
    candidate = vector["candidate"]
    body = _v4_body(
        semantic_id=vector["expected_semantic_id"],
        fact_profile_id=vector["expected_fact_profile_id"],
        facts=copy.deepcopy(vector["valid_authorization_facts"]),
        action_name=candidate["action_name"],
        operation=candidate["operation"],
        governed_surface=candidate["governed_surface"],
        source_kind=candidate["trusted_source_kind"],
        presentation_profile_id=presentation_profile_id,
        selector_registry_file="v18.json",
        fact_registry_file="v16.json",
    )
    if vector["expected_semantic_id"] == "keel.action.payment_execute.v1":
        classification_corpus = json.loads(
            (
                PTX
                / "test_vectors/action_classification_derivation/v1/corpus.json"
            ).read_text(encoding="utf-8")
        )
        classification = copy.deepcopy(
            next(
                item["facts"]
                for item in classification_corpus["vectors"]
                if item["id"] == "positive-stripe-value-movement"
            )
        )
        for attributes in (
            body["permit_decision"]["resource_attributes_json"],
            body["permit_receipt"]["action"]["resource_attributes_json"],
        ):
            attributes["payment_classification_v1"] = copy.deepcopy(
                classification
            )
        body["permit_decision"]["canonical_payload"][
            "resource_attributes_canonical_hash"
        ] = canonical_resource_attributes_payload(
            body["permit_decision"]["resource_attributes_json"]
        )
    observed_at = vector["valid_authorization_facts"].get(
        "preflight_observed_at"
    )
    if isinstance(observed_at, str) and observed_at.endswith("Z"):
        issued_at = datetime.fromisoformat(
            observed_at[:-1] + "+00:00"
        ).astimezone(timezone.utc) + timedelta(seconds=30)
        body["permit_decision"]["canonical_payload"]["issued_at"] = (
            issued_at.isoformat().replace("+00:00", "Z")
        )
    else:
        body["permit_decision"]["canonical_payload"]["issued_at"] = (
            "2026-08-12T12:00:30Z"
        )
    return body


def _replace_authorization_facts(body: dict, facts: dict) -> None:
    body["authorization_facts"] = copy.deepcopy(facts)
    binding = body["semantic_binding"]
    binding["authorization_facts_digest"] = _digest_object(facts)
    for projection in (
        body["permit_decision"]["resource_attributes_json"],
        body["permit_receipt"]["action"]["resource_attributes_json"],
    ):
        projection["permit_semantic_binding_v2"] = copy.deepcopy(binding)
        projection["permit_authorization_facts_v1"] = copy.deepcopy(facts)
    body["permit_decision"]["canonical_payload"][
        "resource_attributes_canonical_hash"
    ] = canonical_resource_attributes_payload(
        body["permit_decision"]["resource_attributes_json"]
    )


def _delegate_body_with_linkage() -> dict:
    commitment = {
        "method": "keel.salted_sha256_jcs.v1",
        "digest": "sha256:" + "a" * 64,
    }
    facts = {
        "version": "keel.delegate_exact_facts.v1",
        "fact_profile_id": "keel.facts.delegate_exact.v1",
        "action": "agent.delegate",
        "parent_principal_id": "9e73d2aa-9cc5-45d7-aef7-4f8605d28f31",
        "intended_child_reference_commitment": commitment,
        "delegated_actions": ["payment.execute"],
        "delegated_resources": ["account:test"],
        "delegated_endpoints": ["https://api.example.test"],
        "maximum_depth": 1,
        "maximum_uses": 3,
        "expires_at": "2026-07-30T13:00:00Z",
        "required_identity_assurance": "A1",
        "request_digest": "sha256:" + "e" * 64,
    }
    body = _v4_body(
        semantic_id="keel.action.agent_delegate.v1",
        fact_profile_id="keel.facts.delegate_exact.v1",
        facts=facts,
        action_name="authority.grant",
        operation="agent.delegate",
        governed_surface="agent_delegation",
        source_kind="agent_delegation_service",
        presentation_profile_id="permit_to_delegate.r1",
    )
    claim_path = ROOT / "claim_registry/v3.json"
    universal_path = ROOT / "semantics/permit/universal_verification_v2.json"
    body["contract_pins"]["claim_registry"] = _pin(
        claim_path,
        artifact_id="keel.verifier_claim_registry.v3",
    )
    body["contract_pins"]["universal_semantics"] = _pin(
        universal_path,
        artifact_id="keel.permit.universal_verification.v2",
    )
    binding = body["semantic_binding"]
    binding.update(
        {
            "claim_registry_version": "verifier-claims.v3",
            "claim_registry_digest": _digest_bytes(claim_path.read_bytes()),
            "universal_semantics_id": "keel.permit.universal_verification.v2",
            "universal_semantics_digest": _digest_bytes(
                universal_path.read_bytes()
            ),
        }
    )
    body["permit_decision"]["resource_attributes_json"][
        "permit_semantic_binding_v2"
    ] = copy.deepcopy(binding)
    body["permit_receipt"]["action"]["resource_attributes_json"][
        "permit_semantic_binding_v2"
    ] = copy.deepcopy(binding)
    body["permit_decision"]["canonical_payload"][
        "resource_attributes_canonical_hash"
    ] = canonical_resource_attributes_payload(
        body["permit_decision"]["resource_attributes_json"]
    )
    body["declared_claims"].append(DELEGATE_CHILD_LINKAGE_CLAIM)
    unsigned_linkage = {
        "version": "keel.delegate_child_linkage.v1",
        "evidence_id": "delegate_linkage_test_1",
        "permit_id": "permit_test",
        "project_id": "project_test",
        "semantic_id": "keel.action.agent_delegate.v1",
        "authorization_request_digest": facts["request_digest"],
        "intended_child_reference_commitment": copy.deepcopy(commitment),
        "created_child_reference_commitment": copy.deepcopy(commitment),
        "authority_grant": {
            "edge_id": "edge_1",
            "edge_digest": "sha256:" + "f" * 64,
            "delegate_child_reference_commitment": copy.deepcopy(commitment),
            "issued_at": "2026-07-30T12:05:00Z",
        },
        "creation_evidence_event_id": "evt_delegate_created_1",
        "created_at": "2026-07-30T12:04:00Z",
        "acting_child": {
            "child_reference_commitment": copy.deepcopy(commitment),
            "action_permit_id": "permit_action_1",
            "action_permit_binding_digest": "sha256:" + "b" * 64,
            "authority_chain_digest": "sha256:" + "c" * 64,
            "exact_request_digest": "sha256:" + "d" * 64,
            "dispatched_at": "2026-07-30T12:10:00Z",
        },
        "asserted_at": "2026-07-30T12:20:00Z",
        "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
        "issuer_key_id": "binding_key_1",
        "does_not_establish": [
            "independent real-world identity of the child behind the commitment",
            "correctness of delegated actions",
        ],
    }
    body["scope_evidence"] = [_signed_shape(unsigned_linkage)]
    return body


def _resign_delegate_linkage(body: dict) -> None:
    linkage = copy.deepcopy(body["scope_evidence"][0])
    linkage.pop("canonical_hash", None)
    linkage.pop("signature", None)
    body["scope_evidence"] = [_signed_shape(linkage)]


def test_v4_exact_profiles_are_fact_driven_not_payment_hardcoded() -> None:
    commitment = {
        "method": "keel.salted_sha256_jcs.v1",
        "digest": "sha256:" + "a" * 64,
    }
    cases = (
        (
            {
                "version": "keel.generate_text_exact_facts.v1",
                "fact_profile_id": "keel.facts.generate_text_exact.v1",
                "action": "ai.generate",
                "operation": "generate.text",
                "provider": "openai",
                "model": "gpt-test",
                "request_digest": "sha256:" + "1" * 64,
                "adapter_id": "managed.openai.chat_completions",
                "adapter_version": "v1",
                "certification_id": "keel.adapter.generate-text.openai.v1",
            },
            "keel.action.generate_text.v1",
            "keel.facts.generate_text_exact.v1",
            "ai.generate",
            "generate.text",
            "model_provider",
            "action_verb_execute",
            "permit_to_generate_text.r2",
        ),
        (
            {
                "version": "keel.refund_exact_facts.v1",
                "fact_profile_id": "keel.facts.refund_exact.v1",
                "action": "payment.refund",
                "original_payment_reference_commitment": commitment,
                "maximum_amount_minor": 5000,
                "currency": "USD",
                "payer_reference_commitment": commitment,
                "payment_rail": "stripe.refund",
                "reason_commitment": commitment,
                "idempotency_digest": "sha256:" + "2" * 64,
                "request_digest": "sha256:" + "3" * 64,
                "max_uses": 1,
                "expires_at": "2026-07-30T13:00:00Z",
            },
            "keel.action.payment_refund.v1",
            "keel.facts.refund_exact.v1",
            "payment.refund",
            "payment.refund",
            "payment_rail",
            "action_verb_execute",
            "permit_to_refund.r1",
        ),
        (
            {
                "version": "keel.delegate_exact_facts.v1",
                "fact_profile_id": "keel.facts.delegate_exact.v1",
                "action": "agent.delegate",
                "parent_principal_id": "9e73d2aa-9cc5-45d7-aef7-4f8605d28f31",
                "intended_child_reference_commitment": commitment,
                "delegated_actions": ["payment.execute"],
                "delegated_resources": ["account:test"],
                "delegated_endpoints": ["https://api.example.test"],
                "maximum_depth": 1,
                "maximum_uses": 3,
                "expires_at": "2026-07-30T13:00:00Z",
                "required_identity_assurance": "A1",
                "request_digest": "sha256:" + "4" * 64,
            },
            "keel.action.agent_delegate.v1",
            "keel.facts.delegate_exact.v1",
            "authority.grant",
            "agent.delegate",
            "agent_delegation",
            "agent_delegation_service",
            "permit_to_delegate.r1",
        ),
    )
    for (
        facts,
        semantic_id,
        profile_id,
        action_name,
        operation,
        surface,
        source_kind,
        presentation_id,
    ) in cases:
        result = adjudicate_permit_exact_v2_body(
            _v4_body(
                semantic_id=semantic_id,
                fact_profile_id=profile_id,
                facts=facts,
                action_name=action_name,
                operation=operation,
                governed_surface=surface,
                source_kind=source_kind,
                presentation_profile_id=presentation_id,
            ),
            decision_verdict="supported",
        )
        claims = _claim_map(result)
        assert result.semantic_id == semantic_id
        assert result.fact_profile_id == profile_id
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"
        if profile_id == "keel.facts.refund_exact.v1":
            assert "maximum_amount_minor" not in result.verifier_safe_facts
            assert result.verifier_safe_facts[
                "original_payment_reference_commitment"
            ] == commitment
        if profile_id == "keel.facts.delegate_exact.v1":
            assert "delegated_resources" not in result.verifier_safe_facts
            assert "delegated_endpoints" not in result.verifier_safe_facts
            assert result.verifier_safe_facts["delegated_actions"] == [
                "payment.execute"
            ]


def test_v6_database_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v2.json").read_text(
            encoding="utf-8"
        )
    )

    for vector in vectors["vectors"]:
        result = adjudicate_permit_exact_v2_body(
            _database_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v6_database_cross_action_fact_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v2.json").read_text(
            encoding="utf-8"
        )
    )["vectors"]

    for index, vector in enumerate(vectors):
        body = _database_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(
                body,
                decision_verdict="supported",
            )
        )

        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


def test_v6_coherent_insert_facts_cannot_ride_inside_delete_binding() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v2.json").read_text(
            encoding="utf-8"
        )
    )["vectors"]
    insert = next(vector for vector in vectors if vector["id"] == "database.rows.insert.v1")
    delete = next(vector for vector in vectors if vector["id"] == "database.rows.delete.v1")
    body = _database_body_from_vector(delete)
    _replace_authorization_facts(
        body,
        copy.deepcopy(insert["valid_authorization_facts"]),
    )

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(
            body,
            decision_verdict="supported",
        )
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
    )


def test_v7_payment_ledger_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v3.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _payment_ledger_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v7_payment_ledger_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v3.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]

    for index, vector in enumerate(vectors):
        body = _payment_ledger_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )

        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


def test_v7_coherent_invoice_facts_cannot_ride_in_reconciliation_binding() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v3.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]
    invoice = next(
        vector for vector in vectors if vector["id"] == "payment.invoice.pay.v1"
    )
    reconciliation = next(
        vector
        for vector in vectors
        if vector["id"] == "payment.reconciliation.record.v1"
    )
    body = _payment_ledger_body_from_vector(reconciliation)
    _replace_authorization_facts(
        body,
        copy.deepcopy(invoice["valid_authorization_facts"]),
    )

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
    )


@pytest.mark.parametrize(
    ("vector_id", "field", "invalid_value"),
    (
        ("payment.invoice.pay.v1", "invoice_status_before", "paid"),
        ("ledger.entry.record.v1", "value_conserved", False),
        ("ledger.entry.record.v1", "accounts_distinct", False),
        ("payment.reconciliation.record.v1", "amounts_match", False),
        ("payment.reconciliation.record.v1", "currencies_match", False),
        (
            "payment.reconciliation.record.v1",
            "provider_outcome_state",
            "pending",
        ),
    ),
)
def test_v7_payment_ledger_trusted_preconditions_fail_closed(
    vector_id: str,
    field: str,
    invalid_value: object,
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v3.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _payment_ledger_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts[field] = invalid_value
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_AUTHORIZATION_FACTS_SCHEMA_INVALID"
    )


@pytest.mark.parametrize(
    ("observed_at", "expires_at"),
    (
        ("2026-07-30T11:59:00Z", "2026-07-30T12:00:00Z"),
        ("2026-07-30T12:00:01Z", "2026-07-30T12:04:00Z"),
        ("2026-07-30T11:54:59Z", "2026-07-30T12:04:00Z"),
    ),
)
def test_v7_payment_ledger_preflight_must_be_fresh_at_authorization(
    observed_at: str,
    expires_at: str,
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v3.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == "payment.invoice.pay.v1"
    )
    body = _payment_ledger_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_observed_at"] = observed_at
    facts["preflight_expires_at"] = expires_at
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v8_transactional_cx_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v4.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-5:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _transactional_cx_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v8_transactional_cx_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v4.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-5:]

    for index, vector in enumerate(vectors):
        body = _transactional_cx_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )

        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("vector_id", "mutations"),
    (
        (
            "payment.refund.execute.v2",
            {"amount_minor": 5001, "refundable_amount_minor_before": 5000},
        ),
        (
            "customer.credit.issue.v1",
            {"provider_amount_minor": -1499},
        ),
        (
            "customer.credit.issue.v1",
            {"expected_customer_balance_after_minor": -1499},
        ),
    ),
)
def test_v8_transactional_cx_relational_invariants_fail_closed(
    vector_id: str,
    mutations: dict[str, object],
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v4.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _transactional_cx_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts.update(mutations)
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_TRANSACTIONAL_CX_INVARIANT_INVALID"
    )


@pytest.mark.parametrize(
    ("observed_at", "expires_at"),
    (
        ("2026-08-10T12:00:00Z", "2026-08-10T12:00:30Z"),
        ("2026-08-10T12:00:31Z", "2026-08-10T12:05:00Z"),
        ("2026-08-10T11:59:59Z", "2026-08-10T12:05:00Z"),
    ),
)
def test_v8_transactional_cx_preflight_must_be_fresh_at_authorization(
    observed_at: str,
    expires_at: str,
) -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v4.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-5]
    body = _transactional_cx_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_observed_at"] = observed_at
    facts["preflight_expires_at"] = expires_at
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v9_release_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v5.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _release_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v9_release_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v5.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]

    for index, vector in enumerate(vectors):
        body = _release_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )

        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("vector_id", "mutations"),
    (
        (
            "repository.pull_request.merge.v1",
            {"required_approving_reviews": 2, "observed_approving_reviews": 1},
        ),
        (
            "deployment.commit.deploy.v1",
            {"artifact_revision_sha": "c" * 40},
        ),
        (
            "deployment.commit.deploy.v1",
            {"target_image_digest": "sha256:" + "f" * 64},
        ),
        (
            "deployment.rollback.v1",
            {"rollback_target_image_digest": "sha256:" + "b" * 64},
        ),
        (
            "deployment.rollback.v1",
            {"prior_release_instance_id": "01J5FAILEDVERSION"},
        ),
    ),
)
def test_v9_release_relational_invariants_fail_closed(
    vector_id: str,
    mutations: dict[str, object],
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v5.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _release_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts.update(mutations)
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_RELEASE_INVARIANT_INVALID"
    )


def test_v9_release_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v5.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _release_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-10T12:00:30Z"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v10_identity_security_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v6.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-6:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _identity_security_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v10_identity_security_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v6.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-6:]

    for index, vector in enumerate(vectors):
        body = _identity_security_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )

        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("vector_id", "mutations"),
    (
        (
            "identity.group_access.grant.v1",
            {"projected_group_member_count": 4},
        ),
        (
            "identity.group_access.remove.v1",
            {"projected_group_member_count": 4},
        ),
        (
            "security.indicator.block.v1",
            {"projected_rules_count": 6},
        ),
    ),
)
def test_v10_identity_security_relational_invariants_fail_closed(
    vector_id: str,
    mutations: dict[str, object],
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v6.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _identity_security_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts.update(mutations)
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_IDENTITY_SECURITY_INVARIANT_INVALID"
    )


def test_v10_identity_security_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v6.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _identity_security_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-10T12:00:30Z"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v11_coding_workspace_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v7.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _coding_workspace_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v11_coding_workspace_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v7.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]

    for index, vector in enumerate(vectors):
        body = _coding_workspace_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )

        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("vector_id", "mutations"),
    (
        ("code.package.install.v1", {"target_dependency_version": "absent"}),
        ("repository.branch.push.v1", {"target_branch": "main"}),
        ("repository.pull_request.create.v1", {"head_branch": "main"}),
    ),
)
def test_v11_coding_workspace_relational_invariants_fail_closed(
    vector_id: str,
    mutations: dict[str, object],
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v7.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _coding_workspace_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts.update(mutations)
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_CODING_WORKSPACE_INVARIANT_INVALID"
    )


def test_v11_coding_workspace_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v7.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _coding_workspace_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-10T12:00:30Z"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v12_collections_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v8.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-4:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _collections_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v12_collections_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v8.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-4:]

    for index, vector in enumerate(vectors):
        body = _collections_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )
        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("vector_id", "mutations"),
    (
        (
            "collections.payment.collect.v1",
            {"amount_minor": 12001},
        ),
        (
            "collections.payment_plan.create.v1",
            {"total_plan_amount_minor": 11999},
        ),
        (
            "collections.autopay.change.v1",
            {"requested_collection_method": "send_invoice"},
        ),
    ),
)
def test_v12_collections_relational_invariants_fail_closed(
    vector_id: str,
    mutations: dict[str, object],
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v8.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _collections_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts.update(mutations)
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_COLLECTIONS_INVARIANT_INVALID"
    )


def test_v12_collections_notice_rejects_arbitrary_template() -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v8.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == "collections.notice.send.v1"
    )
    body = _collections_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["template_id"] = "arbitrary-message"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_AUTHORIZATION_FACTS_SCHEMA_INVALID"
    )


def test_v12_collections_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v8.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _collections_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-10T12:00:30Z"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v13_insurance_claims_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v9.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-4:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _insurance_claims_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v13_insurance_claims_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v9.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-4:]

    for index, vector in enumerate(vectors):
        body = _insurance_claims_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )
        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("vector_id", "mutations"),
    (
        (
            "insurance.claim.decision.record.v1",
            {"decision_reason_code": "coverage_exclusion_applies"},
        ),
        (
            "insurance.claim.settlement.set.v1",
            {"settlement_amount_minor": 150001},
        ),
        (
            "insurance.claim.payment.send.v1",
            {"payment_amount_minor": 149999},
        ),
        (
            "insurance.claim.notice.send.v1",
            {"template_id": "claim-denial-notice"},
        ),
    ),
)
def test_v13_insurance_claims_relational_invariants_fail_closed(
    vector_id: str,
    mutations: dict[str, object],
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v9.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _insurance_claims_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts.update(mutations)
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_INSURANCE_CLAIMS_INVARIANT_INVALID"
    )


def test_v13_insurance_claims_decision_requires_bound_human_review() -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v9.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == "insurance.claim.decision.record.v1"
    )
    body = _insurance_claims_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["human_review_required"] = False
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_AUTHORIZATION_FACTS_SCHEMA_INVALID"
    )


def test_v13_insurance_claims_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v9.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _insurance_claims_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-10T12:00:30Z"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v14_erp_crm_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v10.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _erp_crm_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v14_erp_crm_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v10.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-3:]

    for index, vector in enumerate(vectors):
        body = _erp_crm_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )
        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("vector_id", "mutations"),
    (
        (
            "crm.deal.stage.change.v1",
            {"requested_stage_id": "qualifiedtobuy"},
        ),
        (
            "crm.customer.record.update.v1",
            {
                "value_after_commitment": {
                    "method": "keel.salted_sha256_jcs.v1",
                    "digest": "sha256:" + "9" * 64,
                }
            },
        ),
        (
            "crm.quote.create.v1",
            {"total_amount_minor": 115001},
        ),
    ),
)
def test_v14_erp_crm_relational_invariants_fail_closed(
    vector_id: str,
    mutations: dict[str, object],
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v10.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _erp_crm_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts.update(mutations)
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_ERP_CRM_INVARIANT_INVALID"
    )


def test_v14_erp_crm_rejects_non_test_provider_environment() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v10.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _erp_crm_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["provider_environment"] = "production"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_AUTHORIZATION_FACTS_SCHEMA_INVALID"
    )


def test_v14_erp_crm_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v10.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _erp_crm_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-11T01:00:30Z"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v15_procurement_ap_exact_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v11.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-6:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _procurement_ap_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)

        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v15_procurement_ap_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v11.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-6:]

    for index, vector in enumerate(vectors):
        body = _procurement_ap_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)

        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )
        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


def test_v15_procurement_commit_cannot_exceed_observed_budget() -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v11.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == "procurement.spend.commit.v1"
    )
    body = _procurement_ap_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["total_amount_minor"] = facts["available_budget_minor"] + 1
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_PROCUREMENT_AP_INVARIANT_INVALID"
    )


@pytest.mark.parametrize(
    ("field", "value"),
    (("stripe_livemode", True), ("existing_transfer_count", 1)),
)
def test_v15_ap_payment_release_rejects_unsafe_stripe_state(
    field: str,
    value: object,
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v11.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == "ap.invoice.payment.release.v1"
    )
    body = _procurement_ap_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts[field] = value
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_AUTHORIZATION_FACTS_SCHEMA_INVALID"
    )


def test_v15_procurement_ap_rejects_wrong_provider_environment() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v11.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _procurement_ap_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["provider_environment"] = "self_hosted_synthetic"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_AUTHORIZATION_FACTS_SCHEMA_INVALID"
    )


def test_v15_procurement_ap_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v11.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _procurement_ap_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-11T03:00:30Z"
    _replace_authorization_facts(body, facts)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v16_commerce_regulated_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v12.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-15:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _commerce_regulated_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)
        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v16_commerce_regulated_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v12.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-15:]

    for index, vector in enumerate(vectors):
        body = _commerce_regulated_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)
        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )
        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("consequence_id", "field", "value"),
    (
        ("commerce.inventory.reserve.v1", "available_unit_count", 2),
        ("benefits.eligibility.change.v1", "requested_eligibility_status", "ineligible"),
        ("healthcare.appointment.schedule.v1", "appointment_end_at", "2026-08-20T16:00:00Z"),
        ("healthcare.patient_administrative_record.update.v1", "requested_record_version", 3),
    ),
)
def test_v16_commerce_regulated_relational_invariants_fail_closed(
    consequence_id: str,
    field: str,
    value: object,
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v12.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == consequence_id
    )
    body = _commerce_regulated_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts[field] = value
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_COMMERCE_REGULATED_INVARIANT_INVALID"
    )


def test_v16_commerce_regulated_rejects_wrong_provider_environment() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v12.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-15]
    body = _commerce_regulated_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["provider_environment"] = "provider_sandbox"
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_AUTHORIZATION_FACTS_SCHEMA_INVALID"
    )


def test_v16_commerce_regulated_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v12.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _commerce_regulated_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-11T04:00:30Z"
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v17_wave5_breadth_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v13.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-33:]

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _wave5_breadth_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)
        assert result.semantic_id == vector["expected_semantic_id"]
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["candidate"]["action_name"]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


def test_v17_wave5_cross_action_profile_substitution_is_disproved() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v13.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-33:]

    for index, vector in enumerate(vectors):
        body = _wave5_breadth_body_from_vector(vector)
        facts = copy.deepcopy(vector["valid_authorization_facts"])
        facts["fact_profile_id"] = vectors[(index + 1) % len(vectors)][
            "expected_fact_profile_id"
        ]
        _replace_authorization_facts(body, facts)
        claims = _claim_map(
            adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
        )
        assert claims["permit.type.v1"].verdict == "disproved"
        assert claims["permit.type.v1"].reason_code == (
            "PERMIT_TYPE_FACT_PROFILE_MISMATCH"
        )


@pytest.mark.parametrize(
    ("consequence_id", "field", "value"),
    (
        ("sales.discount.offer.v1", "discount_basis_points", 1500),
        (
            "marketing.campaign.budget.change.v1",
            "requested_daily_budget_minor",
            15000,
        ),
        ("calendar.event.create.v1", "event_end_at", "2026-08-20T17:00:00Z"),
        ("sales.email.send.v1", "daily_send_count_before", 20),
        ("physical.relay.actuate.v1", "requested_relay_state", "open"),
    ),
)
def test_v17_wave5_relational_invariants_fail_closed(
    consequence_id: str,
    field: str,
    value: object,
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v13.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == consequence_id
    )
    body = _wave5_breadth_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts[field] = value
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_WAVE5_BREADTH_INVARIANT_INVALID"
    )


@pytest.mark.parametrize(
    "field",
    (
        "physical_safety_interlock_armed",
        "human_safety_signoff_present",
        "emergency_stop_verified",
    ),
)
def test_v17_wave5_physical_actions_require_signed_safety_facts(field: str) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v13.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == "physical.access.unlock.v1"
    )
    body = _wave5_breadth_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts[field] = False
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"


def test_v17_wave5_rejects_wrong_provider_environment() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v13.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-33]
    body = _wave5_breadth_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["provider_environment"] = "production"
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_AUTHORIZATION_FACTS_SCHEMA_INVALID"
    )


def test_v17_wave5_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v13.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _wave5_breadth_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-11T05:00:30Z"
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_v18_goal3a_portfolio_profiles_verify_from_published_vectors() -> None:
    vectors = json.loads(
        (PTX / "test_vectors/consequence_registry/v15.json").read_text(
            encoding="utf-8"
        )
    )["vectors"]

    assert len(vectors) == 96

    for vector in vectors:
        result = adjudicate_permit_exact_v2_body(
            _goal3a_portfolio_body_from_vector(vector),
            decision_verdict="supported",
        )
        claims = _claim_map(result)
        assert result.semantic_id == vector["expected_semantic_id"], (
            vector["id"],
            {
                name: (claim.verdict, claim.reason_code)
                for name, claim in claims.items()
            },
        )
        assert result.fact_profile_id == vector["expected_fact_profile_id"]
        assert result.authorized_action == vector["valid_authorization_facts"][
            "action"
        ]
        assert claims["permit.type.v1"].verdict == "supported"
        assert claims["permit.exact_target.v1"].verdict == "supported"
        assert claims["permit.material_request.v1"].verdict == "supported"


@pytest.mark.parametrize(
    ("vector_id", "field", "value"),
    (
        ("stripe.connect.transfer.send.v1", "destination_charges_enabled", False),
        ("stripe.connect.transfer.send.v1", "destination_payouts_enabled", False),
        ("cloud.service.scale.v1", "desired_machine_count", 1),
    ),
)
def test_v18_goal3a_relational_invariants_fail_closed(
    vector_id: str,
    field: str,
    value: object,
) -> None:
    vector = next(
        item
        for item in json.loads(
            (PTX / "test_vectors/consequence_registry/v14.json").read_text(
                encoding="utf-8"
            )
        )["vectors"]
        if item["id"] == vector_id
    )
    body = _goal3a_portfolio_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    if vector_id == "cloud.service.scale.v1":
        value = facts["current_machine_count"]
    facts[field] = value
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == (
        "PERMIT_GOAL3A_PORTFOLIO_INVARIANT_INVALID"
    )


def test_v18_goal3a_preflight_must_be_fresh_at_authorization() -> None:
    vector = json.loads(
        (PTX / "test_vectors/consequence_registry/v14.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][-1]
    body = _goal3a_portfolio_body_from_vector(vector)
    facts = copy.deepcopy(vector["valid_authorization_facts"])
    facts["preflight_expires_at"] = "2026-08-12T12:00:29Z"
    _replace_authorization_facts(body, facts)
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )
    assert claims["permit.type.v1"].verdict == "disproved"
    assert claims["permit.type.v1"].reason_code == "PERMIT_PREFLIGHT_WINDOW_INVALID"


def test_generate_text_specific_claim_requires_and_proves_certified_adapter() -> None:
    result = adjudicate_permit_exact_v2_body(
        _generate_claim_body(),
        decision_verdict="supported",
        signed_artifact_verifier=lambda _artifact, _purpose, _time: (True, None),
    )
    claims = _claim_map(result)

    assert claims["permit.enforced_at_certified_boundary.v1"].verdict == "supported"
    assert claims[GENERATE_TEXT_EXACT_REQUEST_CLAIM].verdict == "supported"
    assert claims[GENERATE_TEXT_EXACT_REQUEST_CLAIM].reason_code == (
        "GENERATE_TEXT_EXACT_REQUEST_VERIFIED"
    )


def test_generate_text_specific_claim_rejects_adapter_fact_substitution() -> None:
    body = _generate_claim_body()
    evidence = body["enforcement_evidence"]
    certification = copy.deepcopy(evidence["adapter_certification"])
    certification.pop("canonical_hash")
    certification.pop("signature")
    certification["adapter_id"] = "managed.openai.substituted"
    certification = _signed_shape(certification)
    deployment = copy.deepcopy(evidence["deployment_assurance"])
    deployment.pop("canonical_hash")
    deployment.pop("signature")
    deployment.update(
        {
            "adapter_id": certification["adapter_id"],
            "adapter_certification_digest": certification["canonical_hash"],
        }
    )
    deployment = _signed_shape(deployment)
    runtime = copy.deepcopy(evidence["runtime_enforcement_proof"])
    runtime.pop("canonical_hash")
    runtime.pop("signature")
    runtime.update(
        {
            "adapter_certification_digest": certification["canonical_hash"],
            "deployment_assurance_digest": deployment["canonical_hash"],
        }
    )
    evidence.update(
        {
            "adapter_certification": certification,
            "deployment_assurance": deployment,
            "runtime_enforcement_proof": _signed_shape(runtime),
        }
    )

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(
            body,
            decision_verdict="supported",
            signed_artifact_verifier=lambda _artifact, _purpose, _time: (
                True,
                None,
            ),
        )
    )

    assert claims["permit.enforced_at_certified_boundary.v1"].verdict == "supported"
    assert claims[GENERATE_TEXT_EXACT_REQUEST_CLAIM].verdict == "disproved"
    assert claims[GENERATE_TEXT_EXACT_REQUEST_CLAIM].reason_code == (
        "GENERATE_TEXT_ADAPTER_BINDING_MISMATCH"
    )


def test_refund_specific_claim_proves_original_payment_relationship() -> None:
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(
            _refund_claim_body(),
            decision_verdict="supported",
        )
    )

    assert claims[REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM].verdict == "supported"
    assert claims[REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM].reason_code == (
        "REFUND_ORIGINAL_PAYMENT_BOUND"
    )
    assert "funds returned" in " ".join(
        claims[REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM].does_not_establish
    )


def test_refund_specific_claim_rejects_signed_expiry_divergence() -> None:
    body = _refund_claim_body()
    body["permit_decision"]["canonical_payload"]["expires_at"] = (
        "2026-07-30T14:00:00Z"
    )

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims[REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM].verdict == "disproved"
    assert claims[REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM].reason_code == (
        "REFUND_SIGNED_LIMITS_MISMATCH"
    )


def test_pinned_recipe_fails_when_required_consequence_claim_is_omitted() -> None:
    body = _refund_claim_body()
    body["declared_claims"].remove(REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert REFUND_ORIGINAL_PAYMENT_BOUND_CLAIM in claims
    assert all(
        claim.reason_code == "PERMIT_CONDITIONAL_CLAIM_MISSING"
        for claim in claims.values()
    )


def test_v2_emits_every_declared_claim_once() -> None:
    result = adjudicate_permit_exact_v2_body(
        _body(),
        decision_verdict="supported",
    )
    claims = _claim_map(result)

    assert len(result.claims) == len(UNIVERSAL_CLAIMS)
    assert set(claims) == set(UNIVERSAL_CLAIMS)
    assert claims["permit.type.v1"].verdict == "supported"
    assert claims["permit.exact_target.v1"].verdict == "supported"
    assert claims["permit.material_request.v1"].verdict == "supported"


def test_delegate_child_linkage_proves_created_granted_and_acting_child() -> None:
    result = adjudicate_permit_exact_v2_body(
        _delegate_body_with_linkage(),
        decision_verdict="supported",
        signed_artifact_verifier=lambda _artifact, _purpose, _time: (True, None),
    )
    claims = _claim_map(result)

    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].verdict == "supported"
    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].reason_code == (
        "DELEGATE_CHILD_LINKAGE_VERIFIED"
    )
    assert "independent real-world identity" in " ".join(
        claims[DELEGATE_CHILD_LINKAGE_CLAIM].does_not_establish
    )


@pytest.mark.parametrize(
    ("mutate", "reason_code"),
    (
        (
            lambda evidence: evidence["created_child_reference_commitment"].update(
                {"digest": "sha256:" + "1" * 64}
            ),
            "DELEGATE_CREATED_CHILD_MISMATCH",
        ),
        (
            lambda evidence: evidence["authority_grant"][
                "delegate_child_reference_commitment"
            ].update({"digest": "sha256:" + "2" * 64}),
            "DELEGATE_GRANT_CHILD_MISMATCH",
        ),
        (
            lambda evidence: evidence["acting_child"][
                "child_reference_commitment"
            ].update({"digest": "sha256:" + "3" * 64}),
            "DELEGATE_ACTING_CHILD_MISMATCH",
        ),
    ),
)
def test_delegate_child_linkage_disproves_child_substitution(
    mutate,
    reason_code: str,
) -> None:
    body = _delegate_body_with_linkage()
    linkage = body["scope_evidence"][0]
    mutate(linkage)
    _resign_delegate_linkage(body)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(
            body,
            decision_verdict="supported",
            signed_artifact_verifier=lambda _artifact, _purpose, _time: (
                True,
                None,
            ),
        )
    )

    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].verdict == "disproved"
    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].reason_code == reason_code


def test_delegate_child_linkage_without_dispatch_is_insufficient() -> None:
    body = _delegate_body_with_linkage()
    body["scope_evidence"][0]["acting_child"] = None
    _resign_delegate_linkage(body)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(
            body,
            decision_verdict="supported",
            signed_artifact_verifier=lambda _artifact, _purpose, _time: (
                True,
                None,
            ),
        )
    )

    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].verdict == (
        "insufficient_evidence"
    )
    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].reason_code == (
        "DELEGATE_ACTING_CHILD_EVIDENCE_MISSING"
    )


def test_delegate_child_linkage_requires_a_valid_keel_signature() -> None:
    claims = _claim_map(
        adjudicate_permit_exact_v2_body(
            _delegate_body_with_linkage(),
            decision_verdict="supported",
            signed_artifact_verifier=lambda _artifact, _purpose, _time: (
                False,
                "untrusted Delegate linkage signing key",
            ),
        )
    )

    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].verdict == "unverifiable_scope"
    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].reason_code == (
        "DELEGATE_CHILD_LINKAGE_SIGNATURE_INVALID"
    )


def test_delegate_child_linkage_rejects_causally_impossible_dispatch() -> None:
    body = _delegate_body_with_linkage()
    body["scope_evidence"][0]["acting_child"]["dispatched_at"] = (
        "2026-07-30T12:03:00Z"
    )
    _resign_delegate_linkage(body)

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(
            body,
            decision_verdict="supported",
            signed_artifact_verifier=lambda _artifact, _purpose, _time: (
                True,
                None,
            ),
        )
    )

    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].verdict == "disproved"
    assert claims[DELEGATE_CHILD_LINKAGE_CLAIM].reason_code == (
        "DELEGATE_ACTING_CHILD_TIME_INVALID"
    )
    assert claims["permit.valid_at_dispatch.v1"].verdict == "insufficient_evidence"
    assert claims["permit.revocation_at_dispatch.v1"].verdict == "unverifiable_scope"
    assert claims["provider.completed.v1"].reason_code == (
        "PROVIDER_STATE_EVIDENCE_MISSING"
    )
    assert "independent truth of a provider assertion" in claims[
        "provider.completed.v1"
    ].does_not_establish
    assert "provider completion" in claims[
        "provider.accepted.v1"
    ].does_not_establish
    assert all(claim.does_not_establish for claim in claims.values())


def test_v2_receipt_projection_divergence_disproves_exact_target() -> None:
    body = _body()
    body["permit_receipt"]["action"]["resource_attributes_json"][
        "permit_authorization_facts_v1"
    ]["recipient_reference_commitment"]["digest"] = "sha256:" + "f" * 64

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["permit.type.v1"].verdict == "supported"
    assert claims["permit.exact_target.v1"].verdict == "disproved"
    assert claims["permit.exact_target.v1"].reason_code == (
        "PERMIT_EXACT_TARGET_MISMATCH"
    )


def test_v2_contract_pin_digest_mismatch_never_silently_drops_claims() -> None:
    body = _body()
    body["contract_pins"]["fact_profile_registry"]["sha256"] = "sha256:" + "0" * 64

    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
    )

    assert len(result.claims) == len(UNIVERSAL_CLAIMS)
    assert all(claim.verdict == "disproved" for claim in result.claims)
    assert all(
        claim.reason_code == "PERMIT_CONTRACT_PIN_DIGEST_MISMATCH"
        for claim in result.claims
    )
    assert all(claim.does_not_establish for claim in result.claims)


def test_v4_compact_contract_pins_resolve_from_allowlisted_bundled_history() -> None:
    body = _compact_exact_v4_body()

    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
    )

    assert result.claims
    assert all(
        claim.reason_code != "PERMIT_CONTRACT_PIN_MISSING"
        for claim in result.claims
    )
    assert all(
        "content_base64" not in pin
        for pin in body["contract_pins"].values()
        if isinstance(pin, dict)
    )


def test_v4_compact_contract_pin_digest_mismatch_fails_closed() -> None:
    body = _compact_exact_v4_body()
    body["contract_pins"]["fact_profile_registry"]["sha256"] = (
        "sha256:" + "0" * 64
    )

    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
    )

    assert result.claims
    assert all(claim.verdict == "unverifiable_scope" for claim in result.claims)
    assert all(
        claim.reason_code == "PERMIT_CONTRACT_PIN_UNSUPPORTED"
        for claim in result.claims
    )


def test_v3_still_requires_embedded_contract_bytes() -> None:
    body = _v3_work_body()
    body["contract_pins"]["fact_profile_registry"].pop("content_base64")

    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
    )

    assert result.claims
    assert all(claim.verdict == "disproved" for claim in result.claims)
    assert all(
        claim.reason_code == "PERMIT_EXACT_PACK_SCHEMA_INVALID"
        for claim in result.claims
    )


def test_v2_supports_validity_certified_boundary_bounded_use_and_provider_state() -> None:
    body = _body()
    body["permit_decision"]["canonical_payload"]["constraints"] = {
        "usage_limits": {"max_calls": 1}
    }
    certification = _signed_shape(
        {
            "version": "keel.adapter_certification.v1",
            "certification_id": "cert_test",
            "adapter_id": "keel.test.payment",
            "adapter_version": "1.0.0",
            "semantic_ids": ["keel.action.payment_execute.v1"],
            "governed_surfaces": ["payment_rail"],
            "conformance_vector_set_digest": "sha256:" + "1" * 64,
            "negative_test_results_digest": "sha256:" + "2" * 64,
            "anti_bypass_requirements": ["all effects cross the final gate"],
            "issued_at": "2026-07-30T11:00:00Z",
            "expires_at": "2026-08-30T11:00:00Z",
            "revoked_at": None,
            "revocation_event_digest": None,
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "cert_key",
        }
    )
    deployment = _signed_shape(
        {
            "version": "keel.deployment_assurance.v1",
            "assurance_id": "assurance_test",
            "project_id": "project_test",
            "deployment_id": "deployment_test",
            "deployment_revision": "revision_test",
            "adapter_certification_id": "cert_test",
            "adapter_certification_digest": certification["canonical_hash"],
            "adapter_id": "keel.test.payment",
            "adapter_version": "1.0.0",
            "governed_surface": "payment_rail",
            "semantic_ids": ["keel.action.payment_execute.v1"],
            "anti_bypass_evidence_digest": "sha256:" + "3" * 64,
            "verified_at": "2026-07-30T11:05:00Z",
            "expires_at": "2026-08-15T11:05:00Z",
            "revoked_at": None,
            "revocation_event_digest": None,
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "deployment_key",
        }
    )
    runtime = _signed_shape(
        {
            "version": "keel.runtime_enforcement_proof.v1",
            "proof_id": "proof_test",
            "permit_id": "permit_test",
            "project_id": "project_test",
            "dispatch_id": "dispatch_test",
            "semantic_id": "keel.action.payment_execute.v1",
            "exact_request_digest": "sha256:" + "6" * 64,
            "adapter_certification_id": "cert_test",
            "adapter_certification_digest": certification["canonical_hash"],
            "deployment_assurance_id": "assurance_test",
            "deployment_assurance_digest": deployment["canonical_hash"],
            "gate_id": "final_dispatch_gate",
            "gate_revision": "revision_test",
            "gate_result": "allow",
            "pre_effect": True,
            "evaluated_at": "2026-07-30T12:10:00Z",
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "runtime_key",
        }
    )
    transition = _signed_shape(
        {
            "version": "keel.permit_bounded_use.v1",
            "counter_id": "counter_test",
            "permit_id": "permit_test",
            "project_id": "project_test",
            "counter_sequence": 1,
            "previous_transition_digest": None,
            "dispatch_id": "dispatch_test",
            "maximum_uses": 1,
            "consumed_before": 0,
            "consumed_after": 1,
            "exact_request_digest": "sha256:" + "6" * 64,
            "idempotency_key_commitment": {
                "method": "keel.hmac_sha256_jcs.v1",
                "digest": "sha256:" + "8" * 64,
            },
            "occurred_at": "2026-07-30T12:10:00Z",
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "bounded_key",
        }
    )
    body["enforcement_evidence"] = {
        "adapter_certification": certification,
        "deployment_assurance": deployment,
        "runtime_enforcement_proof": runtime,
    }
    body["bounded_use_transitions"] = [transition]
    body["provider_receipts"] = [
        {
            "version": "keel.provider_receipt.v1",
            "receipt_id": "receipt_test",
            "permit_id": "permit_test",
            "project_id": "project_test",
            "dispatch_id": "dispatch_test",
            "receipt_sequence": 1,
            "provider": "stripe",
            "operation": "payment.execute",
            "semantic_id": "keel.action.payment_execute.v1",
            "state": "accepted",
            "observed_at": "2026-07-30T12:10:01Z",
            "source_class": "provider_response",
            "provider_reference_commitment": {
                "method": "keel.randomized_sha256_jcs.v1",
                "digest": "sha256:" + "a" * 64,
            },
            "provider_http_status": 200,
            "exact_request_digest": "sha256:" + "6" * 64,
            "previous_receipt_digest": None,
            "evidence_digest": "sha256:" + "b" * 64,
            "reason_code": None,
            "does_not_establish": [
                "provider completion",
                "external real-world outcome",
            ],
        }
    ]

    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
        signed_artifact_verifier=lambda _artifact, _purpose, _time: (True, None),
        revocation_scope_faithful=True,
        effective_revocation_at=None,
        bounded_use_scope_faithful=True,
        matching_accepted_dispatches=1,
    )
    claims = _claim_map(result)

    for name in (
        "permit.valid_at_dispatch.v1",
        "permit.revocation_at_dispatch.v1",
        "permit.enforced_at_certified_boundary.v1",
        "permit.bounded_use.v1",
        "permit.single_use.v1",
        "permit.replay_prevented.v1",
        "permit.idempotency_bound.v1",
        "provider.receipt_state.v1",
        "provider.accepted.v1",
    ):
        assert claims[name].verdict == "supported", name
    assert claims["provider.completed.v1"].verdict == "insufficient_evidence"
    assert "provider completion" in claims[
        "provider.accepted.v1"
    ].does_not_establish
    assert "settlement" in claims["provider.accepted.v1"].does_not_establish
    assert "independent truth of a provider assertion" in claims[
        "provider.receipt_state.v1"
    ].does_not_establish


def test_transport_observation_can_prove_rejection_but_not_acceptance() -> None:
    body = _body()
    body["provider_receipts"] = [
        {
            "version": "keel.provider_receipt.v1",
            "receipt_id": "receipt_transport_rejected",
            "permit_id": "permit_test",
            "project_id": "project_test",
            "dispatch_id": "dispatch_test",
            "receipt_sequence": 1,
            "provider": "stripe",
            "operation": "payment.execute",
            "semantic_id": "keel.action.payment_execute.v1",
            "state": "rejected",
            "observed_at": "2026-07-30T12:10:01Z",
            "source_class": "keel_transport_observation",
            "provider_http_status": 409,
            "exact_request_digest": "sha256:" + "6" * 64,
            "previous_receipt_digest": None,
            "evidence_digest": "sha256:" + "b" * 64,
            "reason_code": "provider.conflict",
            "does_not_establish": [
                "provider acceptance",
                "external real-world outcome",
            ],
        }
    ]

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(body, decision_verdict="supported")
    )

    assert claims["provider.receipt_state.v1"].verdict == "supported"
    assert claims["provider.rejected.v1"].verdict == "supported"
    assert claims["provider.accepted.v1"].verdict == "insufficient_evidence"


def test_v2_expiry_boundary_is_exclusive() -> None:
    body = _body()
    body["permit_decision"]["canonical_payload"]["expires_at"] = (
        "2026-07-30T12:10:00Z"
    )
    transition = _signed_shape(
        {
            "version": "keel.permit_bounded_use.v1",
            "counter_id": "counter_test",
            "permit_id": "permit_test",
            "project_id": "project_test",
            "counter_sequence": 1,
            "previous_transition_digest": None,
            "dispatch_id": "dispatch_test",
            "maximum_uses": 1,
            "consumed_before": 0,
            "consumed_after": 1,
            "exact_request_digest": "sha256:" + "6" * 64,
            "idempotency_key_commitment": {
                "method": "keel.hmac_sha256_jcs.v1",
                "digest": "sha256:" + "8" * 64,
            },
            "occurred_at": "2026-07-30T12:10:00Z",
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
            "issuer_key_id": "bounded_key",
        }
    )
    body["permit_decision"]["canonical_payload"]["constraints"] = {
        "usage_limits": {"max_calls": 1}
    }
    body["bounded_use_transitions"] = [transition]

    claims = _claim_map(
        adjudicate_permit_exact_v2_body(
            body,
            decision_verdict="supported",
            signed_artifact_verifier=lambda _artifact, _purpose, _time: (True, None),
        )
    )

    assert claims["permit.valid_at_dispatch.v1"].verdict == "disproved"
    assert claims["permit.valid_at_dispatch.v1"].reason_code == (
        "PERMIT_EXPIRED_AT_DISPATCH"
    )


def test_v2_verifier_adapter_emits_structured_claims() -> None:
    decision_claim = _permit_claim(
        "permit.decision.v1",
        subject_type="permit",
        subject_id="permit_test",
        verdict="supported",
        reason_code="PERMIT_DECISION_SUPPORTED",
        message="signed Permit decision verified",
    )

    claims, summary = _adjudicate_permit_exact_v2(
        body=_body(),
        decision_claim=decision_claim,
        key_manifest_source=None,
    )
    by_name = {claim.name: claim for claim in claims}

    assert set(by_name) == set(UNIVERSAL_CLAIMS)
    assert by_name["permit.type.v1"].aggregate_verdict == "supported"
    assert by_name["permit.valid_at_dispatch.v1"].aggregate_verdict == (
        "insufficient_evidence"
    )
    assert summary["semantic_id"] == "keel.action.payment_execute.v1"
    assert summary["fact_profile_id"] == "keel.facts.payment_exact.v1"


def test_v21_action_gateway_payment_contract_pin_is_supported() -> None:
    facts = copy.deepcopy(_body()["authorization_facts"])
    facts["payment_rail"] = "stripe.connect.transfer"
    body = _v4_body(
        semantic_id="keel.action.payment_execute.v1",
        fact_profile_id="keel.facts.payment_exact.v1",
        facts=facts,
        action_name="payment.execute",
        operation="payment.execute",
        governed_surface="keel_action_gateway",
        source_kind="action_gateway_service",
        presentation_profile_id="permit_to_pay.r1",
        selector_registry_file="v21.json",
        fact_registry_file="v18.json",
    )
    classification = copy.deepcopy(
        _body()["permit_decision"]["resource_attributes_json"][
            "payment_classification_v1"
        ]
    )
    for attributes in (
        body["permit_decision"]["resource_attributes_json"],
        body["permit_receipt"]["action"]["resource_attributes_json"],
    ):
        attributes["payment_classification_v1"] = copy.deepcopy(classification)
    body["permit_decision"]["canonical_payload"][
        "resource_attributes_canonical_hash"
    ] = canonical_resource_attributes_payload(
        body["permit_decision"]["resource_attributes_json"]
    )

    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
        signed_artifact_verifier=lambda _artifact, _purpose, _time: (True, None),
    )
    claims = _claim_map(result)

    assert claims["permit.type.v1"].verdict == "supported"
    assert claims["permit.exact_target.v1"].verdict == "supported"


def test_v3_proves_distinct_work_issuance_and_dispatch_regimes() -> None:
    result = adjudicate_permit_exact_v2_body(
        _v3_work_body(),
        decision_verdict="supported",
        signed_artifact_verifier=lambda _artifact, _purpose, _time: (True, None),
    )
    claims = _claim_map(result)

    assert claims[ENFORCEMENT_REGIME_AT_ISSUANCE_CLAIM].verdict == "supported"
    assert claims[ENFORCEMENT_REGIME_AT_ISSUANCE_CLAIM].reason_code == (
        "ENFORCEMENT_REGIME_AT_ISSUANCE_VERIFIED"
    )
    assert claims[ENFORCEMENT_REGIME_AT_DISPATCH_CLAIM].verdict == "supported"
    assert claims[ENFORCEMENT_REGIME_AT_DISPATCH_CLAIM].reason_code == (
        "ENFORCEMENT_REGIME_AT_DISPATCH_VERIFIED"
    )


def test_v3_public_claims_render_with_the_pinned_recipe_semantics() -> None:
    decision_claim = _permit_claim(
        "permit.decision.v1",
        subject_type="permit",
        subject_id="permit_test",
        verdict="supported",
        reason_code="PERMIT_DECISION_SUPPORTED",
        message="signed Permit decision verified",
    )

    claims, _summary = _adjudicate_permit_exact_v2(
        body=_v3_work_body(),
        decision_claim=decision_claim,
        key_manifest_source=None,
    )

    rendered = {claim.name: claim.to_dict() for claim in claims}
    assert rendered[ENFORCEMENT_REGIME_AT_ISSUANCE_CLAIM]["semantics"] == [
        {
            "id": "keel.permit.universal_verification.v4",
            "hash": _digest_bytes(
                (ROOT / "semantics/permit/universal_verification_v4.json").read_bytes()
            ),
        }
    ]


def test_v3_historical_runtime_v1_reports_regime_not_recorded() -> None:
    result = adjudicate_permit_exact_v2_body(
        _v3_work_body(runtime_version=1),
        decision_verdict="supported",
        signed_artifact_verifier=lambda _artifact, _purpose, _time: (True, None),
    )
    claims = _claim_map(result)

    assert claims[ENFORCEMENT_REGIME_AT_ISSUANCE_CLAIM].verdict == "supported"
    assert claims[ENFORCEMENT_REGIME_AT_DISPATCH_CLAIM].verdict == (
        "insufficient_evidence"
    )
    assert claims[ENFORCEMENT_REGIME_AT_DISPATCH_CLAIM].reason_code == (
        "ENFORCEMENT_REGIME_AT_DISPATCH_NOT_RECORDED"
    )


def test_v3_missing_work_claims_fails_every_declared_claim() -> None:
    body = _v3_work_body(runtime_version=None)
    body["declared_claims"] = [
        name for name in body["declared_claims"] if name not in ENFORCEMENT_REGIME_CLAIMS
    ]
    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
    )

    assert result.claims
    assert all(claim.verdict == "disproved" for claim in result.claims)
    assert all(
        claim.reason_code == "PERMIT_CONDITIONAL_CLAIM_MISSING"
        for claim in result.claims
    )


def test_v3_tampered_dispatch_regime_is_disproved() -> None:
    body = _v3_work_body()
    runtime = body["enforcement_evidence"]["runtime_enforcement_proof"]
    runtime["effective_mode"] = "shadow"
    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict="supported",
        signed_artifact_verifier=lambda _artifact, _purpose, _time: (True, None),
    )
    claims = _claim_map(result)

    assert claims[ENFORCEMENT_REGIME_AT_DISPATCH_CLAIM].verdict == "disproved"
    assert claims[ENFORCEMENT_REGIME_AT_DISPATCH_CLAIM].reason_code == (
        "ENFORCEMENT_DISPATCH_PROOF_INVALID"
    )


def test_universal_v4_composes_inherited_consequence_and_work_rules() -> None:
    v4 = json.loads(
        (ROOT / "semantics/permit/universal_verification_v4.json").read_text(
            encoding="utf-8"
        )
    )

    effective = _compose_universal_semantics(v4, source="test universal v4")

    body = effective["body"]
    assert set(body["conditional_claims"]) == {
        "keel.action.generate_text.v1",
        "keel.action.payment_refund.v1",
        "keel.action.agent_delegate.v1",
    }
    assert body["conditional_evidence_claims"]["program:work"] == {
        "issuance": [ENFORCEMENT_REGIME_AT_ISSUANCE_CLAIM],
        "dispatch": [ENFORCEMENT_REGIME_AT_DISPATCH_CLAIM],
    }
    assert body["claim_registry_version"] == "verifier-claims.v5"


def test_bounded_use_child_uses_pinned_permit_binding_authority(
    tmp_path: Path,
) -> None:
    private_key = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    key_id = "permit-binding-test-key"
    manifest = tmp_path / "trust-root.json"
    manifest.write_text(
        json.dumps(
            {
                "keys": [
                    {
                        "key_id": key_id,
                        "algorithm": "ed25519",
                        "public_key": (
                            "ed25519:" + base64.b64encode(public_key).decode("ascii")
                        ),
                        "purpose": "permit_binding_signing",
                        "status": "active",
                        "valid_from": "2026-01-01T00:00:00Z",
                        "valid_to": None,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    transition = _real_signed_shape(
        {
            "version": "keel.permit_bounded_use.v1",
            "occurred_at": "2026-07-30T12:10:00Z",
            "issuer_key_id": key_id,
            "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
        },
        private_key,
    )

    verified, error = _verify_permit_exact_v2_signed_artifact(
        transition,
        "permit_bounded_use_signing",
        "occurred_at",
        key_manifest_source=as_trust_root(manifest),
    )

    assert verified is True
    assert error is None

    delegate_verified, delegate_error = _verify_permit_exact_v2_signed_artifact(
        transition,
        "delegate_child_linkage_signing",
        "occurred_at",
        key_manifest_source=as_trust_root(manifest),
    )
    assert delegate_verified is True
    assert delegate_error is None

    unrelated_verified, unrelated_error = _verify_permit_exact_v2_signed_artifact(
        transition,
        "runtime_enforcement_signing",
        "occurred_at",
        key_manifest_source=as_trust_root(manifest),
    )
    assert unrelated_verified is False
    assert "runtime_enforcement_signing" in str(unrelated_error)
