"""Exit-code precedence and vendored-artifact parity guards for work-chain packs."""

from __future__ import annotations

import hashlib
import os
from importlib import resources
from pathlib import Path

import pytest

from keel_verifier.work_chain import _claim, _report


def _mixed_report(first: str, second: str):
    claims = [
        _claim(
            "permit.work_authority_manifest.v1",
            subject_type="work_root",
            subject_id="00000000-0000-4000-8000-000000000000",
            verdict=first,
            code="WORK_AUTHORITY_SET_HASH_MISMATCH",
            message="synthetic",
        ),
        _claim(
            "permit.work_value_conservation.v1",
            subject_type="work_root",
            subject_id="00000000-0000-4000-8000-000000000000",
            verdict=second,
            code="WORK_VERSION_UNSUPPORTED",
            message="synthetic",
        ),
    ]
    return _report(document={}, artifact={}, claims=claims)


def test_disproved_dominates_unverifiable_scope_exit_code() -> None:
    """A pack containing disproof must exit 1 even when scope is also limited.

    Compliance consumers triage exit 2 as "out of scope / retryable"; a report
    that actually contains a disproved claim must never be masked behind it.
    """

    for order in (("disproved", "unverifiable_scope"), ("unverifiable_scope", "disproved")):
        report = _mixed_report(*order)
        document = report.to_dict()
        assert document["ok"] is False
        assert document["exit_code"] == 1, (
            f"disproved must dominate; got exit {document['exit_code']} for {order}"
        )


def test_unverifiable_scope_alone_still_exits_2() -> None:
    report = _mixed_report("unverifiable_scope", "unverifiable_scope")
    document = report.to_dict()
    assert document["ok"] is False
    assert document["exit_code"] == 2


# --- vendored artifact parity -------------------------------------------------

# vendored resource (under keel_verifier/data/) -> canonical path in keel-permit
_PARITY_MAP = {
    "claim_registry/v2.json": "claim_registry/v2.json",
    "permit_to_x/semantics/permit/value_movement_classification_v1.json": "semantics/permit/value_movement_classification_v1.json",
    "permit_to_x/semantics/permit/action_classification_derivation_v1.json": "semantics/permit/action_classification_derivation_v1.json",
    "semantics/permit/universal_verification_v1.json": "semantics/permit/universal_verification_v1.json",
    "semantics/permit/provider_receipt_state_v1.json": "semantics/permit/provider_receipt_state_v1.json",
    "permit_to_x/test_vectors/action_classification_derivation/v1/corpus.json": "test-vectors/action_classification_derivation/v1/corpus.json",
    "permit_to_x/test_vectors/universal_verification/v1/corpus.json": "test-vectors/universal_verification/v1/corpus.json",
    "permit_to_x/semantic_registry/v1.json": "semantic_registry/v1.json",
    "permit_to_x/semantic_registry/v1.schema.json": "semantic_registry/v1.schema.json",
    # v1 stays vendored for the life of any permit issued under it: bindings
    # embed selector_registry_digest, so a retired registry is still the only
    # correct resolution for those records.
    "permit_to_x/semantic_registry/v2.json": "semantic_registry/v2.json",
    "permit_to_x/semantic_registry/v2.schema.json": "semantic_registry/v2.schema.json",
    "permit_to_x/semantic_registry/v6.json": "semantic_registry/v6.json",
    "permit_to_x/semantic_registry/v6.schema.json": "semantic_registry/v6.schema.json",
    "permit_to_x/fact_profiles/v2.json": "fact_profiles/v2.json",
    "permit_to_x/fact_profiles/v2.schema.json": "fact_profiles/v2.schema.json",
    "permit_to_x/fact_profiles/v4.json": "fact_profiles/v4.json",
    "permit_to_x/fact_profiles/v4.schema.json": "fact_profiles/v4.schema.json",
    "permit_to_x/presentation_registry/v5.json": "presentation_registry/v5.json",
    "permit_to_x/presentation_registry/v5.schema.json": (
        "presentation_registry/v5.schema.json"
    ),
    "permit_to_x/test_vectors/consequence_registry/v2.json": (
        "consequence_registry/test-vectors/v2.json"
    ),
    "permit_to_x/schemas/database-exact-facts-v1.schema.json": (
        "schemas/database-exact-facts-v1.schema.json"
    ),
    "permit_to_x/schemas/permit-semantic-binding-v2.schema.json": "schemas/permit-semantic-binding-v2.schema.json",
    "permit_to_x/schemas/permit-exact-pack-v2.schema.json": "schemas/permit-exact-pack-v2.schema.json",
    "permit_to_x/schemas/adapter-certification-v1.schema.json": "schemas/adapter-certification-v1.schema.json",
    "permit_to_x/schemas/deployment-assurance-v1.schema.json": "schemas/deployment-assurance-v1.schema.json",
    "permit_to_x/schemas/runtime-enforcement-proof-v1.schema.json": "schemas/runtime-enforcement-proof-v1.schema.json",
    "permit_to_x/schemas/permit-bounded-use-v1.schema.json": "schemas/permit-bounded-use-v1.schema.json",
    "permit_to_x/schemas/permit-selective-disclosure-v1.schema.json": "schemas/permit-selective-disclosure-v1.schema.json",
    "permit_to_x/schemas/provider-receipt-v1.schema.json": "schemas/provider-receipt-v1.schema.json",
    "permit_to_x/presentation_registry/v1.json": "presentation_registry/v1.json",
    "permit_to_x/presentation_registry/v1.schema.json": "presentation_registry/v1.schema.json",
    "permit_to_x/presentation_registry/v22.json": "presentation_registry/v22.json",
    "permit_to_x/presentation_registry/v22.schema.json": "presentation_registry/v22.schema.json",
    "permit_to_x/presentation_registry/v23.json": "presentation_registry/v23.json",
    "permit_to_x/presentation_registry/v23.schema.json": "presentation_registry/v23.schema.json",
    "permit_to_x/presentation_registry/v24.json": "presentation_registry/v24.json",
    "permit_to_x/presentation_registry/v24.schema.json": "presentation_registry/v24.schema.json",
    "permit_to_x/presentation_registry/v25.json": "presentation_registry/v25.json",
    "permit_to_x/presentation_registry/v25.schema.json": "presentation_registry/v25.schema.json",
    "permit_to_x/semantic_registry/v23.json": "semantic_registry/v23.json",
    "permit_to_x/semantic_registry/v23.schema.json": "semantic_registry/v23.schema.json",
    "permit_to_x/fact_profiles/v20.json": "fact_profiles/v20.json",
    "permit_to_x/fact_profiles/v20.schema.json": "fact_profiles/v20.schema.json",
    "permit_to_x/schemas/aidbox-fhir-exact-facts-v1.schema.json": (
        "schemas/aidbox-fhir-exact-facts-v1.schema.json"
    ),
    "permit_to_x/test_vectors/fact_profiles/aidbox-v1.json": (
        "fact_profiles/test-vectors/aidbox-v1.json"
    ),
    "permit_to_x/semantic_registry/v24.json": "semantic_registry/v24.json",
    "permit_to_x/semantic_registry/v24.schema.json": "semantic_registry/v24.schema.json",
    "permit_to_x/fact_profiles/v21.json": "fact_profiles/v21.json",
    "permit_to_x/fact_profiles/v21.schema.json": "fact_profiles/v21.schema.json",
    "permit_to_x/schemas/stripe-payout-account-change-exact-facts-v1.schema.json": (
        "schemas/stripe-payout-account-change-exact-facts-v1.schema.json"
    ),
    "permit_to_x/test_vectors/fact_profiles/stripe-payout-account-change-v1.json": (
        "fact_profiles/test-vectors/stripe-payout-account-change-v1.json"
    ),
    "permit_to_x/semantic_registry/v25.json": "semantic_registry/v25.json",
    "permit_to_x/semantic_registry/v25.schema.json": "semantic_registry/v25.schema.json",
    "permit_to_x/fact_profiles/v22.json": "fact_profiles/v22.json",
    "permit_to_x/fact_profiles/v22.schema.json": "fact_profiles/v22.schema.json",
    "permit_to_x/consequence_registry/v14.json": "consequence_registry/v14.json",
    "permit_to_x/consequence_registry/v14.schema.json": "consequence_registry/v14.schema.json",
    "permit_to_x/presentation_registry/v27.json": "presentation_registry/v27.json",
    "permit_to_x/presentation_registry/v27.schema.json": "presentation_registry/v27.schema.json",
    "permit_to_x/review_document_templates/v4.json": "review_document_templates/v4.json",
    "permit_to_x/review_document_templates/v4.schema.json": "review_document_templates/v4.schema.json",
    "permit_to_x/schemas/goal3a-portfolio-exact-facts-v2.schema.json": "schemas/goal3a-portfolio-exact-facts-v2.schema.json",
    "permit_to_x/schemas/stripe-payout-account-change-exact-facts-v2.schema.json": "schemas/stripe-payout-account-change-exact-facts-v2.schema.json",
    "permit_to_x/schemas/commerce-regulated-exact-facts-v2.schema.json": "schemas/commerce-regulated-exact-facts-v2.schema.json",
    "permit_to_x/schemas/procurement-ap-exact-facts-v2.schema.json": "schemas/procurement-ap-exact-facts-v2.schema.json",
    "permit_to_x/schemas/collections-exact-facts-v2.schema.json": "schemas/collections-exact-facts-v2.schema.json",
    "permit_to_x/schemas/insurance-claims-exact-facts-v2.schema.json": "schemas/insurance-claims-exact-facts-v2.schema.json",
    "permit_to_x/schemas/wave5-breadth-exact-facts-v2.schema.json": "schemas/wave5-breadth-exact-facts-v2.schema.json",
    "permit_to_x/schemas/coding-workspace-exact-facts-v2.schema.json": "schemas/coding-workspace-exact-facts-v2.schema.json",
    "permit_to_x/schemas/release-exact-facts-v2.schema.json": "schemas/release-exact-facts-v2.schema.json",
    "permit_to_x/schemas/identity-security-exact-facts-v2.schema.json": "schemas/identity-security-exact-facts-v2.schema.json",
    "permit_to_x/schemas/erp-crm-exact-facts-v2.schema.json": "schemas/erp-crm-exact-facts-v2.schema.json",
    "permit_to_x/test_vectors/fact_profiles/live-environment-v2.json": "fact_profiles/test-vectors/live-environment-v2.json",
    "permit_to_x/review_document_templates/v1.json": "review_document_templates/v1.json",
    "permit_to_x/review_document_templates/v1.schema.json": "review_document_templates/v1.schema.json",
    "permit_to_x/review_document_templates/v2.json": "review_document_templates/v2.json",
    "permit_to_x/review_document_templates/v2.schema.json": "review_document_templates/v2.schema.json",
    "permit_to_x/review_document_templates/v3.json": "review_document_templates/v3.json",
    "permit_to_x/review_document_templates/v3.schema.json": "review_document_templates/v3.schema.json",
    "permit_to_x/test_vectors/permit_to_work/v1/corpus.json": "test-vectors/permit_to_work/v1/corpus.json",
    "comparator_registry/work-payment-authority-v1.json": "comparator_registry/work-payment-authority-v1.json",
    "semantics/work/authority_manifest_v1.json": "semantics/work/authority_manifest_v1.json",
    "semantics/work/child_containment_v1.json": "semantics/work/child_containment_v1.json",
    "semantics/work/execution_authorized_at_boundary_v1.json": "semantics/work/execution_authorized_at_boundary_v1.json",
    "semantics/work/value_conservation_v1.json": "semantics/work/value_conservation_v1.json",
}


def _canonical_root() -> Path:
    env_root = os.getenv("KEEL_PERMIT_PTX_ROOT")
    if not env_root:
        message = (
            "set KEEL_PERMIT_PTX_ROOT to a keel-permit checkout to run the "
            "vendored Permit-to-X artifact parity test"
        )
        if os.getenv("KEEL_REQUIRE_GOLDEN_CORPUS"):
            raise RuntimeError(message)
        pytest.skip(message)
    root = Path(env_root).expanduser()
    if not root.exists():
        raise FileNotFoundError(f"KEEL_PERMIT_PTX_ROOT does not exist: {root}")
    return root


def test_vendored_permit_to_x_artifacts_match_canonical_source() -> None:
    """Every vendored registry/recipe/vector byte-matches keel-permit.

    Guards the cross-repo drift seam the internal self-check cannot see: the
    self-check compares installed bytes to the release manifest, so a
    coordinated regeneration of both would pass silently. This test compares
    against the canonical source of truth instead.
    """

    root = _canonical_root()
    mismatches: list[str] = []
    for vendored, canonical in _PARITY_MAP.items():
        vendored_bytes = (
            resources.files("keel_verifier.data").joinpath(vendored).read_bytes()
        )
        canonical_path = root / canonical
        if not canonical_path.is_file():
            mismatches.append(f"missing canonical file: {canonical}")
            continue
        if (
            hashlib.sha256(vendored_bytes).hexdigest()
            != hashlib.sha256(canonical_path.read_bytes()).hexdigest()
        ):
            mismatches.append(f"drift: {vendored} != {canonical}")
    assert not mismatches, "vendored Permit-to-X artifacts drifted:\n" + "\n".join(
        mismatches
    )
