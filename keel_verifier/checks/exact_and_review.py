"""Exact-action permits and their review records."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from keel_verifier.canonical.permit_binding import CLOSURE_RFC8785_BINDING_VERSION
from keel_verifier.verdicts import ClaimVerdict, verdict_value
from keel_verifier.semantics import (
    CLOSURE_FORMAT_V2_ID,
    PERMIT_DECISION_ID,
    PERMIT_REVIEW_TRANSITION_ID,
    RELEASED_ARTIFACT_HASHES,
)
from keel_verifier.checks.constants import (
    PERMIT_BINDING_SIGNING_PURPOSE,
    PERMIT_BOUNDED_USE_SIGNING_PURPOSE,
    DELEGATE_CHILD_LINKAGE_SIGNING_PURPOSE,
)
from keel_verifier.checks.documents import _parse_iso_or_none
from keel_verifier.checks.signatures import _verify_ed25519
from keel_verifier.checks.key_trust import _resolve_trust_key, _key_manifest_source_for_args
from keel_verifier.checks.closures import _verify_closure_v2_signature
from keel_verifier.checks.claims import _permit_claim
from keel_verifier.checks.bundle import (
    _bundle_signer_trust_for_args,
    _verify_self_attesting_bundle_payload,
)
from keel_verifier.checks.permit_decision import (
    _adjudicate_permit_decision_v1,
    _adjudicate_permit_review_transition_v1,
)


_PERMIT_EXACT_CHILD_TRUST_PURPOSE_ALIASES = {
    # Bounded-use transitions are runtime child evidence issued by the same
    # Keel Permit-binding authority. The artifact's version and signature
    # profile domain-separate the signed payload; the trust root intentionally
    # continues to publish the underlying authority as permit_binding_signing.
    PERMIT_BOUNDED_USE_SIGNING_PURPOSE: PERMIT_BINDING_SIGNING_PURPOSE,
    DELEGATE_CHILD_LINKAGE_SIGNING_PURPOSE: PERMIT_BINDING_SIGNING_PURPOSE,
}
PERMIT_EXACT_ACTION_CLAIM_NAME = "permit.exact_action.v1"


def _adjudicate_permit_exact_action_v1(
    *,
    body: dict[str, Any],
    decision_claim: ClaimVerdict,
) -> tuple[ClaimVerdict, dict[str, Any] | None]:
    """Adjudicate exact-action evidence only after the signed decision.

    The exact claim deliberately consumes the decision claim as a dependency:
    receipt projections never become an authority source and an invalid or
    unsupported decision can never be upgraded by a self-consistent exact pack.
    """

    permit_id = str(body.get("permit_id") or "") or None
    if decision_claim.aggregate_verdict != verdict_value("supported"):
        decision_verdict = decision_claim.aggregate_verdict
        claim_verdict = (
            "disproved"
            if decision_verdict == verdict_value("disproved")
            else "unverifiable_scope"
            if decision_verdict == verdict_value("unverifiable_scope")
            else "insufficient_evidence"
        )
        return (
            _permit_claim(
                PERMIT_EXACT_ACTION_CLAIM_NAME,
                subject_type="permit_exact_action",
                subject_id=permit_id,
                verdict=claim_verdict,
                reason_code="PERMIT_EXACT_ACTION_SIGNED_DECISION_UNSUPPORTED",
                message=(
                    "exact-action evidence requires a separately supported "
                    "signed Permit decision"
                ),
                evidence=[
                    "body.permit_decision",
                    "claim.permit.decision.v1",
                ],
            ),
            None,
        )

    from keel_verifier.permit_exact import verify_permit_exact_body

    try:
        summary = verify_permit_exact_body(body)
    except Exception as exc:
        detail = str(exc)
        lowered = detail.lower()
        if any(
            marker in lowered
            for marker in (
                " is required",
                " is missing",
                " must be present",
                "absent",
                "could not load",
            )
        ):
            claim_verdict = "insufficient_evidence"
            reason_code = "PERMIT_EXACT_ACTION_EVIDENCE_MISSING"
        elif "unsupported" in lowered:
            claim_verdict = "unverifiable_scope"
            reason_code = "PERMIT_EXACT_ACTION_UNSUPPORTED"
        else:
            claim_verdict = "disproved"
            reason_code = "PERMIT_EXACT_ACTION_DISPROVED"
        return (
            _permit_claim(
                PERMIT_EXACT_ACTION_CLAIM_NAME,
                subject_type="permit_exact_action",
                subject_id=permit_id,
                verdict=claim_verdict,
                reason_code=reason_code,
                message=f"exact-action verification failed: {detail}",
                evidence=[
                    "body.permit_decision.resource_attributes_json",
                    "body.permit_receipt.action.resource_attributes_json",
                    "body.permit_semantic_binding_v1",
                    "body.permit_authorization_facts_v1",
                ],
            ),
            None,
        )

    return (
        _permit_claim(
            PERMIT_EXACT_ACTION_CLAIM_NAME,
            subject_type="permit_exact_action",
            subject_id=permit_id,
            verdict="supported",
            reason_code="PERMIT_EXACT_ACTION_SUPPORTED",
            message=(
                "exact Permit type, authorization facts, and trusted action "
                "classification are bound to the supported signed decision"
            ),
            evidence=[
                "body.permit_decision",
                "body.permit_decision.resource_attributes_json",
                "body.permit_receipt.action.resource_attributes_json",
                "body.permit_semantic_binding_v1",
                "body.permit_authorization_facts_v1",
            ],
        ),
        summary,
    )


def _verify_permit_exact_v2_signed_artifact(
    artifact: Mapping[str, Any],
    purpose: str,
    signed_at_field: str,
    *,
    key_manifest_source: str | None,
) -> tuple[bool, str | None]:
    """Verify a universal-contract child artifact against pinned trust."""

    signed_at = _parse_iso_or_none(artifact.get(signed_at_field))
    if signed_at is None:
        return False, f"{signed_at_field} is missing or malformed"
    trust_purpose = _PERMIT_EXACT_CHILD_TRUST_PURPOSE_ALIASES.get(purpose, purpose)
    trusted_pub, trust_source, trust_error = _resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=str(artifact.get("issuer_key_id") or "") or None,
        purpose=trust_purpose,
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=key_manifest_source,
        signing_time=signed_at,
    )
    if trusted_pub is None:
        return False, trust_error or "no pinned signing key is available"
    canonical_hash = artifact.get("canonical_hash")
    signature = artifact.get("signature")
    if not isinstance(canonical_hash, str) or not isinstance(signature, str):
        return False, "signed artifact hash or signature is missing"
    if not _verify_ed25519(
        trusted_pub,
        canonical_hash.encode("utf-8"),
        signature,
    ):
        return False, f"Ed25519 signature is invalid ({trust_source})"
    return True, None


def _adjudicate_permit_exact_v2(
    *,
    body: dict[str, Any],
    decision_claim: ClaimVerdict,
    key_manifest_source: str | None,
) -> tuple[list[ClaimVerdict], dict[str, Any]]:
    """Adjudicate the fact-profile-driven universal verification contract."""

    from keel_verifier.permit_exact_v2 import adjudicate_permit_exact_v2_body

    transition = body.get("review_transition")
    transition_verdict = "insufficient_evidence"
    if isinstance(transition, dict) and transition.get("status") == "present":
        transition_verdict = _adjudicate_permit_review_transition_v1(
            export_document=body,
            key_manifest_source=key_manifest_source,
        ).aggregate_verdict
    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict=decision_claim.aggregate_verdict,
        review_transition_verdict=transition_verdict,
        signed_artifact_verifier=lambda artifact, purpose, signed_at_field: (
            _verify_permit_exact_v2_signed_artifact(
                artifact,
                purpose,
                signed_at_field,
                key_manifest_source=key_manifest_source,
            )
        ),
    )
    contract_pins = body.get("contract_pins")
    universal_pin = (
        contract_pins.get("universal_semantics")
        if isinstance(contract_pins, dict)
        else None
    )
    exact_semantics: list[dict[str, Any]] = []
    if isinstance(universal_pin, dict):
        artifact_id = universal_pin.get("artifact_id")
        artifact_hash = universal_pin.get("sha256")
        if isinstance(artifact_id, str) and isinstance(artifact_hash, str):
            exact_semantics = [{"id": artifact_id, "hash": artifact_hash}]
    claims: list[ClaimVerdict] = []
    for assessment in result.claims:
        claim = _permit_claim(
            assessment.name,
            subject_type="permit_exact",
            subject_id=result.permit_id or None,
            verdict=assessment.verdict,
            reason_code=assessment.reason_code,
            message=assessment.message,
            evidence=list(assessment.evidence),
        )
        if assessment.does_not_establish:
            claim = replace(
                claim,
                does_not_establish=list(assessment.does_not_establish),
            )
        claim = replace(claim, semantics=exact_semantics)
        claims.append(claim)
    return (
        claims,
        {
            "profile": body.get("profile"),
            "permit_id": result.permit_id,
            "project_id": result.project_id,
            "semantic_id": result.semantic_id,
            "fact_profile_id": result.fact_profile_id,
            "authorized_action": result.authorized_action,
            "semantic_binding": (
                dict(body["semantic_binding"])
                if isinstance(body.get("semantic_binding"), Mapping)
                else None
            ),
            "authorization_facts": dict(result.verifier_safe_facts),
            "decision": result.decision,
            "status": result.status,
            "issued_at": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("issued_at")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "expires_at": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("expires_at")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "subject_id": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("subject_id")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "subject_type": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("subject_type")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "account_id": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("account_id")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "key_id": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("binding_key_id")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "bounded_use_transitions": [
                dict(item)
                for item in body.get("bounded_use_transitions", [])
                if isinstance(item, Mapping)
            ],
            "provider_receipts": [
                dict(item)
                for item in body.get("provider_receipts", [])
                if isinstance(item, Mapping)
            ],
            "does_not_establish": [
                str(item)
                for item in body.get("does_not_establish", [])
                if isinstance(item, str)
            ],
        },
    )


def _adjudicate_mcp_review_journey_v1(
    *,
    body: dict[str, Any],
    args: argparse.Namespace,
) -> tuple[list[ClaimVerdict], dict[str, Any], str | None]:
    """Verify the review-to-execution link without claiming universal enforcement.

    The review hash and approval requirement hash cited by the execution
    Permit are opaque to this export. The checked link is the signed reviewed
    Permit ID plus the exact request hash signed by both Permit decisions.
    """

    claims: list[ClaimVerdict] = []
    reviewed_id = body.get("reviewed_permit_id")
    execution_id = body.get("execution_permit_id")
    project_id = body.get("project_id")

    def check(ok: bool, code: str, message: str, evidence: list[str]) -> None:
        claims.append(
            replace(
                _permit_claim(
                    "mcp.review_journey.v1",
                    subject_type="mcp_review_journey",
                    subject_id=str(reviewed_id or ""),
                    verdict="supported" if ok else "disproved",
                    reason_code=code,
                    message=message,
                    evidence=evidence,
                ),
                semantics=[
                    {"id": semantic_id, "hash": RELEASED_ARTIFACT_HASHES[semantic_id]}
                    for semantic_id in (
                        PERMIT_DECISION_ID,
                        PERMIT_REVIEW_TRANSITION_ID,
                        CLOSURE_FORMAT_V2_ID,
                    )
                ],
            )
        )

    def nested_bundle(name: str) -> dict[str, Any] | None:
        value = body.get(name)
        if not isinstance(value, dict):
            check(False, "MCP_JOURNEY_BUNDLE_MISSING", f"{name} is missing", [name])
            return None
        ok, error, inner, _, _, _ = _verify_self_attesting_bundle_payload(
            value,
            signer_trust=_bundle_signer_trust_for_args(args),
            artifact_id=name,
            check_tsa=True,
        )
        if not ok or not isinstance(inner, dict) or inner.get("profile") != "keel.permit_exact/v4":
            check(
                False,
                "MCP_JOURNEY_BUNDLE_INVALID",
                f"{name} has invalid signature, integrity, or profile: {error}",
                [name],
            )
            return None
        return inner

    reviewed = nested_bundle("reviewed_permit_bundle")
    if reviewed is None:
        return claims, {}, claims[-1].message
    reviewed_decision = reviewed.get("permit_decision")
    reviewed_attrs = (
        reviewed_decision.get("resource_attributes_json")
        if isinstance(reviewed_decision, dict)
        else None
    )
    reviewed_facts = (
        reviewed_attrs.get("permit_authorization_facts_v1")
        if isinstance(reviewed_attrs, dict)
        else None
    )
    reviewed_signed = (
        reviewed_decision.get("canonical_payload") if isinstance(reviewed_decision, dict) else None
    )
    reviewed_claim = _adjudicate_permit_decision_v1(
        export_document=reviewed,
        key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(reviewed_claim)
    if reviewed_claim.aggregate_verdict != verdict_value("supported"):
        return claims, {}, reviewed_claim.message
    check(
        isinstance(reviewed_signed, dict)
        and reviewed.get("permit_id") == reviewed_id
        and reviewed.get("project_id") == project_id
        and reviewed_signed.get("permit_id") == reviewed_id
        and reviewed_signed.get("project_id") == project_id
        and reviewed_signed.get("decision") == "challenge"
        and reviewed_signed.get("provider") == "mcp",
        "MCP_JOURNEY_REVIEW_IDENTITY",
        "reviewed Permit identity, project, and challenge decision agree",
        ["reviewed_permit_bundle.body.permit_decision"],
    )
    if claims[-1].aggregate_verdict != verdict_value("supported"):
        return claims, {}, claims[-1].message
    has_execution = (
        execution_id is not None
        or body.get("execution_permit_bundle") is not None
        or body.get("execution_closure") is not None
    )
    transition_payload = reviewed.get("review_transition")
    if (
        not has_execution
        and isinstance(transition_payload, dict)
        and transition_payload.get("status") == "not_present"
    ):
        return (
            claims,
            {
                "profile": "keel.mcp_review_journey/v1",
                "state": "review_without_approval_transition_in_export",
                "reviewed_permit_id": reviewed_id,
            },
            None,
        )
    approval_claim = _adjudicate_permit_review_transition_v1(
        export_document=reviewed,
        key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(approval_claim)
    if approval_claim.aggregate_verdict != verdict_value("supported"):
        return claims, {}, approval_claim.message
    transition = reviewed["review_transition"]["signed_event"]
    check(
        transition.get("permit_id") == reviewed_id
        and transition.get("project_id") == project_id
        and transition.get("to_decision") == "allow",
        "MCP_JOURNEY_APPROVAL_IDENTITY",
        "signed approval transition names the reviewed Permit",
        ["reviewed_permit_bundle.body.review_transition"],
    )
    if claims[-1].aggregate_verdict != verdict_value("supported"):
        return claims, {}, claims[-1].message

    if not has_execution:
        return (
            claims,
            {
                "profile": "keel.mcp_review_journey/v1",
                "state": "review_approved_execution_not_in_export",
                "reviewed_permit_id": reviewed_id,
            },
            None,
        )

    execution = nested_bundle("execution_permit_bundle")
    if execution is None:
        return claims, {}, claims[-1].message
    execution_claim = _adjudicate_permit_decision_v1(
        export_document=execution,
        key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(execution_claim)
    if execution_claim.aggregate_verdict != verdict_value("supported"):
        return claims, {}, execution_claim.message
    execution_decision = execution.get("permit_decision")
    execution_signed = (
        execution_decision.get("canonical_payload")
        if isinstance(execution_decision, dict)
        else None
    )
    execution_attrs = (
        execution_decision.get("resource_attributes_json")
        if isinstance(execution_decision, dict)
        else None
    )
    citation = (
        execution_attrs.get("mcp_review_resume_v1") if isinstance(execution_attrs, dict) else None
    )
    check(
        isinstance(execution_signed, dict)
        and isinstance(reviewed_signed, dict)
        and isinstance(citation, dict)
        and execution_id != reviewed_id
        and execution.get("permit_id") == execution_id
        and execution.get("project_id") == project_id
        and execution_signed.get("permit_id") == execution_id
        and execution_signed.get("project_id") == project_id
        and execution_signed.get("decision") == "allow"
        and execution_signed.get("provider") == "mcp"
        and citation.get("reviewed_permit_id") == reviewed_id
        and isinstance(reviewed_facts, dict)
        and isinstance(execution_signed.get("final_request_hash"), str)
        and reviewed_facts.get("request_digest")
        == f"sha256:{execution_signed.get('final_request_hash')}"
        and isinstance(execution_attrs.get("permit_authorization_facts_v1"), dict)
        and all(
            isinstance(reviewed_facts.get(field), str)
            and bool(reviewed_facts[field])
            and reviewed_facts[field]
            == execution_attrs["permit_authorization_facts_v1"].get(field)
            for field in ("action", "fact_profile_id", "request_digest")
        ),
        "MCP_JOURNEY_EXECUTION_LINK",
        "signed execution Permit cites the approved reviewed Permit and the same exact request",
        [
            "reviewed_permit_bundle.body.permit_decision",
            "execution_permit_bundle.body.permit_decision",
        ],
    )
    if claims[-1].aggregate_verdict != verdict_value("supported"):
        return claims, {}, claims[-1].message

    if reviewed_signed.get("org_id") != execution_signed.get("org_id"):
        check(
            False,
            "MCP_JOURNEY_TENANT",
            "Reviewed and execution decisions name different tenants.",
            ["canonical_payload.org_id"],
        )
        return claims, {}, claims[-1].message

    closure = body.get("execution_closure")
    closure_status = None
    receipt = execution.get("permit_receipt")
    digests = receipt.get("result_digests") if isinstance(receipt, dict) else None
    if closure is None and isinstance(digests, dict) and digests.get("closure_status") is not None:
        check(
            False,
            "MCP_JOURNEY_CLOSURE_MISSING",
            "execution receipt names a closure but the signed closure is absent",
            ["execution_closure", "execution_permit_bundle.body.permit_receipt"],
        )
        return claims, {}, claims[-1].message
    if closure is not None:
        closure_ok = False
        reason = "signed closure shape is invalid"
        if isinstance(closure, dict) and closure.get("binding_version") in {
            "closure_v2",
            CLOSURE_RFC8785_BINDING_VERSION,
        }:
            closure_ok, reason = _verify_closure_v2_signature(payload=closure, args=args)
        closure_fields_match = bool(
            closure_ok
            and isinstance(digests, dict)
            and closure.get("permit_id") == execution_id
            and closure.get("dispatch_request_digest_v1")
            == execution_signed.get("final_request_hash")
            and closure.get("closure_canonical_hash") == digests.get("closure_canonical_hash")
            and closure.get("closure_status") == digests.get("closure_status")
            and (
                closure.get("closure_status") != "closed"
                or (
                    isinstance(closure.get("provider_response_digest_v1"), str)
                    and bool(closure.get("provider_response_digest_v1"))
                    and isinstance(closure.get("client_response_digest_v1"), str)
                    and bool(closure.get("client_response_digest_v1"))
                )
            )
        )
        if closure_ok and not closure_fields_match:
            reason = "closure fields do not match the signed execution Permit"
        closure_ok = closure_fields_match
        check(
            closure_ok,
            "MCP_JOURNEY_CLOSURE_SIGNATURE",
            "signed closure verifies and binds the execution Permit request"
            if closure_ok
            else f"execution closure failed verification: {reason}",
            ["execution_closure", "execution_permit_bundle.body.permit_receipt"],
        )
        if not closure_ok:
            return claims, {}, claims[-1].message
        closure_status = closure.get("closure_status")
    return (
        claims,
        {
            "profile": "keel.mcp_review_journey/v1",
            "state": "execution_recorded"
            if execution_id
            else "review_approved_execution_not_in_export",
            "reviewed_permit_id": reviewed_id,
            "execution_permit_id": execution_id,
            "closure_status": closure_status,
            "does_not_establish": [
                "independent validity of the review hash or approval requirement hash",
                "provider completion or external real-world outcome",
            ],
        },
        None,
    )
