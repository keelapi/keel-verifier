"""Claim verdicts: building, combining and labelling them."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from keel_verifier.verdicts import ClaimVerdict, VerdictSubject, verdict_value
from keel_verifier.semantics import CLAIM_SEMANTICS, ResolvedSemantics
from keel_verifier.checks.constants import QUOTA_RESERVATION_LINKAGE_CLAIM_NAME


RESERVATION_LINKAGE_TRUST_ORDER = {
    "keel_self_signed_unanchored": 10,
    "keel_attested_unsigned": 20,
    "signed_identity": 30,
}


def _subject(
    *,
    subject_type: str,
    subject_id: str | None,
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
) -> VerdictSubject:
    return VerdictSubject(
        type=subject_type,
        id=subject_id,
        verdict=verdict_value(verdict),
        reason_code=reason_code,
        message=message,
        evidence=list(evidence or []),
    )


def _single_subject_claim(
    name: str,
    *,
    subject_type: str,
    subject_id: str | None,
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
    required: bool = True,
    semantics: list[dict[str, Any]] | None = None,
    epistemic_state: dict[str, str] | None = None,
) -> ClaimVerdict:
    return ClaimVerdict(
        name=name,
        required=required,
        subjects=[
            _subject(
                subject_type=subject_type,
                subject_id=subject_id,
                verdict=verdict,
                reason_code=reason_code,
                message=message,
                evidence=evidence,
            )
        ],
        reason_code=reason_code,
        message=message,
        evidence=list(evidence or []),
        semantics=semantics,
        epistemic_state=epistemic_state,
    )


def _merge_claims(claims: list[ClaimVerdict]) -> list[ClaimVerdict]:
    merged: dict[str, ClaimVerdict] = {}
    order: list[str] = []
    for claim in claims:
        existing = merged.get(claim.name)
        if existing is None:
            merged[claim.name] = claim
            order.append(claim.name)
            continue
        merged[claim.name] = ClaimVerdict(
            name=claim.name,
            subjects=[*existing.subjects, *claim.subjects],
            required=existing.required or claim.required,
            semantics=existing.semantics if existing.semantics is not None else claim.semantics,
            evidence=[*existing.evidence, *claim.evidence],
            does_not_establish=(
                existing.does_not_establish
                if existing.does_not_establish is not None
                else claim.does_not_establish
            ),
            epistemic_state={
                **(existing.epistemic_state or {}),
                **(claim.epistemic_state or {}),
            }
            or None,
            reason_code=existing.reason_code or claim.reason_code,
            message=existing.message or claim.message,
            diagnostics=[*existing.diagnostics, *claim.diagnostics],
        )
    return [merged[name] for name in order]


def _apply_semantics_to_claims(
    claims: list[ClaimVerdict],
    semantics: ResolvedSemantics,
) -> list[ClaimVerdict]:
    applied: list[ClaimVerdict] = []
    requested = semantics.requested_names()
    for claim in claims:
        required = (
            semantics.required_for(claim.name)
            if semantics.mode == "pinned" and claim.name in requested
            else claim.required
        )
        applied.append(
            replace(
                claim,
                required=required,
                semantics=semantics.semantics_for_claim(claim.name),
            )
        )
    return applied


def _semantic_failure_claims(
    semantics: ResolvedSemantics,
    *,
    default_claim_names: tuple[str, ...],
    subject_type: str,
    subject_id: str | None,
    evidence: list[str],
) -> list[ClaimVerdict]:
    failure = semantics.failure
    if failure is None:
        return []
    claim_names = failure.claim_names or default_claim_names
    return _apply_semantics_to_claims(
        [
            _single_subject_claim(
                name,
                subject_type=subject_type,
                subject_id=subject_id,
                verdict=failure.verdict,
                reason_code=failure.reason_code,
                message=failure.message,
                evidence=evidence,
                required=semantics.required_for(name),
            )
            for name in claim_names
            if name in CLAIM_SEMANTICS
        ],
        semantics,
    )


def _report_diagnostics(
    diagnostics: list[str] | None,
    semantics: ResolvedSemantics | None,
) -> list[str]:
    merged = list(diagnostics or [])
    if semantics is not None:
        for diagnostic in semantics.diagnostics:
            if diagnostic not in merged:
                merged.append(diagnostic)
    return merged


def _missing_required_claim(
    name: str,
    *,
    semantics: ResolvedSemantics,
    subject_type: str,
    subject_id: str | None,
    evidence: list[str],
) -> ClaimVerdict:
    if name in CLAIM_SEMANTICS:
        verdict = "insufficient_evidence"
        reason_code = "REQUIRED_CLAIM_NOT_ADJUDICATED"
        message = (
            "claim_set declared this claim required, but no evidence or verifier "
            "path produced an adjudication"
        )
    else:
        verdict = "unverifiable_scope"
        reason_code = "REQUIRED_CLAIM_UNVERIFIABLE_SCOPE"
        message = (
            "claim_set declared this claim required, but this verifier cannot "
            "resolve an adjudication path for the claim"
        )
    return ClaimVerdict(
        name=name,
        required=True,
        verdict=verdict,
        semantics=semantics.semantics_for_claim(name),
        subjects=[
            _subject(
                subject_type=subject_type,
                subject_id=subject_id,
                verdict=verdict,
                reason_code=reason_code,
                message=message,
                evidence=evidence,
            )
        ],
        reason_code=reason_code,
        message=message,
        evidence=evidence,
    )


def _reservation_linkage_grade_satisfies(
    actual: str | None,
    minimum: str | None,
) -> bool:
    if minimum is None:
        return True
    actual_rank = RESERVATION_LINKAGE_TRUST_ORDER.get(str(actual or ""))
    minimum_rank = RESERVATION_LINKAGE_TRUST_ORDER.get(str(minimum))
    if actual_rank is None or minimum_rank is None:
        return False
    return actual_rank >= minimum_rank


def _minimum_grade_failure_claims(
    claims: list[ClaimVerdict],
    semantics: ResolvedSemantics,
    *,
    subject_type: str,
    subject_id: str | None,
    evidence: list[str],
) -> list[ClaimVerdict]:
    failures: list[ClaimVerdict] = []
    by_name = {claim.name: claim for claim in claims}
    for request in semantics.requested_claims:
        if (
            request.name != QUOTA_RESERVATION_LINKAGE_CLAIM_NAME
            or request.minimum_trust_grade is None
        ):
            continue
        claim = by_name.get(request.name)
        if claim is None or claim.aggregate_verdict != verdict_value("supported"):
            continue
        epistemic = claim.epistemic_state or {}
        actual = epistemic.get("trust_grade") or epistemic.get("attestation_grade")
        if _reservation_linkage_grade_satisfies(
            actual,
            request.minimum_trust_grade,
        ):
            continue
        failures.append(
            ClaimVerdict(
                name=request.name,
                required=request.required,
                verdict="insufficient_evidence",
                semantics=semantics.semantics_for_claim(request.name),
                subjects=[
                    _subject(
                        subject_type=subject_type,
                        subject_id=subject_id,
                        verdict="insufficient_evidence",
                        reason_code="RESERVATION_LINKAGE_TRUST_GRADE_BELOW_MINIMUM",
                        message=(
                            "quota reservation linkage support grade "
                            f"{actual or 'unknown'} is below required minimum "
                            f"{request.minimum_trust_grade}"
                        ),
                        evidence=evidence,
                    )
                ],
                epistemic_state={
                    "trust_grade": str(actual or ""),
                    "minimum_trust_grade": request.minimum_trust_grade,
                },
                reason_code="RESERVATION_LINKAGE_TRUST_GRADE_BELOW_MINIMUM",
                message=(
                    "quota reservation linkage support grade "
                    f"{actual or 'unknown'} is below required minimum "
                    f"{request.minimum_trust_grade}"
                ),
                evidence=evidence,
            )
        )
    return failures


def _enforce_required_claims(
    *,
    claims: list[ClaimVerdict],
    semantics: ResolvedSemantics | None,
    ok: bool,
    exit_code: int | None,
    error: str | None,
    subject_type: str,
    subject_id: str | None,
    evidence: list[str],
) -> tuple[list[ClaimVerdict], bool, int | None, str | None]:
    if semantics is not None:
        claims = _apply_semantics_to_claims(claims, semantics)
    merged = _merge_claims(claims)
    if semantics is None or semantics.mode != "pinned":
        return merged, ok, exit_code, error

    required_names = [request.name for request in semantics.requested_claims if request.required]
    if not required_names:
        return merged, ok, exit_code, error

    emitted = {claim.name for claim in merged}
    missing = [
        _missing_required_claim(
            name,
            semantics=semantics,
            subject_type=subject_type,
            subject_id=subject_id,
            evidence=evidence,
        )
        for name in required_names
        if name not in emitted
    ]
    if missing:
        merged = _merge_claims([*merged, *missing])

    grade_failures = _minimum_grade_failure_claims(
        merged,
        semantics,
        subject_type=subject_type,
        subject_id=subject_id,
        evidence=evidence,
    )
    if grade_failures:
        merged = _merge_claims([*merged, *grade_failures])

    unsupported = [
        claim.name
        for claim in merged
        if claim.name in required_names
        and claim.required
        and claim.aggregate_verdict != verdict_value("supported")
    ]
    if unsupported:
        ok = False
        if exit_code in (None, 0):
            exit_code = 1
        if error is None:
            error = "required claims not supported: " + ", ".join(sorted(unsupported))
    return merged, ok, exit_code, error


def _permit_claim(
    name: str,
    *,
    subject_type: str,
    subject_id: str | None,
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
    epistemic_state: dict[str, str] | None = None,
) -> ClaimVerdict:
    claim = _single_subject_claim(
        name,
        subject_type=subject_type,
        subject_id=subject_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or ["export"],
    )
    if epistemic_state is None:
        return claim
    return replace(claim, epistemic_state=epistemic_state)
