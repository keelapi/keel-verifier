"""Reviewer co-signatures and quorums."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

import rfc8785

from keel_verifier.verdicts import ClaimVerdict, VerdictSubject, verdict_value
from keel_verifier.permit_co_signature import (
    CO_SIGNATURE_EVIDENCE_MISSING,
    verify_protocol as verify_permit_co_signature_protocol,
)
from keel_verifier.checks.constants import (
    PERMIT_BINDING_SIGNING_PURPOSE,
    PERMIT_DECISION_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
)
from keel_verifier.checks.documents import (
    _parse_iso_or_none,
    _load_export_json_document,
    _prefixed_sha256,
)
from keel_verifier.checks.signatures import _verify_ed25519
from keel_verifier.checks.key_trust import (
    _select_pinned_trust_key,
    _verify_public_key_manifest_signature,
    _normalize_key_manifest_entries,
    _read_key_list,
    _known_withdrawals,
    _with_withdrawals,
    _pinned_key_manifest_source,
)
from keel_verifier.checks.claims import _subject, _permit_claim
from keel_verifier.checks.key_status import (
    _key_status_manifest_hash_from_payload,
    _key_status_manifest_schema_error,
)
from keel_verifier.checks.permit_decision import (
    _find_permit_decision_evidence,
    _permit_decision_resource_attributes,
    _adjudicate_permit_decision_v1,
)


def _load_strict_signed_trust_entries(source: str) -> list[dict[str, Any]]:
    body = _read_key_list(str(source))
    if body.get("manifest_version") != "keel.public_key_manifest.v1":
        raise ValueError("unsigned or legacy trust manifests are not accepted for co-signatures")
    if not isinstance(body.get("manifest_signature"), Mapping):
        raise ValueError("Keel trust manifest is unsigned")
    _verify_public_key_manifest_signature(body, source=source)
    return _with_withdrawals(_normalize_key_manifest_entries(body), _known_withdrawals())


def _verify_co_signer_key_manifest_signature(
    manifest: Mapping[str, Any],
    *,
    pinned_key_manifest_source: str | None,
) -> tuple[bool, str | None]:
    computed_at = _parse_iso_or_none(manifest.get("computed_at"))
    if computed_at is None:
        return False, "co-signer key manifest computed_at is missing or malformed"
    recomputed = _key_status_manifest_hash_from_payload(manifest)
    if recomputed != manifest.get("manifest_hash"):
        return False, "co-signer key manifest_hash does not match signed fields"
    source = pinned_key_manifest_source or _pinned_key_manifest_source()
    if source is None:
        return False, "no pinned Keel trust root is available"
    try:
        trust_entries = _load_strict_signed_trust_entries(source)
    except Exception as exc:
        return False, f"could not load signed Keel trust root: {exc}"
    signer = manifest.get("signer")
    if not isinstance(signer, Mapping):
        return False, "co-signer key manifest signer is missing"
    public_key, error = _select_pinned_trust_key(
        trust_entries,
        key_id=str(signer.get("key_id") or ""),
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        signing_time=computed_at,
    )
    if public_key is None:
        return False, error or "co-signer key manifest signer is not Keel-pinned"
    if not _verify_ed25519(
        public_key,
        recomputed.encode("utf-8"),
        str(manifest.get("signature") or ""),
    ):
        return False, "co-signer key manifest signature does not verify"
    return True, None


def _co_signature_evidence_entries(
    document: Mapping[str, Any] | None,
    *,
    payload_type: str | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(document, Mapping):
        return []
    entries = document.get("co_signature_evidence")
    if not isinstance(entries, list):
        return []
    normalized = [dict(entry) for entry in entries if isinstance(entry, Mapping)]
    if payload_type is None:
        return normalized
    return [
        entry
        for entry in normalized
        if isinstance(entry.get("claim"), Mapping)
        and entry["claim"].get("payload_type") == payload_type
    ]


def _find_co_signer_key_entry(
    manifest: Mapping[str, Any],
    *,
    key_id: Any,
    co_signer_id: Any,
) -> dict[str, Any] | None:
    for entry in manifest.get("keys", []):
        if not isinstance(entry, dict) or entry.get("key_scope") != "co_signer":
            continue
        principal = entry.get("principal")
        if (
            entry.get("key_id") == key_id
            and isinstance(principal, Mapping)
            and principal.get("kind") == "co_signer"
            and principal.get("id") == co_signer_id
        ):
            return entry
    return None


def _co_signer_key_valid_for_claim(
    entry: Mapping[str, Any], claim: Mapping[str, Any]
) -> tuple[bool, str | None]:
    signed_at = _parse_iso_or_none(claim.get("signed_at"))
    valid_from = _parse_iso_or_none(entry.get("valid_from"))
    valid_until = _parse_iso_or_none(entry.get("valid_until"))
    if signed_at is None or valid_from is None:
        return False, "co-signer key validity timestamps are incomplete"
    if signed_at < valid_from or (valid_until is not None and signed_at > valid_until):
        return False, "co-signer key was outside its validity window"
    if entry.get("status") != "active":
        return False, "co-signer key is revoked or compromised"
    if entry.get("revoked_at") is not None or entry.get("compromised_at") is not None:
        return False, "co-signer key carries terminal status evidence"
    return True, None


def _co_signature_claim_from_document(
    *,
    export_document: Mapping[str, Any],
    pack_integrity_verified: bool,
    pinned_key_manifest_source: str | None,
    claim_name: str = PERMIT_CO_SIGNATURE_CLAIM_NAME,
    decision_claim: ClaimVerdict | None = None,
    integrity_reason: str | None = None,
    enforce_user_verification: bool = False,
) -> ClaimVerdict:
    if claim_name not in {
        PERMIT_CO_SIGNATURE_CLAIM_NAME,
        PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    }:
        raise ValueError(f"unsupported co-signature claim name: {claim_name}")
    evidence_entries = _co_signature_evidence_entries(
        export_document,
        payload_type=claim_name,
    )
    if not evidence_entries:
        return _permit_claim(
            claim_name,
            subject_type="permit_co_signature",
            subject_id=None,
            verdict="insufficient_evidence",
            reason_code=CO_SIGNATURE_EVIDENCE_MISSING,
            message="permit co-signature evidence is absent",
            evidence=["export.co_signature_evidence"],
        )

    if not pack_integrity_verified:
        return ClaimVerdict(
            name=claim_name,
            subjects=[
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=str(
                        entry.get("claim", {}).get("permit_id")
                        if isinstance(entry.get("claim"), Mapping)
                        else ""
                    ),
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_PACK_INTEGRITY_UNVERIFIABLE",
                    message=integrity_reason or "signed pack integrity is not verified",
                    evidence=["manifest.content_hash", "manifest.signature"],
                )
                for entry in evidence_entries
            ],
            reason_code="CO_SIGNATURE_PACK_INTEGRITY_UNVERIFIABLE",
            message=integrity_reason or "signed pack integrity is not verified",
            evidence=["manifest.content_hash", "manifest.signature"],
        )

    key_status_manifest = export_document.get("key_status_manifest")
    if not isinstance(key_status_manifest, dict):
        manifest_error = "signed co-signer key manifest is absent"
    else:
        manifest_error = _key_status_manifest_schema_error(key_status_manifest)
        if manifest_error is None:
            signature_ok, signature_error = _verify_co_signer_key_manifest_signature(
                key_status_manifest,
                pinned_key_manifest_source=pinned_key_manifest_source,
            )
            if not signature_ok:
                manifest_error = signature_error or "co-signer key manifest is untrusted"
    if manifest_error is not None:
        return ClaimVerdict(
            name=claim_name,
            subjects=[
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=str(
                        entry.get("claim", {}).get("permit_id")
                        if isinstance(entry.get("claim"), Mapping)
                        else ""
                    ),
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED",
                    message=manifest_error,
                    evidence=["export.key_status_manifest", "trust_root"],
                )
                for entry in evidence_entries
            ],
            reason_code="CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED",
            message=manifest_error,
            evidence=["export.key_status_manifest", "trust_root"],
        )

    assert isinstance(key_status_manifest, dict)
    subjects: list[VerdictSubject] = []
    for evidence_index, evidence_entry in enumerate(evidence_entries):
        claim = evidence_entry.get("claim")
        allowed_origins = evidence_entry.get("allowed_origins")
        require_uv = evidence_entry.get("require_user_verification", True)
        permit_id = claim.get("permit_id") if isinstance(claim, Mapping) else None
        subject_id = str(
            (
                claim.get("co_signer_id")
                if claim_name == PERMIT_CO_SIGNATURE_V2_CLAIM_NAME
                else permit_id
            )
            or evidence_index
        )
        if not isinstance(claim, Mapping):
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="insufficient_evidence",
                    reason_code=CO_SIGNATURE_EVIDENCE_MISSING,
                    message="co-signature claim is absent",
                    evidence=[f"export.co_signature_evidence[{evidence_index}]"],
                )
            )
            continue
        if claim_name == PERMIT_CO_SIGNATURE_CLAIM_NAME:
            # v1 can establish the WebAuthn ceremony against the target declared
            # in the signed outer pack. It cannot establish that the target is a
            # separately signed Permit decision, so no unsigned export record is
            # treated as an independent target authority.
            declared_target = evidence_entry.get("target_permit")
            if not isinstance(declared_target, Mapping):
                subjects.append(
                    _subject(
                        subject_type="permit_co_signature",
                        subject_id=subject_id,
                        verdict="insufficient_evidence",
                        reason_code=CO_SIGNATURE_EVIDENCE_MISSING,
                        message="v1 ceremony target context is absent",
                        evidence=[
                            f"export.co_signature_evidence[{evidence_index}].target_permit"
                        ],
                    )
                )
                continue
            target: Mapping[str, Any] = declared_target
        else:
            if (
                decision_claim is None
                or decision_claim.aggregate_verdict != verdict_value("supported")
            ):
                decision_verdict = (
                    decision_claim.aggregate_verdict
                    if decision_claim is not None
                    else verdict_value("insufficient_evidence")
                )
                subjects.append(
                    _subject(
                        subject_type="permit_co_signature",
                        subject_id=subject_id,
                        verdict=(
                            "disproved"
                            if decision_verdict == verdict_value("disproved")
                            else "unverifiable_scope"
                            if decision_verdict == verdict_value("unverifiable_scope")
                            else "insufficient_evidence"
                        ),
                        reason_code="CO_SIGNATURE_TARGET_DECISION_UNSUPPORTED",
                        message=(
                            "v2 requires a separately supported signed Permit decision"
                        ),
                        evidence=[
                            "export.permit_decision",
                            "claim.permit.decision.v1",
                        ],
                    )
                )
                continue
            permit_decision, _ = _find_permit_decision_evidence(export_document)
            canonical_payload = (
                permit_decision.get("canonical_payload")
                if isinstance(permit_decision, Mapping)
                else None
            )
            binding_hash = (
                permit_decision.get("binding_canonical_hash")
                if isinstance(permit_decision, Mapping)
                else None
            )
            if not isinstance(canonical_payload, Mapping) or not isinstance(
                binding_hash, str
            ):
                subjects.append(
                    _subject(
                        subject_type="permit_co_signature",
                        subject_id=subject_id,
                        verdict="insufficient_evidence",
                        reason_code="CO_SIGNATURE_TARGET_DECISION_UNSUPPORTED",
                        message="supported target decision fields are unavailable",
                        evidence=["export.permit_decision"],
                    )
                )
                continue
            target = {
                "claim_name": PERMIT_DECISION_CLAIM_NAME,
                "verdict": "supported",
                "permit_id": canonical_payload.get("permit_id"),
                "binding_canonical_hash": binding_hash,
            }
        key_entry = _find_co_signer_key_entry(
            key_status_manifest,
            key_id=claim.get("key_id"),
            co_signer_id=claim.get("co_signer_id"),
        )
        if key_entry is None:
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_KEY_NOT_TRUSTED",
                    message="signed key manifest does not resolve the co-signer key",
                    evidence=["export.key_status_manifest.keys"],
                )
            )
            continue
        key_valid, key_error = _co_signer_key_valid_for_claim(key_entry, claim)
        if not key_valid:
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_KEY_NOT_VALID",
                    message=key_error or "co-signer key is not valid",
                    evidence=["export.key_status_manifest.keys"],
                )
            )
            continue
        if enforce_user_verification and require_uv is not True:
            # A single-file self-attesting bundle carries its ceremony
            # parameters under an envelope key that is not itself pinned to the
            # Keel trust root. A body-supplied user-verification downgrade must
            # therefore never weaken the ceremony: reject it explicitly rather
            # than silently re-verifying under the stricter setting.
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="disproved",
                    reason_code="CO_SIGNATURE_USER_VERIFICATION_DOWNGRADED",
                    message=(
                        "self-attesting co-signature evidence must require "
                        "WebAuthn user verification"
                    ),
                    evidence=[
                        f"export.co_signature_evidence[{evidence_index}]."
                        "require_user_verification"
                    ],
                )
            )
            continue
        if allowed_origins != key_entry.get("allowed_origins"):
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="disproved",
                    reason_code="CO_SIGNATURE_ORIGIN_NOT_ALLOWED",
                    message="pack ceremony origins differ from the signed key record",
                    evidence=[
                        f"export.co_signature_evidence[{evidence_index}].allowed_origins",
                        "export.key_status_manifest.keys[].allowed_origins",
                    ],
                )
            )
            continue
        protocol = verify_permit_co_signature_protocol(
            claim=claim,
            target_permit=target,
            registered_key=key_entry,
            allowed_origins=allowed_origins if isinstance(allowed_origins, list) else None,
            require_user_verification=require_uv is not False,
        )
        subjects.append(
            _subject(
                subject_type="permit_co_signature",
                subject_id=subject_id,
                verdict=protocol.verdict,
                reason_code=protocol.reason,
                message=(
                    (
                        "WebAuthn co-signature ceremony is supported"
                        if claim_name == PERMIT_CO_SIGNATURE_CLAIM_NAME
                        else (
                            "WebAuthn co-signature and signed Permit target "
                            "binding are supported"
                        )
                    )
                    if protocol.verdict == "supported"
                    else f"permit co-signature failed: {protocol.reason}"
                ),
                evidence=[
                    f"export.co_signature_evidence[{evidence_index}]",
                    "export.key_status_manifest",
                    "manifest.signature",
                ],
            )
        )
    all_supported = bool(subjects) and all(subject.verdict == "supported" for subject in subjects)
    aggregate_reason = (
        "CO_SIGNATURE_VERIFIED"
        if all_supported
        else subjects[0].reason_code
        if len(subjects) == 1
        else "CO_SIGNATURE_MULTIPLE_RESULTS"
    )
    return ClaimVerdict(
        name=claim_name,
        subjects=subjects,
        reason_code=aggregate_reason,
        message=(
            "all v1 WebAuthn ceremonies are supported; signed Permit target binding is not established"
            if all_supported and claim_name == PERMIT_CO_SIGNATURE_CLAIM_NAME
            else "all v2 WebAuthn co-signatures and signed Permit target bindings are supported"
            if all_supported
            else "one or more permit co-signatures are not supported"
        ),
        evidence=[
            "export.co_signature_evidence",
            "export.key_status_manifest",
            "manifest.signature",
        ],
        epistemic_state=(
            {
                "webauthn_ceremony": "verified",
                "target_binding": (
                    "unverifiable"
                    if claim_name == PERMIT_CO_SIGNATURE_CLAIM_NAME
                    else "verified"
                ),
            }
            if all_supported
            else None
        ),
    )


def _hardware_credential_attested(document, key_id, signer_id, allowed_aaguids):
    manifest = document.get("key_status_manifest")
    key = (
        _find_co_signer_key_entry(manifest, key_id=key_id, co_signer_id=signer_id)
        if isinstance(manifest, dict)
        else None
    )
    # The member claim authenticates the registry and the assertion before this check.
    return bool(
        key and (key.get("metadata") or {}).get("attestation_verified_by_keel") is True
        and key.get("attestation_format") == "packed"
        and key.get("backup_eligible") is False
        and key.get("attestation_statement")
        and isinstance(key.get("aaguid"), str) and key["aaguid"]
        and (allowed_aaguids is None or (
            isinstance(allowed_aaguids, list) and key["aaguid"] in allowed_aaguids
        ))
    )


def _adjudicate_permit_co_signature_quorum_v1(
    *,
    export_document: Mapping[str, Any],
    decision_claim: ClaimVerdict | None,
    member_claim: ClaimVerdict | None,
) -> ClaimVerdict:
    """Adjudicate a target-bound quorum from supported v2 member claims."""

    evidence = export_document.get("co_signature_quorum_evidence")
    permit_id = (
        str(evidence.get("permit_id") or "")
        if isinstance(evidence, Mapping)
        else None
    )

    def result(
        verdict: str,
        reason_code: str,
        message: str,
        paths: list[str],
    ) -> ClaimVerdict:
        return _permit_claim(
            PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
            subject_type="permit_co_signature_quorum",
            subject_id=permit_id,
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=paths,
        )

    if not isinstance(evidence, Mapping):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_EVIDENCE_MISSING",
            "co-signature quorum evidence is absent",
            ["export.co_signature_quorum_evidence"],
        )
    if evidence.get("payload_type") != "permit.co_signature.quorum_evidence.v1":
        return result(
            "unverifiable_scope",
            "CO_SIGNATURE_QUORUM_VERSION_UNSUPPORTED",
            "co-signature quorum evidence version is unsupported",
            ["export.co_signature_quorum_evidence.payload_type"],
        )
    if (
        decision_claim is None
        or decision_claim.aggregate_verdict != verdict_value("supported")
    ):
        decision_verdict = (
            decision_claim.aggregate_verdict
            if decision_claim is not None
            else verdict_value("insufficient_evidence")
        )
        return result(
            (
                "disproved"
                if decision_verdict == verdict_value("disproved")
                else "unverifiable_scope"
                if decision_verdict == verdict_value("unverifiable_scope")
                else "insufficient_evidence"
            ),
            "CO_SIGNATURE_QUORUM_TARGET_DECISION_UNSUPPORTED",
            "quorum requires a separately supported signed Permit decision",
            ["export.permit_decision", "claim.permit.decision.v1"],
        )

    permit_decision, _ = _find_permit_decision_evidence(export_document)
    canonical_payload = (
        permit_decision.get("canonical_payload")
        if isinstance(permit_decision, Mapping)
        else None
    )
    decision_hash = (
        permit_decision.get("binding_canonical_hash")
        if isinstance(permit_decision, Mapping)
        else None
    )
    if not isinstance(canonical_payload, Mapping) or not isinstance(
        decision_hash, str
    ):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_TARGET_DECISION_UNSUPPORTED",
            "supported target decision fields are unavailable",
            ["export.permit_decision"],
        )
    if (
        evidence.get("permit_id") != canonical_payload.get("permit_id")
        or evidence.get("permit_decision_canonical_hash") != decision_hash
    ):
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_TARGET_MISMATCH",
            "quorum target does not match the supported signed Permit decision",
            [
                "export.co_signature_quorum_evidence",
                "export.permit_decision",
            ],
        )

    requirement = evidence.get("requirement")
    if not isinstance(requirement, Mapping):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_REQUIREMENT_MISSING",
            "co-signature requirement is absent",
            ["export.co_signature_quorum_evidence.requirement"],
        )
    if evidence.get("requirement_canonicalization") != "rfc8785":
        return result(
            "unverifiable_scope",
            "CO_SIGNATURE_QUORUM_CANONICALIZATION_UNSUPPORTED",
            "co-signature requirement canonicalization is unsupported",
            ["export.co_signature_quorum_evidence.requirement_canonicalization"],
        )
    computed_requirement_digest = _prefixed_sha256(rfc8785.dumps(dict(requirement)))
    if evidence.get("requirement_digest") != computed_requirement_digest:
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_REQUIREMENT_DIGEST_MISMATCH",
            "requirement digest does not match the RFC 8785 requirement bytes",
            [
                "export.co_signature_quorum_evidence.requirement",
                "export.co_signature_quorum_evidence.requirement_digest",
            ],
        )

    decision_attributes, attributes_failure = _permit_decision_resource_attributes(
        dict(permit_decision)
    )
    signed_requirement = (
        decision_attributes.get("permit_co_signature_requirement_v1")
        if isinstance(decision_attributes, Mapping)
        else None
    )
    if attributes_failure is not None or not isinstance(
        signed_requirement, Mapping
    ):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_SIGNED_REQUIREMENT_MISSING",
            (
                "signed Permit decision does not expose "
                "permit_co_signature_requirement_v1"
            ),
            [
                "export.permit_decision.resource_attributes_json."
                "permit_co_signature_requirement_v1"
            ],
        )
    if (
        signed_requirement.get("requirement_digest")
        != computed_requirement_digest
        or signed_requirement.get("requirement") != requirement
        or signed_requirement.get("requirement_canonicalization") != "rfc8785"
    ):
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_SIGNED_REQUIREMENT_MISMATCH",
            "quorum requirement does not match signed Permit resource attributes",
            [
                "export.co_signature_quorum_evidence.requirement",
                "export.permit_decision.resource_attributes_json."
                "permit_co_signature_requirement_v1",
            ],
        )

    role = requirement.get("role")
    phase = requirement.get("phase")
    if (
        requirement.get("type") != "require_co_signature"
        or role not in {"approver", "witness"}
        or (role == "approver" and phase != "pre_execution")
        or (role == "witness" and phase != "post_execution")
    ):
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_REQUIREMENT_INVALID",
            "co-signature role and phase requirement is invalid",
            ["export.co_signature_quorum_evidence.requirement"],
        )
    approval = decision_attributes.get("approval_requirement")
    auth = approval.get("auth") if isinstance(approval, Mapping) else None
    methods = auth.get("methods") if isinstance(auth, Mapping) else None
    check_hardware = isinstance(methods, list) and "webauthn_hardware" in methods
    assurance = requirement.get("min_assurance", "any")
    hardware = check_hardware and assurance == "hardware_attested"
    if not hardware and (assurance != "any" or requirement.get("allowed_aaguids")):
        return result(
            "unverifiable_scope",
            "CO_SIGNATURE_QUORUM_ASSURANCE_UNSUPPORTED",
            "device-bound or hardware-attested assurance is not adjudicated by v1",
            ["export.co_signature_quorum_evidence.requirement"],
        )

    eligible_raw = evidence.get("eligible_co_signer_ids")
    refs_raw = evidence.get("co_signature_refs")
    if (
        not isinstance(eligible_raw, list)
        or not eligible_raw
        or not all(isinstance(value, str) and value for value in eligible_raw)
        or len(set(eligible_raw)) != len(eligible_raw)
        or not isinstance(refs_raw, list)
    ):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_SIGNER_EXPANSION_MISSING",
            "trusted eligible-signer expansion or member references are incomplete",
            [
                "export.co_signature_quorum_evidence.eligible_co_signer_ids",
                "export.co_signature_quorum_evidence.co_signature_refs",
            ],
        )
    eligible = set(eligible_raw)
    if "eligible_co_signer_ids" in signed_requirement:
        frozen = signed_requirement["eligible_co_signer_ids"]
        commitments = signed_requirement.get("eligible_selector_digests", [])
        if (
            not isinstance(frozen, list) or not all(isinstance(value, str) for value in frozen)
            or not isinstance(commitments, list)
            or not set(frozen) <= eligible
            or len(eligible - set(frozen)) > len(commitments)
            or signed_requirement.get("requester_id") != evidence.get("requester_id")
        ):
            return result(
                "disproved", "CO_SIGNATURE_QUORUM_MEMBER_INELIGIBLE",
                "Trusted signer expansion differs from the signed approval roster.",
                ["export.co_signature_quorum_evidence.eligible_co_signer_ids"],
            )
    selectors = requirement.get("signer_set")
    if isinstance(selectors, list) and selectors and all(
        isinstance(selector, dict) and set(selector) == {"user_id"}
        and isinstance(selector["user_id"], str)
        for selector in selectors
    ) and not eligible <= {selector["user_id"] for selector in selectors}:
        return result(
            "disproved", "CO_SIGNATURE_QUORUM_MEMBER_INELIGIBLE",
            "Trusted expansion names a signer outside the signed principal set.",
            ["export.co_signature_quorum_evidence.eligible_co_signer_ids"],
        )


    member_entries = _co_signature_evidence_entries(
        export_document,
        payload_type=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    )
    member_subjects = member_claim.subjects if member_claim is not None else []
    member_results: dict[tuple[str, str], VerdictSubject] = {}
    member_roles: dict[tuple[str, str], str] = {}
    member_times: dict[tuple[str, str], datetime] = {}
    member_keys: dict[tuple[str, str], str] = {}
    for index, entry in enumerate(member_entries):
        claim = entry.get("claim")
        if not isinstance(claim, Mapping):
            continue
        signer_id = claim.get("co_signer_id")
        digest = _prefixed_sha256(rfc8785.dumps(dict(claim)))
        if not isinstance(signer_id, str) or index >= len(member_subjects):
            continue
        key = (signer_id, digest)
        member_results[key] = member_subjects[index]
        member_roles[key] = str(claim.get("role") or "")
        member_keys[key] = claim.get("key_id")
        parsed_time = _parse_iso_or_none(claim.get("signed_at"))
        if parsed_time is not None:
            member_times[key] = parsed_time

    counted: set[str] = set()
    requester_id = evidence.get("requester_id")
    if check_hardware and "webauthn_passkey" not in methods and not hardware:
        return result(
            "insufficient_evidence", "CREDENTIAL_HARDWARE_ATTESTATION_MISSING",
            "The signed credential policy does not require verified hardware attestation.",
            ["export.co_signature_quorum_evidence.requirement"],
        )
    decision_time = _parse_iso_or_none(canonical_payload.get("issued_at"))
    timeout_seconds = requirement.get("timeout_seconds")
    for ref in refs_raw:
        if not isinstance(ref, Mapping):
            return result(
                "insufficient_evidence",
                "CO_SIGNATURE_QUORUM_MEMBER_MISSING",
                "quorum member reference is malformed",
                ["export.co_signature_quorum_evidence.co_signature_refs"],
            )
        signer_id = ref.get("co_signer_id")
        claim_digest = ref.get("claim_digest")
        if not isinstance(signer_id, str) or not isinstance(claim_digest, str):
            return result(
                "insufficient_evidence",
                "CO_SIGNATURE_QUORUM_MEMBER_MISSING",
                "quorum member reference is incomplete",
                ["export.co_signature_quorum_evidence.co_signature_refs"],
            )
        if signer_id in counted:
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_DUPLICATE_SIGNER",
                "one co-signer is counted more than once",
                ["export.co_signature_quorum_evidence.co_signature_refs"],
            )
        key = (signer_id, claim_digest)
        subject = member_results.get(key)
        if subject is None:
            return result(
                "insufficient_evidence",
                "CO_SIGNATURE_QUORUM_MEMBER_MISSING",
                "referenced v2 co-signature evidence is absent",
                [
                    "export.co_signature_quorum_evidence.co_signature_refs",
                    "export.co_signature_evidence",
                ],
            )
        if subject.verdict != verdict_value("supported"):
            return result(
                (
                    "disproved"
                    if subject.verdict == verdict_value("disproved")
                    else "unverifiable_scope"
                    if subject.verdict == verdict_value("unverifiable_scope")
                    else "insufficient_evidence"
                ),
                "CO_SIGNATURE_QUORUM_MEMBER_UNSUPPORTED",
                "a counted v2 co-signature is not supported",
                ["claim.permit.co_signature.v2"],
            )
        if signer_id not in eligible or member_roles.get(key) != role:
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_MEMBER_INELIGIBLE",
                "a counted co-signer is ineligible or has the wrong role",
                [
                    "export.co_signature_quorum_evidence.eligible_co_signer_ids",
                    "export.co_signature_evidence",
                ],
            )
        if hardware and not _hardware_credential_attested(
            export_document, member_keys[key], signer_id, requirement.get("allowed_aaguids")
        ):
            return result(
                "insufficient_evidence", "CREDENTIAL_HARDWARE_ATTESTATION_MISSING",
                "The counted credential has no verified hardware attestation for this policy.",
                ["export.key_status_manifest"],
            )
        if requirement.get("separation_of_duties") is True and signer_id == requester_id:
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_SEPARATION_OF_DUTIES_VIOLATED",
                "the requester cannot satisfy a separated co-signature requirement",
                ["export.co_signature_quorum_evidence.requester_id"],
            )
        signed_at = member_times.get(key)
        if (
            decision_time is None
            or signed_at is None
            or isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int)
            or timeout_seconds < 1
        ):
            return result(
                "insufficient_evidence",
                "CO_SIGNATURE_QUORUM_TIME_EVIDENCE_MISSING",
                "decision or co-signature timing evidence is incomplete",
                [
                    "export.permit_decision.canonical_payload.issued_at",
                    "export.co_signature_evidence[].claim.signed_at",
                ],
            )
        elapsed = (signed_at - decision_time).total_seconds()
        if elapsed < 0 or elapsed > timeout_seconds:
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_TIMEOUT",
                "a counted co-signature is outside the permitted time window",
                [
                    "export.co_signature_quorum_evidence.requirement.timeout_seconds",
                    "export.co_signature_evidence[].claim.signed_at",
                ],
            )
        counted.add(signer_id)

    minimum = requirement.get("min_approvals")
    if minimum == "all":
        required_count = len(eligible)
    elif isinstance(minimum, int) and not isinstance(minimum, bool):
        required_count = minimum
    elif isinstance(minimum, Mapping):
        n = minimum.get("n")
        of = minimum.get("of")
        if (
            isinstance(n, bool)
            or not isinstance(n, int)
            or isinstance(of, bool)
            or not isinstance(of, int)
            or n < 1
            or of != len(eligible)
            or n > of
        ):
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_THRESHOLD_INVALID",
                "n-of-m threshold does not match the trusted eligible signer set",
                ["export.co_signature_quorum_evidence.requirement.min_approvals"],
            )
        required_count = n
    else:
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_THRESHOLD_INVALID",
            "co-signature threshold is invalid",
            ["export.co_signature_quorum_evidence.requirement.min_approvals"],
        )
    if required_count < 1 or required_count > len(eligible):
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_THRESHOLD_INVALID",
            "co-signature threshold exceeds the eligible signer set",
            ["export.co_signature_quorum_evidence.requirement.min_approvals"],
        )
    if len(counted) < required_count:
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_NOT_SATISFIED",
            (
                f"supported eligible co-signatures {len(counted)} are below "
                f"required threshold {required_count}"
            ),
            ["claim.permit.co_signature.v2"],
        )
    return result(
        "supported",
        "CO_SIGNATURE_QUORUM_SUPPORTED",
        (
            f"co-signature quorum is satisfied by {len(counted)} distinct "
            f"eligible signer(s)"
        ),
        [
            "export.permit_decision",
            "export.co_signature_quorum_evidence",
            "claim.permit.co_signature.v2",
        ],
    )


def _co_signature_pack_integrity_claims(
    export_data: bytes,
    *,
    message: str,
) -> list[ClaimVerdict]:
    try:
        document = _load_export_json_document(export_data)
    except Exception:
        return []
    if not isinstance(document, dict):
        return []
    claim_names = {
        str(entry.get("claim", {}).get("payload_type"))
        for entry in _co_signature_evidence_entries(document)
        if isinstance(entry.get("claim"), Mapping)
    } & {
        PERMIT_CO_SIGNATURE_CLAIM_NAME,
        PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    }
    return [
        _co_signature_claim_from_document(
            export_document=document,
            pack_integrity_verified=False,
            pinned_key_manifest_source=None,
            claim_name=claim_name,
            integrity_reason=message,
        )
        for claim_name in sorted(claim_names)
    ]


def _adjudicate_permit_co_signature_bundle_v1(
    *,
    body: Mapping[str, Any],
    key_manifest_source: str | None,
) -> tuple[list[ClaimVerdict], bool, str | None, dict[str, Any] | None]:
    """Adjudicate a single-file ``keel.permit_co_signature/v1`` bundle body.

    The outer evidence-bundle envelope binds these parts together but its key
    is not pinned to the Keel trust root, so nothing here may rest on it. Every
    load-bearing fact is re-derived from independently pinned material: the
    signed Permit decision binding, the Keel-signed co-signer key status
    manifest, and the WebAuthn assertion itself.
    """

    claims: list[ClaimVerdict] = []
    decision_claim = _adjudicate_permit_decision_v1(
        export_document=body,
        key_manifest_source=key_manifest_source,
    )
    claims.append(decision_claim)
    member_claim = _co_signature_claim_from_document(
        export_document=body,
        pack_integrity_verified=True,
        pinned_key_manifest_source=key_manifest_source,
        claim_name=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
        decision_claim=decision_claim,
        enforce_user_verification=True,
    )
    claims.append(member_claim)

    # A signed decision that declares a co-signature requirement must be
    # accompanied by quorum evidence. Otherwise stripping the quorum block
    # would convert an unsatisfied requirement into a silently narrower —
    # but still green — report.
    permit_decision, _ = _find_permit_decision_evidence(body)
    signed_requirement: Any = None
    attributes_bound = False
    if isinstance(permit_decision, Mapping):
        canonical_payload = permit_decision.get("canonical_payload")
        # Only v6+ bindings hash resource_attributes_json into the signed
        # canonical payload. Below that the attributes ride along unsigned, so
        # a requirement read from them would be attacker-authored, not signed.
        attributes_bound = (
            isinstance(canonical_payload, Mapping)
            and canonical_payload.get("binding_version") in {"v6", "v7", "v8", "v9", "v10", "v11"}
        )
        decision_attributes, attributes_failure = _permit_decision_resource_attributes(
            dict(permit_decision)
        )
        if (
            attributes_bound
            and attributes_failure is None
            and isinstance(decision_attributes, Mapping)
        ):
            signed_requirement = decision_attributes.get(
                "permit_co_signature_requirement_v1"
            )
    quorum_evidence = body.get("co_signature_quorum_evidence")
    if isinstance(quorum_evidence, Mapping) and not attributes_bound:
        claims.append(
            _permit_claim(
                PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
                subject_type="permit_co_signature_quorum",
                subject_id=str(body.get("permit_id") or "") or None,
                verdict="unverifiable_scope",
                reason_code="CO_SIGNATURE_QUORUM_ATTRIBUTES_UNBOUND",
                message=(
                    "quorum requires a v6+ Permit decision binding that hashes "
                    "resource attributes into the signed payload"
                ),
                evidence=[
                    "export.permit_decision.canonical_payload.binding_version",
                    "export.permit_decision.resource_attributes_json",
                ],
            )
        )
    elif isinstance(quorum_evidence, Mapping) or isinstance(signed_requirement, Mapping):
        claims.append(
            _adjudicate_permit_co_signature_quorum_v1(
                export_document=body,
                decision_claim=decision_claim,
                member_claim=member_claim,
            )
        )

    failed = next(
        (
            claim
            for claim in claims
            if claim.aggregate_verdict != verdict_value("supported")
        ),
        None,
    )
    if failed is not None:
        return (
            claims,
            False,
            (
                failed.message
                or failed.reason_code
                or "Permit co-signature verification did not complete."
            ),
            None,
        )

    entries = _co_signature_evidence_entries(
        body,
        payload_type=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    )
    quorum_established = any(
        claim.name == PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME for claim in claims
    )
    summary: dict[str, Any] = {
        "permit_id": body.get("permit_id"),
        "project_id": body.get("project_id"),
        "co_signatures": [
            {
                # The WebAuthn assertion binds the Permit decision hash, not the
                # role label. Role is adjudicated only against a signed
                # requirement via the quorum claim, so it is reported as
                # established only when that claim is present.
                "role": entry.get("claim", {}).get("role"),
                "role_established": quorum_established,
                "custody_tier": entry.get("claim", {}).get("custody_tier"),
                "signed_at": entry.get("claim", {}).get("signed_at"),
            }
            for entry in entries
            if isinstance(entry.get("claim"), Mapping)
        ],
        "quorum_established": quorum_established,
    }
    if not quorum_established:
        summary["does_not_establish"] = [
            "that policy required this co-signature",
            "the approver/witness role recorded for this co-signature",
        ]
    return claims, True, None, summary
