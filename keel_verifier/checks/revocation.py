"""Revoked permits, and the absence of a dispatch after revocation."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path
from typing import Any

from keel_verifier.verdicts import ClaimVerdict, verdict_value
from keel_verifier.semantics import SemanticsDispatch, ResolvedSemantics
from keel_verifier.checks.constants import (
    PERMIT_BINDING_SIGNING_PURPOSE,
    PERMIT_REVOKED_CLAIM_NAME,
    PERMIT_DISPATCH_ABSENCE_CLAIM_NAME,
    DISPATCH_EGRESS_BOUND_EVENT_TYPE,
    _PERMIT_REVOKED_ACTOR_KINDS,
    SCOPE_PREDICATE_VERSION,
)
from keel_verifier.checks.documents import (
    _parse_iso_or_none,
    _entry_payload_any,
    _iter_export_entries,
    _string_field,
    _is_uuid_text,
    _actor_id_has_pii_shape,
    _raw_ed25519_signature_b64,
    _is_nonbool_int,
)
from keel_verifier.checks.signatures import (
    _verify_ed25519,
    _canonical_json_bytes,
    _compute_canonical_binding_hash,
    _binding_key_id_from_public_key,
)
from keel_verifier.checks.key_trust import _resolve_trust_key, _permit_binding_key_candidates
from keel_verifier.checks.claims import _permit_claim
from keel_verifier.checks.scope import (
    _predicate_hash,
    _scope_predicate_matches,
    _resolve_scope_checkpoint,
    _resolve_scope_sidecar,
    _normalize_scope_segment,
    _adjudicate_export_scope_faithfulness_v1,
)


PERMIT_REVOKED_EVENT_TYPE = "permit.revoked"
_PERMIT_REVOKED_REQUIRED_FIELDS = (
    "permit_id",
    "project_id",
    "actor_id",
    "actor_kind",
    "reason_code",
    "revoked_at",
    "effective_at",
    "signature",
)
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$")


def _find_revocation_evidence(
    document: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None, str]:
    top_level = document.get("revocation_event")
    if isinstance(top_level, dict):
        event = top_level.get("event")
        if isinstance(event, dict):
            canonical_hash = top_level.get("canonical_hash")
            return (
                event,
                canonical_hash if isinstance(canonical_hash, str) else None,
                "export.revocation_event.event",
            )
        return top_level, None, "export.revocation_event"
    if document.get("event_type") == PERMIT_REVOKED_EVENT_TYPE and "signature" in document:
        return document, None, "export"

    for entry in _iter_export_entries(document):
        payload = _entry_payload_any(entry)
        nested = payload.get("revocation_event")
        if isinstance(nested, dict):
            wrapped_event = nested.get("event")
            canonical_hash = nested.get("canonical_hash")
            if not isinstance(canonical_hash, str):
                canonical_hash = payload.get("revocation_canonical_hash")
            if isinstance(wrapped_event, dict):
                return (
                    wrapped_event,
                    canonical_hash if isinstance(canonical_hash, str) else None,
                    "payload_json.revocation_event.event",
                )
            return (
                nested,
                canonical_hash if isinstance(canonical_hash, str) else None,
                "payload_json.revocation_event",
            )
        if entry.get("event_type") == PERMIT_REVOKED_EVENT_TYPE and "signature" in payload:
            return payload, None, "payload_json"
        if entry.get("event_type") == PERMIT_REVOKED_EVENT_TYPE and "signature" in entry:
            return entry, None, "chain_entry"
    return None, None, "export.revocation_event"


def _permit_revoked_schema_error(event: dict[str, Any]) -> tuple[str | None, str | None]:
    keys = set(event.keys())
    required = set(_PERMIT_REVOKED_REQUIRED_FIELDS)
    missing = sorted(required - keys)
    if missing:
        return (
            "PERMIT_REVOKED_EVIDENCE_MISSING",
            "revocation event missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(keys - required)
    if extra:
        return (
            "PERMIT_REVOKED_SCHEMA_INVALID",
            "revocation event has unsupported field(s): " + ", ".join(extra),
        )
    for field in ("permit_id", "project_id", "actor_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return "PERMIT_REVOKED_SCHEMA_INVALID", f"{field} must be a non-empty string"
    if _actor_id_has_pii_shape(event.get("actor_id")):
        return (
            "PERMIT_REVOKED_ACTOR_PII_DETECTED",
            "actor_id appears to contain PII rather than an opaque UUID",
        )
    for field in ("permit_id", "project_id", "actor_id"):
        if not _is_uuid_text(event.get(field)):
            return "PERMIT_REVOKED_SCHEMA_INVALID", f"{field} must be a UUID string"
    if event.get("actor_kind") not in _PERMIT_REVOKED_ACTOR_KINDS:
        return "PERMIT_REVOKED_ACTOR_KIND_UNSUPPORTED", "actor_kind is outside the v1 taxonomy"
    reason_code = event.get("reason_code")
    if not isinstance(reason_code, str) or not _REASON_CODE_RE.fullmatch(reason_code):
        return "PERMIT_REVOKED_SCHEMA_INVALID", "reason_code must be a taxonomy code"
    for field in ("revoked_at", "effective_at"):
        if _parse_iso_or_none(event.get(field)) is None:
            return "PERMIT_REVOKED_SCHEMA_INVALID", f"{field} must be an RFC 3339 timestamp"
    if not _raw_ed25519_signature_b64(event.get("signature")):
        return "PERMIT_REVOKED_SCHEMA_INVALID", "signature must be raw base64 Ed25519 bytes"
    return None, None


def _adjudicate_permit_revoked_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
    issuer_key_id: str | None = None,
    expected_public_key: str | None = None,
) -> ClaimVerdict:
    event, declared_canonical_hash, evidence_path = _find_revocation_evidence(export_document)
    if event is None:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=None,
            verdict="insufficient_evidence",
            reason_code="PERMIT_REVOKED_EVIDENCE_MISSING",
            message="permit.revoked event evidence is absent",
            evidence=[evidence_path],
        )
    permit_id = event.get("permit_id") if isinstance(event.get("permit_id"), str) else None
    reason, schema_message = _permit_revoked_schema_error(event)
    if reason is not None:
        verdict = (
            "insufficient_evidence"
            if reason == "PERMIT_REVOKED_EVIDENCE_MISSING"
            else "unverifiable_scope"
            if reason == "PERMIT_REVOKED_ACTOR_KIND_UNSUPPORTED"
            else "disproved"
        )
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict=verdict,
            reason_code=reason,
            message=schema_message or "revocation event schema validation failed",
            evidence=[evidence_path],
        )

    declared_project_id = _string_field(
        export_document.get("project_id"), manifest.get("project_id")
    )
    declared_permit_id = _string_field(export_document.get("permit_id"))
    if declared_project_id is not None and event["project_id"] != declared_project_id:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_PROJECT_ID_MISMATCH",
            message="revocation project_id does not match the declared project scope",
            evidence=[evidence_path, "project_id"],
        )
    if declared_permit_id is not None and event["permit_id"] != declared_permit_id:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_PERMIT_ID_MISMATCH",
            message="revocation permit_id does not match the declared permit scope",
            evidence=[evidence_path, "permit_id"],
        )
    if event["effective_at"] != event["revoked_at"]:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_EFFECTIVE_AT_MISMATCH",
            message="v1 revocation requires effective_at to equal revoked_at",
            evidence=[evidence_path, "effective_at", "revoked_at"],
        )

    signed_payload = {
        key: event[key] for key in _PERMIT_REVOKED_REQUIRED_FIELDS if key != "signature"
    }
    canonical_hash = _compute_canonical_binding_hash(signed_payload)
    if declared_canonical_hash is not None and declared_canonical_hash != canonical_hash:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_SIGNATURE_INVALID",
            message="declared revocation canonical hash does not match the signed payload",
            evidence=[evidence_path, "revocation_canonical_hash"],
        )

    signed_at = _parse_iso_or_none(event["revoked_at"])
    if issuer_key_id is None:
        candidates, key_error = _permit_binding_key_candidates(
            key_manifest_source=key_manifest_source, signing_time=signed_at
        )
    else:
        key, _, key_error = _resolve_trust_key(
            artifact_pub=None,
            artifact_key_id=issuer_key_id,
            purpose=PERMIT_BINDING_SIGNING_PURPOSE,
            expected_public_key=expected_public_key,
            public_key_url=None,
            key_manifest_source=key_manifest_source,
            signing_time=signed_at,
        )
        if key and _binding_key_id_from_public_key(key) != issuer_key_id:
            key_error = "The revocation signing key differs from its pinned issuer key."
        candidates = [{"public_key": key}] if key and not key_error else []
    if key_error is not None:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="insufficient_evidence",
            reason_code="PERMIT_REVOKED_TRUST_ROOT_UNRESOLVABLE",
            message=key_error,
            evidence=[evidence_path, "trust_root"],
        )
    signature = str(event["signature"])
    if not any(
        _verify_ed25519(
            str(candidate["public_key"]),
            canonical_hash.encode("utf-8"),
            signature,
        )
        for candidate in candidates
    ):
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_SIGNATURE_INVALID",
            message="permit.revoked signature does not verify under an active permit-binding key",
            evidence=[evidence_path, "signature", "trust_root"],
        )

    return _permit_claim(
        PERMIT_REVOKED_CLAIM_NAME,
        subject_type="permit_revocation",
        subject_id=permit_id,
        verdict="supported",
        reason_code="PERMIT_REVOKED_SUPPORTED",
        message="permit.revoked event schema, identity binding, temporal rule, and signature are supported",
        evidence=[evidence_path, "trust_root"],
    )


def _revocation_event_from_supported_claim(
    export_document: dict[str, Any],
) -> dict[str, Any] | None:
    event, _declared_hash, _path = _find_revocation_evidence(export_document)
    return event


def _absence_claim(
    *,
    segment_id: str | None,
    verdict: str,
    reason_code: str,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    return _permit_claim(
        PERMIT_DISPATCH_ABSENCE_CLAIM_NAME,
        subject_type="permit_dispatch_absence_after_revocation",
        subject_id=segment_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or ["export.scope_faithfulness", "checkpoint_scope_state"],
    )


def _absence_predicate_out_of_grammar(predicate: Any) -> bool:
    if not isinstance(predicate, dict):
        return True
    if set(predicate.keys()) != {"version", "operator", "equals", "ranges"}:
        return True
    if predicate.get("version") != SCOPE_PREDICATE_VERSION or predicate.get("operator") != "and":
        return True
    equals = predicate.get("equals")
    ranges = predicate.get("ranges")
    if not isinstance(equals, dict) or not isinstance(ranges, dict):
        return True
    if set(equals.keys()) != {"project_id", "permit_id", "event_type"}:
        return True
    if any(
        not isinstance(equals.get(field), str)
        for field in ("project_id", "permit_id", "event_type")
    ):
        return True
    if set(ranges.keys()) != {"occurred_at"}:
        return True
    occurred = ranges.get("occurred_at")
    return not (
        isinstance(occurred, dict)
        and set(occurred.keys()) == {"gte", "lt"}
        and isinstance(occurred.get("gte"), str)
        and isinstance(occurred.get("lt"), str)
    )


def _absence_predicate_matches_revocation(
    *,
    predicate: dict[str, Any],
    revocation_event: dict[str, Any],
    checkpoint: dict[str, Any],
) -> bool:
    equals = predicate["equals"]
    occurred = predicate["ranges"]["occurred_at"]
    return (
        equals.get("project_id") == revocation_event.get("project_id")
        and equals.get("permit_id") == revocation_event.get("permit_id")
        and equals.get("event_type") == DISPATCH_EGRESS_BOUND_EVENT_TYPE
        and occurred.get("gte") == revocation_event.get("effective_at")
        and occurred.get("lt") == checkpoint.get("computed_at")
    )


def _absence_bridge_record_matches_predicate(
    record: dict[str, Any],
    predicate: dict[str, Any],
) -> bool:
    return _scope_predicate_matches(record, predicate)


def _pinned_claim_requested(
    semantics: ResolvedSemantics,
    requested: set[str],
    claim_name: str,
) -> bool:
    return semantics.mode == "pinned" and claim_name in requested


def _adjudicate_permit_dispatch_absence_after_revocation_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    manifest_path: Path,
    key_manifest_source: str | None,
    semantics_dispatch: SemanticsDispatch | None = None,
    explicit_sidecar: str | None = None,
    explicit_checkpoint: str | None = None,
    scope_claims: list[ClaimVerdict] | None = None,
    revocation_claim: ClaimVerdict | None = None,
) -> ClaimVerdict:
    if revocation_claim is None:
        revocation_claim = _adjudicate_permit_revoked_v1(
            export_document=export_document,
            manifest=manifest,
            key_manifest_source=key_manifest_source,
        )
    if revocation_claim.aggregate_verdict != verdict_value("supported"):
        reason = revocation_claim.reason_code or "PERMIT_REVOKED_EVIDENCE_MISSING"
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code=reason,
            message="permit.revoked.v1 evidence is required before absence can be adjudicated",
            evidence=["permit.revoked.v1"],
        )
    revocation_event = _revocation_event_from_supported_claim(export_document)
    if revocation_event is None:
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code="PERMIT_REVOKED_EVIDENCE_MISSING",
            message="supported revocation claim did not expose revocation event evidence",
            evidence=["permit.revoked.v1"],
        )

    checkpoint = _resolve_scope_checkpoint(
        manifest_path=manifest_path,
        explicit_checkpoint=explicit_checkpoint,
    )
    if checkpoint is None:
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISSING",
            message="referenced checkpoint artifact is absent",
            evidence=["checkpoint"],
        )
    if scope_claims is None:
        scope_claims = _adjudicate_export_scope_faithfulness_v1(
            export_data=_canonical_json_bytes(export_document),
            manifest=manifest,
            manifest_path=manifest_path,
            key_manifest_source=key_manifest_source,
            semantics_dispatch=semantics_dispatch,
            explicit_sidecar=explicit_sidecar,
            explicit_checkpoint=explicit_checkpoint,
        )
    blocking_scope = [
        claim
        for claim in scope_claims
        if claim.name in {"checkpoint.scope_state.v1", "export.scope_faithfulness.v1"}
        and claim.aggregate_verdict != verdict_value("supported")
        and claim.reason_code != "EXPORT_PROOF_BRIDGE_MISCLASSIFIED"
    ]
    if blocking_scope:
        first = blocking_scope[0]
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code=first.reason_code or "EXPORT_SCOPE_DECLARATION_MISSING",
            message=first.message or "scope dependency is not supported",
            evidence=[first.name],
        )

    block = export_document.get("scope_faithfulness")
    segments = block.get("segments") if isinstance(block, dict) else None
    if not isinstance(segments, list):
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_DECLARATION_MISSING",
            message="absence claim requires a scope_faithfulness segment",
            evidence=["export.scope_faithfulness"],
        )

    matching_segment: dict[str, Any] | None = None
    for raw_segment in segments:
        segment = _normalize_scope_segment(raw_segment)
        if not isinstance(segment, dict):
            continue
        declared_scope = segment.get("declared_scope")
        predicate = declared_scope.get("predicate") if isinstance(declared_scope, dict) else None
        if _absence_predicate_out_of_grammar(predicate):
            return _absence_claim(
                segment_id=segment.get("segment_id")
                if isinstance(segment.get("segment_id"), str)
                else None,
                verdict="unverifiable_scope",
                reason_code="EXPORT_SCOPE_PREDICATE_OUT_OF_GRAMMAR",
                message="absence predicate must use v1 equality on project_id, permit_id, event_type and a bounded occurred_at range",
                evidence=["export.scope_faithfulness.declared_scope.predicate"],
            )
        assert isinstance(predicate, dict)
        if _absence_predicate_matches_revocation(
            predicate=predicate,
            revocation_event=revocation_event,
            checkpoint=checkpoint,
        ):
            matching_segment = segment
            break

    if matching_segment is None:
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_COMMITMENT_MISSING",
            message="no scope-faithfulness segment declares the required post-revocation dispatch predicate",
            evidence=["export.scope_faithfulness.segments"],
        )

    segment_id = (
        matching_segment.get("segment_id")
        if isinstance(matching_segment.get("segment_id"), str)
        else None
    )
    reference = matching_segment.get("scope_state_reference")
    if not isinstance(reference, dict):
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_SCOPE_STATE_MISSING",
            message="absence segment has no scope-state reference",
            evidence=["export.scope_faithfulness.scope_state_reference"],
        )
    sidecar, _sidecar_bytes = _resolve_scope_sidecar(
        manifest_path=manifest_path,
        reference=reference,
        explicit_sidecar=explicit_sidecar,
    )
    if sidecar is None:
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_SCOPE_STATE_MISSING",
            message="absence segment references an absent scope-state sidecar",
            evidence=["checkpoint_scope_state"],
        )

    predicate = matching_segment["declared_scope"]["predicate"]
    predicate_value_hash = _predicate_hash(predicate)
    commitments = sidecar.get("scope_commitments")
    commitment = next(
        (
            item
            for item in commitments
            if isinstance(item, dict)
            and item.get("predicate_value_hash") == predicate_value_hash
        ),
        None,
    ) if isinstance(commitments, list) else None
    if commitment is None:
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_COMMITMENT_MISSING",
            message="sidecar has no commitment for the absence predicate",
            evidence=["checkpoint_scope_state.scope_commitments"],
        )

    evidence = matching_segment.get("chain_evidence")
    disclosures = evidence.get("disclosure_records") if isinstance(evidence, dict) else []
    bridges = evidence.get("proof_bridge_records") if isinstance(evidence, dict) else []
    if not isinstance(disclosures, list) or not isinstance(bridges, list):
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_DECLARATION_SCHEMA_INVALID",
            message="absence segment chain_evidence is malformed",
            evidence=["export.scope_faithfulness.chain_evidence"],
        )
    for record in disclosures:
        if isinstance(record, dict) and _scope_predicate_matches(record, predicate):
            return _absence_claim(
                segment_id=segment_id,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_POST_REVOCATION_DISPATCH_PRESENT",
                message="a disclosed dispatch.egress_bound record is at or after revocation effective_at",
                evidence=["export.scope_faithfulness.chain_evidence.disclosure_records"],
            )
    for record in bridges:
        if isinstance(record, dict) and _absence_bridge_record_matches_predicate(record, predicate):
            return _absence_claim(
                segment_id=segment_id,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_BRIDGE_RECORD_MATCHES_PREDICATE",
                message="a bridge or proof record satisfies the post-revocation dispatch predicate",
                evidence=["export.scope_faithfulness.chain_evidence.proof_bridge_records"],
            )

    matching_count = commitment.get("matching_count")
    if not _is_nonbool_int(matching_count):
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_COMMITMENT_MISSING",
            message="sidecar matching_count is missing or malformed for the absence predicate",
            evidence=["checkpoint_scope_state.scope_commitments.matching_count"],
        )
    if int(matching_count) > 0:
        return _absence_claim(
            segment_id=segment_id,
            verdict="disproved",
            reason_code="EXPORT_SCOPE_POST_REVOCATION_DISPATCH_PRESENT",
            message="sidecar matching_count reports one or more post-revocation dispatch records",
            evidence=["checkpoint_scope_state.scope_commitments.matching_count"],
        )

    return _absence_claim(
        segment_id=segment_id,
        verdict="supported",
        reason_code="PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_SUPPORTED",
        message="scope-faithful absence adjudication found no matching post-revocation dispatch initiation",
        evidence=["permit.revoked.v1", "checkpoint.scope_state.v1", "export.scope_faithfulness.v1"],
    )


def _recorded_dispatch_after_revocation_claims(
    *,
    document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
) -> list[ClaimVerdict]:
    """Report a dispatch the signed records place at or after a revocation.

    Runs whatever the pack claims about itself, so a file that lists no such
    claim (a single-file bundle has no claim list) cannot stay silent about a
    violation its own records show. It never establishes absence: with no such
    record it returns nothing.
    """

    entries = _iter_export_entries(document)
    dispatches = list(entries)
    block = document.get("scope_faithfulness")
    segments = block.get("segments") if isinstance(block, dict) else None
    for segment in segments if isinstance(segments, list) else []:
        evidence = segment.get("chain_evidence") if isinstance(segment, dict) else None
        for field in ("disclosure_records", "proof_bridge_records"):
            records = evidence.get(field) if isinstance(evidence, dict) else None
            if isinstance(records, list):
                dispatches.extend(record for record in records if isinstance(record, dict))
    candidates = [{key: value for key, value in document.items() if key != "records"}]
    candidates[0].pop("chain_entries", None)
    candidates.extend({"chain_entries": [entry]} for entry in entries)
    seen: set[str] = set()
    for candidate in candidates:
        event, _hash, _path = _find_revocation_evidence(candidate)
        if event is None or not isinstance(event.get("permit_id"), str):
            continue
        if event["permit_id"] in seen or _parse_iso_or_none(event.get("effective_at")) is None:
            continue
        predicate = {
            "equals": {
                "project_id": event.get("project_id"),
                "permit_id": event["permit_id"],
                "event_type": "dispatch.egress_bound",
            },
            "ranges": {
                "occurred_at": {"gte": event["effective_at"], "lt": "9999-12-31T00:00:00Z"}
            },
        }
        if not any(_scope_predicate_matches(record, predicate) for record in dispatches):
            continue
        seen.add(event["permit_id"])
        revocation = _adjudicate_permit_revoked_v1(
            export_document={"project_id": document.get("project_id"), **candidate},
            manifest=manifest,
            key_manifest_source=key_manifest_source,
        )
        if revocation.aggregate_verdict != verdict_value("supported"):
            return [
                revocation,
                _absence_claim(
                    segment_id=None,
                    verdict="insufficient_evidence",
                    reason_code=revocation.reason_code or "PERMIT_REVOKED_EVIDENCE_MISSING",
                    message=(
                        "the records show a dispatch after a recorded revocation, but the "
                        "revocation itself could not be verified"
                    ),
                    evidence=["permit.revoked.v1"],
                ),
            ]
        return [
            revocation,
            _absence_claim(
                segment_id=None,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_POST_REVOCATION_DISPATCH_PRESENT",
                message="a signed dispatch.egress_bound record is at or after revocation effective_at",
                evidence=["export.records"],
            ),
        ]
    return []


def _recorded_dispatch_violation(
    *,
    document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
    claims: list[ClaimVerdict],
    diagnostics: list[str],
) -> tuple[list[ClaimVerdict], str | None]:
    """The claims to add to a report for recorded dispatches, and the violation if proven."""

    found = _recorded_dispatch_after_revocation_claims(
        document=document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
    )
    if not found:
        return [], None
    present = {claim.name for claim in claims}
    absence = found[-1]
    if absence.aggregate_verdict == verdict_value("disproved"):
        return (
            [claim for claim in found if claim.name not in present],
            absence.message or absence.reason_code,
        )
    diagnostics.append(f"WARNING: {absence.message}")
    return [replace(claim, required=False) for claim in found if claim.name not in present], None
