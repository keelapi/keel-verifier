"""Delegation records and their limits."""

from __future__ import annotations

import argparse
import hashlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from keel_verifier import strict_json
from keel_verifier.verdicts import verdict_value
from keel_verifier.semantics import (
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID,
    SemanticsDispatch,
    ResolvedSemantics,
    resolve_pack_semantics,
)
from keel_verifier.checks.constants import (
    _RECORD_HASH_V2,
    AUTHORITY_ENVELOPE_VERSION,
    _INTEGRITY_DIGEST_V2_FIELDS,
)
from keel_verifier.checks.documents import _is_self_attesting_bundle
from keel_verifier.checks.record_hash import (
    _chain_format_version,
    _compute_record_hash_v2,
    _early_record_hash_v2_problem,
    _refuse_restated_v1,
    _event_payload,
    _EVENT_INTEGRITY_HASHERS,
    _judge_event_integrity_hash,
)
from keel_verifier.checks.authority_envelope import (
    UnsupportedAuthorityEnvelopeVersion,
    _ensure_supported_authority_envelope_version,
    canonical_authority_envelope,
)
from keel_verifier.checks.allowlist import PERMANENT_ALLOWLIST
from keel_verifier.checks.chain_walk import _derived_chain_scope, _governance_record_as_chain_entry
from keel_verifier.checks.export import verify_export_structured


_GENESIS_HASH = hashlib.sha256(b"keel-audit-chain-genesis-v1").hexdigest()
DELEGATION_DENIED_CLAIM_NAME = "permit_chain.delegation_denied_correctly.v1"


def _json_result(
    *,
    status: str,
    supported_checks: list[str] | None = None,
    missing_requirements: list[str] | None = None,
    errors: list[str] | None = None,
    semantics: ResolvedSemantics | None = None,
    include_semantics: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    result = {
        "claim_type": "delegation_denied_correctly",
        "status": status,
        # Set by ``verify_delegation_denied_correctly`` once a signature was checked.
        "authenticated": False,
        "supported_checks": supported_checks or [],
        "missing_requirements": missing_requirements or [],
        "errors": errors or [],
        "supported_envelope_versions": [AUTHORITY_ENVELOPE_VERSION],
        **extra,
    }
    if include_semantics and semantics is not None:
        result["semantics"] = semantics.report_semantics()
    return result


def _load_json_evidence(path: str) -> Any:
    return strict_json.loads(Path(path).read_text(encoding="utf-8"))


def _extract_events(evidence: Any) -> list[dict[str, Any]]:
    if isinstance(evidence, list):
        return [item for item in evidence if isinstance(item, dict)]
    if not isinstance(evidence, dict):
        return []
    if isinstance(evidence.get("event_type"), str):
        return [evidence]
    for key in ("events", "records", "governance_events", "chain_entries"):
        value = evidence.get(key)
        if isinstance(value, list):
            scope = _derived_chain_scope(evidence)
            return [
                _governance_record_as_chain_entry(item, derived_chain_scope=scope)
                for item in value
                if isinstance(item, dict)
            ]
    event = evidence.get("event")
    if isinstance(event, dict):
        return [event]
    return []


def _verify_supplied_chain(
    events: list[dict[str, Any]],
    semantics_dispatch: SemanticsDispatch,
) -> tuple[str, str | None]:
    if not events:
        return "insufficient_evidence", "chain_events"

    record_hash_v1 = semantics_dispatch.record_hashers.get("v1")
    if record_hash_v1 is None:
        return "insufficient_evidence", "record_hash_semantics"

    required = {
        "event_id",
        "event_type",
        "severity",
        "occurred_at",
        "sequence_number",
        "record_hash",
        "prev_hash",
    }
    for event in events:
        missing = sorted(field for field in required if event.get(field) is None)
        if missing:
            return "insufficient_evidence", f"chain_field:{missing[0]}"

    by_scope: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        scope = str(event.get("chain_scope") or "project")
        by_scope.setdefault(scope, []).append(event)

    for scope_events in by_scope.values():
        ordered = sorted(scope_events, key=lambda item: int(item["sequence_number"]))
        expected_prev = _GENESIS_HASH
        expected_sequence = 1
        for event in ordered:
            sequence = int(event["sequence_number"])
            if sequence != expected_sequence:
                return "insufficient_evidence", "contiguous_chain_prefix"
            if event.get("prev_hash") != expected_prev:
                return "disproved", "prev_hash_mismatch"
            version = _chain_format_version(event)
            if version not in ("v1", _RECORD_HASH_V2):
                return "insufficient_evidence", "chain_format_version"
            try:
                if version == _RECORD_HASH_V2:
                    recomputed = _compute_record_hash_v2(event)
                else:
                    _refuse_restated_v1(event)
            except (TypeError, ValueError, RecursionError):
                return "disproved", "record_hash_mismatch"
            if version == _RECORD_HASH_V2:
                if event.get("record_hash") != recomputed:
                    return "disproved", "record_hash_mismatch"
                if _early_record_hash_v2_problem(event) is not None:
                    return "insufficient_evidence", "released_record_hash_v2"
                expected_prev = str(event["record_hash"])
                expected_sequence += 1
                continue
            recomputed = record_hash_v1(
                event_id=str(event["event_id"]),
                event_type=str(event["event_type"]),
                resource_type=event.get("resource_type"),
                resource_id=event.get("resource_id"),
                outcome=event.get("outcome"),
                severity=str(event["severity"]),
                created_at=event["occurred_at"],
                prev_hash=str(event["prev_hash"]),
                sequence_number=sequence,
            )
            if event.get("record_hash") != recomputed:
                return "disproved", "record_hash_mismatch"
            expected_prev = str(event["record_hash"])
            expected_sequence += 1
    return "supported", None


def _event_integrity_message(detail: str | None, recipe: str | None) -> dict[str, Any]:
    """Words for the outcomes in which the event is not shown to be altered."""
    if detail == "payload_integrity_recipe_mismatch":
        return {
            "integrity_digest_recipe": recipe,
            "message": (
                f"the evidence pins the wrong integrity-digest recipe: the event matches {recipe}"
            ),
        }
    prefix, _, fields = (detail or "").partition(":")
    if prefix == "payload_integrity_fields":
        return {
            "message": (
                "the event hash cannot be recomputed, because the event record leaves out "
                f"{fields.replace(',', ', ')}; this does not show that the event was altered"
            )
        }
    return {}


def _verify_target_payload_integrity(
    events: list[dict[str, Any]],
    target: dict[str, Any],
    semantics_dispatch: SemanticsDispatch,
    hashers: Mapping[str, Callable[[dict[str, Any]], str]],
) -> tuple[str, str | None, str | None]:
    """Check the target against the digest event that covers it: status, detail, recipe."""
    target_event_id = str(target.get("event_id") or "").strip()
    target_event_type = str(target.get("event_type") or "").strip()
    if not target_event_id or not target_event_type:
        return "insufficient_evidence", "payload_integrity_target", None
    if _chain_format_version(target) == _RECORD_HASH_V2 and target["payload_complete"] is not True:
        return "insufficient_evidence", "complete_payload", None

    integrity_batch_hash = semantics_dispatch.integrity_batch_hash
    if not hashers or integrity_batch_hash is None:
        return "insufficient_evidence", "governance_event_integrity_digest_semantics", None

    # A v2 event covers a random value that Keel never exports, so nobody else
    # can recompute event_hash. The chain check has already compared the whole
    # payload with the digest under its record hash.
    hidden_value = _chain_format_version(target) == _RECORD_HASH_V2
    for event in events:
        if event.get("event_type") != "audit.integrity_digest":
            continue

        payload = _event_payload(event)
        covered_raw = payload.get("covered_events")
        if not isinstance(covered_raw, list):
            continue

        covered_events: list[dict[str, str]] = []
        matching: list[dict[str, str]] = []
        for covered in covered_raw:
            if not isinstance(covered, dict):
                return "insufficient_evidence", "integrity_digest_payload", None
            event_id = str(covered.get("event_id") or "").strip()
            event_type = str(covered.get("event_type") or "").strip()
            event_hash = str(covered.get("event_hash") or "").strip()
            if not event_id or not event_type or not event_hash:
                return "insufficient_evidence", "integrity_digest_payload", None
            entry = {
                "event_id": event_id,
                "event_type": event_type,
                "event_hash": event_hash,
            }
            covered_events.append(entry)
            if event_id == target_event_id:
                matching.append(entry)

        if not matching:
            continue

        expected_batch_hash = integrity_batch_hash(covered_events)
        actual_batch_hash = str(payload.get("batch_hash") or "").strip()
        if actual_batch_hash != expected_batch_hash:
            return "disproved", "integrity_digest_batch_hash_mismatch", None
        resource_id = str(event.get("resource_id") or "").strip()
        if resource_id and resource_id != expected_batch_hash[:32]:
            return "disproved", "integrity_digest_resource_mismatch", None
        covered_event_count = payload.get("covered_event_count")
        if covered_event_count is not None:
            try:
                count = int(covered_event_count)
            except (TypeError, ValueError):
                return "insufficient_evidence", "integrity_digest_payload", None
            if count != len(covered_events):
                return "disproved", "integrity_digest_count_mismatch", None

        recipe: str | None = None
        for entry in matching:
            if entry["event_type"] != target_event_type:
                return "disproved", "payload_integrity_event_type_mismatch", None
            if not hidden_value:
                status, detail, recipe = _judge_event_integrity_hash(
                    target, entry["event_hash"], hashers
                )
                if status != "supported":
                    return status, detail, recipe
        return "supported", None, recipe

    return "insufficient_evidence", "payload_integrity_digest", None


def _resolve_delegation_denied_semantics(
    evidence: Any,
    *,
    pack_root: Path | None,
) -> ResolvedSemantics:
    pack = evidence if isinstance(evidence, dict) else {}
    return resolve_pack_semantics(
        pack,
        pack_root=pack_root,
        default_claim_names=(DELEGATION_DENIED_CLAIM_NAME,),
        allowlist=PERMANENT_ALLOWLIST,
    )


def _semantic_failure_json_result(
    semantics: ResolvedSemantics,
    *,
    include_semantics: bool,
) -> dict[str, Any]:
    failure = semantics.failure
    assert failure is not None
    missing = [failure.reason_code] if failure.verdict == "insufficient_evidence" else []
    errors = [failure.reason_code] if failure.verdict != "insufficient_evidence" else []
    return _json_result(
        status=failure.verdict,
        missing_requirements=missing,
        errors=errors,
        reason_code=failure.reason_code,
        message=failure.message,
        semantics=semantics,
        include_semantics=include_semantics,
    )


EVIDENCE_NOT_AUTHENTICATED = "EVIDENCE_NOT_AUTHENTICATED"


def verify_delegation_denied_correctly(
    evidence: Any,
    *,
    event_id: str | None = None,
    pack_root: Path | None = None,
    include_semantics: bool = False,
    evidence_authenticated: bool = False,
) -> dict[str, Any]:
    """Check that a ``permit.delegated_denied`` event was a correct denial.

    Hash chains and digests carry no key, so anyone can compute them for events
    that never happened. They show only that the events agree with each other.
    Pass ``evidence_authenticated=True`` only after checking Keel's signature
    over this evidence, for example with ``authenticate_claim_evidence``.
    Otherwise the result is never ``supported``.
    """
    result = _adjudicate_delegation_denied_correctly(
        evidence,
        event_id=event_id,
        pack_root=pack_root,
        include_semantics=include_semantics,
    )
    result["authenticated"] = evidence_authenticated
    if evidence_authenticated or result["status"] != "supported":
        return result
    return {
        **result,
        "status": "insufficient_evidence",
        "reason_code": EVIDENCE_NOT_AUTHENTICATED,
        "message": (
            "the events agree with each other, but nothing shows that Keel recorded them: "
            "give the signed export or evidence bundle they come from"
        ),
        "missing_requirements": ["signed_evidence"],
        "internal_consistency": "supported",
    }


def authenticate_claim_evidence(
    evidence_file: str | Path,
    *,
    manifest: str | Path | None = None,
    expected_public_key: str | None = None,
    key_manifest: str | None = None,
    key_manifest_url: str | None = None,
    trust_root: str | None = None,
) -> tuple[Any, str | None]:
    """Read claim evidence and check Keel's signature over it.

    Returns the evidence and an error, which is None only when the signature
    verified against a trusted key: the ``manifest`` of a signed export, or the
    envelope of a single-file ``keel.evidence_bundle/v1``, whose signed body is
    then the evidence. A file with neither is returned with an error.
    """
    document = _load_json_evidence(str(evidence_file))
    is_bundle = manifest is None and _is_self_attesting_bundle(document)
    evidence = document.get("body") if is_bundle else document
    if manifest is None and not is_bundle:
        return evidence, "the evidence file is unsigned and no manifest was given"
    report = verify_export_structured(
        argparse.Namespace(
            export_file=str(evidence_file),
            manifest=str(manifest) if manifest is not None else None,
            expected_public_key=expected_public_key,
            key_manifest=key_manifest,
            key_manifest_url=key_manifest_url,
            trust_root=trust_root,
            self_attested=False,
            walk_events=False,
            verify_closure=False,
        )
    )
    if is_bundle:
        return evidence, None if report.ok else (report.error or "the bundle does not verify")
    # Other claims the pack declares do not matter here, only who signed these bytes.
    integrity = [claim for claim in report.claims if claim.name == "export.integrity.v1"]
    if integrity and all(c.aggregate_verdict == verdict_value("supported") for c in integrity):
        return evidence, None
    return evidence, report.error or "the export's signature does not verify"


def _adjudicate_delegation_denied_correctly(
    evidence: Any,
    *,
    event_id: str | None = None,
    pack_root: Path | None = None,
    include_semantics: bool = False,
) -> dict[str, Any]:
    semantics = _resolve_delegation_denied_semantics(evidence, pack_root=pack_root)
    if not semantics.ok:
        return _semantic_failure_json_result(
            semantics,
            include_semantics=include_semantics,
        )
    semantics_dispatch = semantics.dispatch()

    def result(**kwargs: Any) -> dict[str, Any]:
        return _json_result(
            **kwargs,
            semantics=semantics,
            include_semantics=include_semantics,
        )

    events = _extract_events(evidence)
    if not events:
        return result(
            status="insufficient_evidence",
            missing_requirements=["governance_events"],
        )

    denied_events = [
        event
        for event in events
        if event.get("event_type") == "permit.delegated_denied"
        and (event_id is None or event.get("event_id") == event_id)
    ]
    if not denied_events:
        return result(
            status="insufficient_evidence",
            missing_requirements=["permit.delegated_denied"],
        )
    if len(denied_events) > 1 and event_id is None:
        return result(
            status="insufficient_evidence",
            missing_requirements=["event_id_for_ambiguous_claim"],
        )

    target = denied_events[0]
    chain_status, chain_detail = _verify_supplied_chain(events, semantics_dispatch)
    if chain_status != "supported":
        missing = [chain_detail] if chain_status == "insufficient_evidence" else []
        errors = [chain_detail] if chain_status == "disproved" else []
        return result(
            status=chain_status,
            missing_requirements=missing,
            errors=errors,
        )

    # A stored event hash does not say which recipe made it. Evidence that pins
    # one is read with that one; evidence without pins is read with both.
    hashers = (
        _EVENT_INTEGRITY_HASHERS
        if semantics.mode == "legacy_unpinned"
        else semantics_dispatch.event_integrity_hashers
    )
    integrity_status, integrity_detail, recipe = _verify_target_payload_integrity(
        events,
        target,
        semantics_dispatch,
        hashers,
    )
    if integrity_status != "supported":
        missing = [integrity_detail] if integrity_status == "insufficient_evidence" else []
        errors = [integrity_detail] if integrity_status == "disproved" else []
        return result(
            status=integrity_status,
            supported_checks=["hash_chain_integrity"],
            missing_requirements=missing,
            errors=errors,
            **_event_integrity_message(integrity_detail, recipe),
        )
    covers_added_fields = recipe == GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID
    recipe_facts = {
        # None: the event hash also covers a value Keel does not export, so the
        # payload was checked under the record hash instead.
        "integrity_digest_recipe": recipe,
        "fields_not_covered": [
            name
            for name in _INTEGRITY_DIGEST_V2_FIELDS
            if target.get(name) is not None and not covers_added_fields
        ],
    }
    plain_result = result

    def result(**kwargs: Any) -> dict[str, Any]:
        return plain_result(**recipe_facts, **kwargs)

    payload = _event_payload(target)
    version = payload.get("authority_envelope_version")
    if not isinstance(version, str) or not version.strip():
        return result(
            status="insufficient_evidence",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            missing_requirements=["authority_envelope_version"],
        )
    version = version.strip()
    try:
        _ensure_supported_authority_envelope_version(version)
    except UnsupportedAuthorityEnvelopeVersion:
        return result(
            status="unverifiable_scope",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            errors=["unsupported_authority_envelope_version"],
        )

    authority_comparator = semantics_dispatch.authority_envelope_comparators.get(version)
    if authority_comparator is None:
        return result(
            status="unverifiable_scope",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            errors=["unsupported_authority_envelope_version"],
        )

    child = payload.get("child_requested_authority_envelope")
    parent = payload.get("parent_authority_envelope")
    failed_fields = payload.get("failed_fields")
    reason_code = payload.get("reason_code")
    missing_requirements: list[str] = []
    if child is None:
        missing_requirements.append("child_requested_authority_envelope")
    if failed_fields is None:
        missing_requirements.append("failed_fields")
    if not reason_code:
        missing_requirements.append("reason_code")
    if missing_requirements:
        return result(
            status="insufficient_evidence",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            missing_requirements=missing_requirements,
        )

    event_failed = {str(field) for field in failed_fields or []}
    if parent is None:
        if reason_code == "authority_envelope.parent_missing" and (
            "authority_envelope" in event_failed
        ):
            try:
                canonical_authority_envelope(child)
            except Exception as exc:
                return result(
                    status="insufficient_evidence",
                    supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
                    missing_requirements=["child_requested_authority_envelope"],
                    errors=[str(exc)],
                    event_id=target.get("event_id"),
                )
            return result(
                status="supported",
                supported_checks=[
                    "hash_chain_integrity",
                    "payload_integrity_digest",
                    "child_requested_authority_envelope_present",
                    "parent_authority_envelope_absent",
                    "denial_reason_matches_parent_missing",
                ],
                event_id=target.get("event_id"),
                failed_fields=sorted(event_failed),
            )
        return result(
            status="insufficient_evidence",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            missing_requirements=["parent_authority_envelope"],
        )

    try:
        comparison = authority_comparator(
            parent=parent,
            child=child,
            version=version,
        )
    except UnsupportedAuthorityEnvelopeVersion:
        return result(
            status="unverifiable_scope",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            errors=["unsupported_authority_envelope_version"],
        )
    except Exception as exc:
        return result(
            status="insufficient_evidence",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            missing_requirements=["comparable_authority_envelopes"],
            errors=[str(exc)],
        )

    if comparison.allowed:
        return result(
            status="disproved",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            errors=["comparator_allows_child_authority"],
            event_id=target.get("event_id"),
        )

    expected_failed = set(comparison.failed_fields)
    if event_failed != expected_failed:
        return result(
            status="disproved",
            supported_checks=[
                "hash_chain_integrity",
                "payload_integrity_digest",
                "comparator_reran",
            ],
            errors=["failed_fields_mismatch"],
            expected_failed_fields=sorted(expected_failed),
            event_failed_fields=sorted(event_failed),
            event_id=target.get("event_id"),
        )

    return result(
        status="supported",
        supported_checks=[
            "hash_chain_integrity",
            "payload_integrity_digest",
            "parent_authority_envelope_present",
            "child_requested_authority_envelope_present",
            "comparator_reran",
            "denial_was_correct",
        ],
        event_id=target.get("event_id"),
        failed_fields=sorted(expected_failed),
        comparison_details=comparison.details,
    )
