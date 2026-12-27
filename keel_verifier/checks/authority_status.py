"""Whether an authority was still in force at a given moment."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

from keel_verifier.verdicts import ClaimVerdict
from keel_verifier.checks.constants import (
    PERMIT_BINDING_SIGNING_PURPOSE,
    KEY_STATUS_EVENT_TYPE,
    _PERMIT_REVOKED_ACTOR_KINDS,
    _SHA256_HEX_RE,
)
from keel_verifier.checks.documents import (
    _parse_iso_or_none,
    _entry_payload_any,
    _iter_export_entries,
    _raw_ed25519_signature_b64,
)
from keel_verifier.checks.signatures import _verify_ed25519, _canonical_json_bytes
from keel_verifier.checks.key_trust import _permit_binding_key_candidates
from keel_verifier.checks.authority_chain import (
    _authority_root_status_temporal_claim,
    _authority_root_status_temporal_v2_claim,
    _authority_edge_revocation_claim,
    _authority_code_verdict,
    _authority_key_records,
    _authority_chain_edges_in_order,
)


AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED_CODE = "AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED"
AUTHORITY_EDGE_REVOCATION_SUPPORTED_CODE = "AUTHORITY_EDGE_REVOCATION_SUPPORTED"
_ROOT_STATUS_REQUIRED_FIELDS = (
    "project_id",
    "root_principal_type",
    "root_principal_id",
    "actor_id",
    "actor_kind",
    "previous_status",
    "status",
    "status_changed_at",
    "effective_at",
    "last_attested_at",
    "attestation_valid_until",
    "suspension_due_at",
    "needs_reattestation_at",
    "suspended_at",
    "signature",
)
_ROOT_STATUS_PRINCIPAL_TYPES = {"user", "service_principal"}
_ROOT_STATUS_VALUES = {"active", "needs_reattestation", "suspended"}
_ROOT_STATUS_V2_VALUES = {*_ROOT_STATUS_VALUES, "disabled"}
_ROOT_STATUS_V2_SIGNED_FIELDS = (
    "project_id",
    "root_principal_type",
    "root_principal_id",
    "actor_id",
    "actor_kind",
    "previous_status",
    "status",
    "status_changed_at",
    "effective_at",
    "last_attested_at",
    "attestation_valid_until",
    "suspension_due_at",
    "needs_reattestation_at",
    "suspended_at",
    "disabled_at",
    "terminal_disable_reason_code",
    "terminal_disable_source_event_id",
)
_ROOT_STATUS_V2_REQUIRED_FIELDS = (
    *_ROOT_STATUS_V2_SIGNED_FIELDS,
    "signature",
)
# Mirror of keel-api ``key_status_signing.KEY_STATUS_SIGNED_FIELDS`` for the
# ``revoked`` variant (``compromised_at`` is the alternate timestamp slot but the
# edge-revocation claim only adjudicates ``status="revoked"`` evidence).
_EDGE_STATUS_KEY_SCOPE = "authority_edge"
_EDGE_STATUS_VALUES = {"revoked"}
_EDGE_STATUS_SIGNER_PURPOSE = PERMIT_BINDING_SIGNING_PURPOSE
_EDGE_STATUS_SIGNER_ALGORITHM = "ed25519"
_EDGE_STATUS_SIGNED_FIELDS = (
    "event_type",
    "account_id",
    "key_scope",
    "key_id",
    "status",
    "revoked_at",
    "signer",
)
_EDGE_STATUS_REQUIRED_FIELDS = (
    *_EDGE_STATUS_SIGNED_FIELDS,
    "event_hash",
    "signature",
)


def _root_status_event_from_payload(payload: dict[str, Any]) -> dict[str, Any] | None:
    nested = payload.get("root_status_event")
    if isinstance(nested, dict):
        return nested
    wrapped = payload.get("root_status")
    if isinstance(wrapped, dict):
        event = wrapped.get("event")
        return event if isinstance(event, dict) else wrapped
    if payload.get("status") in _ROOT_STATUS_VALUES and "signature" in payload:
        return payload
    return None


def _iter_root_status_events(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    result: list[tuple[dict[str, Any], str]] = []
    top_level = document.get("root_status_events")
    if isinstance(top_level, list):
        for index, item in enumerate(top_level):
            if isinstance(item, dict):
                event = _root_status_event_from_payload(item)
                if event is not None:
                    result.append((event, f"root_status_events[{index}]"))
    elif isinstance(top_level, dict):
        event = _root_status_event_from_payload(top_level)
        if event is not None:
            result.append((event, "root_status_events"))

    single = document.get("root_status_event")
    if isinstance(single, dict):
        event = _root_status_event_from_payload(single)
        if event is not None:
            result.append((event, "root_status_event"))

    for entry_index, entry in enumerate(_iter_export_entries(document)):
        payload = _entry_payload_any(entry)
        event = _root_status_event_from_payload(payload)
        if event is not None:
            result.append((event, f"entries[{entry_index}].payload_json"))
        event = _root_status_event_from_payload(entry)
        if event is not None:
            result.append((event, f"entries[{entry_index}]"))
    return result


def _root_status_schema_error(event: dict[str, Any]) -> tuple[str | None, str | None]:
    keys = set(event.keys())
    required = set(_ROOT_STATUS_REQUIRED_FIELDS)
    missing = sorted(required - keys)
    if missing:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status event missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(keys - required)
    if extra:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status event has unsupported field(s): " + ", ".join(extra),
        )
    for field in ("project_id", "root_principal_id", "actor_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be a non-empty string",
            )
    if event.get("root_principal_type") not in _ROOT_STATUS_PRINCIPAL_TYPES:
        return (
            "authority_root_status.status_evidence_missing",
            "root_principal_type is outside the v1 taxonomy",
        )
    if event.get("actor_kind") not in _PERMIT_REVOKED_ACTOR_KINDS:
        return (
            "authority_root_status.status_evidence_missing",
            "actor_kind is outside the v1 taxonomy",
        )
    if event.get("status") not in _ROOT_STATUS_VALUES:
        return (
            "authority_root_status.status_evidence_missing",
            "status is outside the v1 taxonomy",
        )
    if (
        event.get("previous_status") is not None
        and event.get("previous_status") not in _ROOT_STATUS_VALUES
    ):
        return (
            "authority_root_status.status_evidence_missing",
            "previous_status is outside the v1 taxonomy",
        )
    changed_at = _parse_iso_or_none(event.get("status_changed_at"))
    effective_at = _parse_iso_or_none(event.get("effective_at"))
    if changed_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "status_changed_at must be an RFC 3339 timestamp",
        )
    if effective_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "effective_at must be an RFC 3339 timestamp",
        )
    if effective_at != changed_at:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v1 requires effective_at to equal status_changed_at",
        )
    for field in (
        "last_attested_at",
        "attestation_valid_until",
        "suspension_due_at",
        "needs_reattestation_at",
        "suspended_at",
    ):
        if event.get(field) is not None and _parse_iso_or_none(event.get(field)) is None:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be an RFC 3339 timestamp when present",
            )
    if not _raw_ed25519_signature_b64(event.get("signature")):
        return (
            "authority_root_status.status_evidence_missing",
            "signature must be raw base64 Ed25519 bytes",
        )
    return None, None


def _root_status_canonical_hash(event: dict[str, Any]) -> str:
    signed_payload = {key: event[key] for key in _ROOT_STATUS_REQUIRED_FIELDS if key != "signature"}
    return hashlib.sha256(_canonical_json_bytes(signed_payload)).hexdigest()


def _root_status_v2_event_from_payload(payload: dict[str, Any]) -> dict[str, Any] | None:
    nested = payload.get("root_status_v2_event")
    if isinstance(nested, dict):
        return nested
    wrapped = payload.get("root_status_v2")
    if isinstance(wrapped, dict):
        event = wrapped.get("event")
        return event if isinstance(event, dict) else wrapped
    if (
        payload.get("status") == "disabled"
        and payload.get("disabled_at") is not None
        and "signature" in payload
    ):
        return payload
    return None


def _iter_root_status_v2_events(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    result: list[tuple[dict[str, Any], str]] = []
    top_level = document.get("root_status_v2_events")
    if isinstance(top_level, list):
        for index, item in enumerate(top_level):
            if isinstance(item, dict):
                event = _root_status_v2_event_from_payload(item)
                if event is not None:
                    result.append((event, f"root_status_v2_events[{index}]"))
    elif isinstance(top_level, dict):
        event = _root_status_v2_event_from_payload(top_level)
        if event is not None:
            result.append((event, "root_status_v2_events"))

    single = document.get("root_status_v2_event")
    if isinstance(single, dict):
        event = _root_status_v2_event_from_payload(single)
        if event is not None:
            result.append((event, "root_status_v2_event"))

    for entry_index, entry in enumerate(_iter_export_entries(document)):
        payload = _entry_payload_any(entry)
        event = _root_status_v2_event_from_payload(payload)
        if event is not None:
            result.append((event, f"entries[{entry_index}].payload_json"))
        event = _root_status_v2_event_from_payload(entry)
        if event is not None:
            result.append((event, f"entries[{entry_index}]"))
    return result


def _root_status_v2_schema_error(
    event: dict[str, Any],
) -> tuple[str | None, str | None]:
    keys = set(event.keys())
    required = set(_ROOT_STATUS_V2_REQUIRED_FIELDS)
    missing = sorted(required - keys)
    if missing:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v2 event missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(keys - required)
    if extra:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v2 event has unsupported field(s): " + ", ".join(extra),
        )
    for field in ("project_id", "root_principal_id", "actor_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be a non-empty string",
            )
    if event.get("root_principal_type") not in _ROOT_STATUS_PRINCIPAL_TYPES:
        return (
            "authority_root_status.status_evidence_missing",
            "root_principal_type is outside the v2 taxonomy",
        )
    if event.get("actor_kind") not in _PERMIT_REVOKED_ACTOR_KINDS:
        return (
            "authority_root_status.status_evidence_missing",
            "actor_kind is outside the v2 taxonomy",
        )
    if event.get("status") != "disabled":
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v2 currently requires status=disabled",
        )
    if (
        event.get("previous_status") is not None
        and event.get("previous_status") not in _ROOT_STATUS_V2_VALUES
    ):
        return (
            "authority_root_status.status_evidence_missing",
            "previous_status is outside the v2 taxonomy",
        )
    changed_at = _parse_iso_or_none(event.get("status_changed_at"))
    effective_at = _parse_iso_or_none(event.get("effective_at"))
    disabled_at = _parse_iso_or_none(event.get("disabled_at"))
    if changed_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "status_changed_at must be an RFC 3339 timestamp",
        )
    if effective_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "effective_at must be an RFC 3339 timestamp",
        )
    if disabled_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "disabled_at must be an RFC 3339 timestamp",
        )
    if not (disabled_at == effective_at == changed_at):
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v2 disabled events require disabled_at == effective_at == status_changed_at",
        )
    for field in ("terminal_disable_reason_code", "terminal_disable_source_event_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be a non-empty string",
            )
    for field in (
        "last_attested_at",
        "attestation_valid_until",
        "suspension_due_at",
        "needs_reattestation_at",
        "suspended_at",
    ):
        if event.get(field) is not None and _parse_iso_or_none(event.get(field)) is None:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be an RFC 3339 timestamp when present",
            )
    if not _raw_ed25519_signature_b64(event.get("signature")):
        return (
            "authority_root_status.status_evidence_missing",
            "signature must be raw base64 Ed25519 bytes",
        )
    return None, None


def _root_status_v2_canonical_hash(event: dict[str, Any]) -> str:
    signed_payload = {key: event[key] for key in _ROOT_STATUS_V2_SIGNED_FIELDS}
    return hashlib.sha256(_canonical_json_bytes(signed_payload)).hexdigest()


def _adjudicate_authority_root_status_temporal_v1(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None = None,
    trust_root: dict[str, Any] | None = None,
) -> ClaimVerdict:
    input_doc = export_document
    records = _authority_key_records(
        trust_root=trust_root,
        key_manifest_source=key_manifest_source,
    )
    edges = _authority_chain_edges_in_order(input_doc, records)
    resolution_time = _parse_iso_or_none(input_doc.get("resolution_time"))
    if not edges or resolution_time is None:
        return _authority_root_status_temporal_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message="authority chain, root status event, or resolution_time evidence is incomplete",
            evidence=["authority_edges", "root_status_events", "resolution_time"],
        )

    root_payload = edges[0]["payload"]
    root_principal = root_payload.get("delegator")
    if not isinstance(root_principal, dict):
        return _authority_root_status_temporal_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message="authority root principal evidence is incomplete",
            evidence=["authority_edges[0].payload.delegator"],
        )
    root_type = root_principal.get("principal_type")
    root_id = root_principal.get("principal_id")
    project_id = root_payload.get("project_id")

    matching: list[tuple[datetime, dict[str, Any], str]] = []
    saw_matching_identity = False
    for event, evidence_path in _iter_root_status_events(input_doc):
        reason, schema_message = _root_status_schema_error(event)
        if reason is not None:
            return _authority_root_status_temporal_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(reason, root_status_temporal=True),
                reason_code=reason,
                message=schema_message or "root.status event schema validation failed",
                evidence=[evidence_path],
            )
        if (
            event.get("root_principal_type") != root_type
            or event.get("root_principal_id") != root_id
            or (project_id is not None and event.get("project_id") != project_id)
        ):
            continue
        saw_matching_identity = True
        effective_at = _parse_iso_or_none(event.get("effective_at"))
        assert effective_at is not None
        canonical_hash = _root_status_canonical_hash(event)
        candidates, key_error = _permit_binding_key_candidates(
            key_manifest_source=key_manifest_source,
            signing_time=effective_at,
        )
        if key_error is not None:
            return _authority_root_status_temporal_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message=key_error,
                evidence=[evidence_path, "trust_root"],
            )
        if not any(
            _verify_ed25519(
                str(candidate["public_key"]),
                canonical_hash.encode("utf-8"),
                str(event["signature"]),
            )
            for candidate in candidates
        ):
            return _authority_root_status_temporal_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message="root.status signature does not verify under an active permit-binding key",
                evidence=[evidence_path, "signature", "trust_root"],
            )
        if effective_at <= resolution_time:
            matching.append((effective_at, event, evidence_path))

    if not matching:
        message = (
            "no root.status event for the authority root is effective at resolution_time"
            if saw_matching_identity
            else "root.status event evidence for the authority root is absent"
        )
        return _authority_root_status_temporal_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message=message,
            evidence=["root_status_events"],
        )

    _effective_at, latest, evidence_path = max(matching, key=lambda item: item[0])
    if latest.get("status") == "suspended":
        return _authority_root_status_temporal_claim(
            input_doc=input_doc,
            verdict="disproved",
            reason_code="authority_root_status.root_suspended_at_resolution",
            message="authority root was suspended at resolution_time",
            evidence=[evidence_path, "resolution_time"],
        )
    return _authority_root_status_temporal_claim(
        input_doc=input_doc,
        verdict="supported",
        reason_code=AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED_CODE,
        message="authority root status evidence is not suspended at resolution_time",
        evidence=[evidence_path, "resolution_time", "trust_root"],
    )


def _adjudicate_authority_root_status_temporal_v2(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None = None,
    trust_root: dict[str, Any] | None = None,
) -> ClaimVerdict:
    input_doc = export_document
    records = _authority_key_records(
        trust_root=trust_root,
        key_manifest_source=key_manifest_source,
    )
    edges = _authority_chain_edges_in_order(input_doc, records)
    resolution_time = _parse_iso_or_none(input_doc.get("resolution_time"))
    if not edges or resolution_time is None:
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message="authority chain, root status event, or resolution_time evidence is incomplete",
            evidence=[
                "authority_edges",
                "root_status_events",
                "root_status_v2_events",
                "resolution_time",
            ],
        )

    root_payload = edges[0]["payload"]
    root_principal = root_payload.get("delegator")
    if not isinstance(root_principal, dict):
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message="authority root principal evidence is incomplete",
            evidence=["authority_edges[0].payload.delegator"],
        )
    root_type = root_principal.get("principal_type")
    root_id = root_principal.get("principal_id")
    project_id = root_payload.get("project_id")

    matching: list[tuple[datetime, int, dict[str, Any], str, str]] = []
    terminal_disable_at_resolution: tuple[datetime, dict[str, Any], str] | None = None
    future_disable: tuple[datetime, dict[str, Any], str] | None = None
    saw_matching_identity = False

    for event, evidence_path in _iter_root_status_events(input_doc):
        reason, schema_message = _root_status_schema_error(event)
        if reason is not None:
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(reason, root_status_temporal=True),
                reason_code=reason,
                message=schema_message or "root.status event schema validation failed",
                evidence=[evidence_path],
            )
        if (
            event.get("root_principal_type") != root_type
            or event.get("root_principal_id") != root_id
            or (project_id is not None and event.get("project_id") != project_id)
        ):
            continue
        saw_matching_identity = True
        effective_at = _parse_iso_or_none(event.get("effective_at"))
        assert effective_at is not None
        canonical_hash = _root_status_canonical_hash(event)
        candidates, key_error = _permit_binding_key_candidates(
            key_manifest_source=key_manifest_source,
            signing_time=effective_at,
        )
        if key_error is not None:
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message=key_error,
                evidence=[evidence_path, "trust_root"],
            )
        if not any(
            _verify_ed25519(
                str(candidate["public_key"]),
                canonical_hash.encode("utf-8"),
                str(event["signature"]),
            )
            for candidate in candidates
        ):
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message="root.status signature does not verify under an active permit-binding key",
                evidence=[evidence_path, "signature", "trust_root"],
            )
        if effective_at <= resolution_time:
            matching.append((effective_at, 0, event, evidence_path, "v1"))

    for event, evidence_path in _iter_root_status_v2_events(input_doc):
        reason, schema_message = _root_status_v2_schema_error(event)
        if reason is not None:
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(reason, root_status_temporal=True),
                reason_code=reason,
                message=schema_message or "root.status.v2 event schema validation failed",
                evidence=[evidence_path],
            )
        if (
            event.get("root_principal_type") != root_type
            or event.get("root_principal_id") != root_id
            or (project_id is not None and event.get("project_id") != project_id)
        ):
            continue
        saw_matching_identity = True
        disabled_at = _parse_iso_or_none(event.get("disabled_at"))
        assert disabled_at is not None
        canonical_hash = _root_status_v2_canonical_hash(event)
        candidates, key_error = _permit_binding_key_candidates(
            key_manifest_source=key_manifest_source,
            signing_time=disabled_at,
        )
        if key_error is not None:
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message=key_error,
                evidence=[evidence_path, "trust_root"],
            )
        if not any(
            _verify_ed25519(
                str(candidate["public_key"]),
                canonical_hash.encode("utf-8"),
                str(event["signature"]),
            )
            for candidate in candidates
        ):
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message="root.status.v2 signature does not verify under an active permit-binding key",
                evidence=[evidence_path, "signature", "trust_root"],
            )
        if disabled_at <= resolution_time:
            if (
                terminal_disable_at_resolution is None
                or disabled_at > terminal_disable_at_resolution[0]
            ):
                terminal_disable_at_resolution = (disabled_at, event, evidence_path)
            matching.append((disabled_at, 1, event, evidence_path, "v2"))
        elif future_disable is None or disabled_at < future_disable[0]:
            future_disable = (disabled_at, event, evidence_path)

    if terminal_disable_at_resolution is not None:
        _disabled_at, _event, evidence_path = terminal_disable_at_resolution
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="disproved",
            reason_code="authority_root_status.root_disabled_at_resolution",
            message="authority root was disabled at or before resolution_time",
            evidence=[evidence_path, "resolution_time"],
        )

    if not matching:
        if future_disable is not None:
            _disabled_at, _event, evidence_path = future_disable
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="supported",
                reason_code=AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED_CODE,
                message="authority root disabled after resolution_time",
                evidence=[evidence_path, "resolution_time", "trust_root"],
            )
        message = (
            "no root.status event for the authority root is effective at resolution_time"
            if saw_matching_identity
            else "root.status event evidence for the authority root is absent"
        )
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message=message,
            evidence=["root_status_events", "root_status_v2_events"],
        )

    _effective_at, _priority, latest, evidence_path, event_version = max(
        matching,
        key=lambda item: (item[0], item[1]),
    )
    if event_version == "v2":
        raise AssertionError("terminal disable should be handled before latest-event selection")
    if latest.get("status") == "suspended":
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="disproved",
            reason_code="authority_root_status.root_suspended_at_resolution",
            message="authority root was suspended at resolution_time",
            evidence=[evidence_path, "resolution_time"],
        )
    return _authority_root_status_temporal_v2_claim(
        input_doc=input_doc,
        verdict="supported",
        reason_code=AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED_CODE,
        message="authority root status evidence is not suspended or disabled at resolution_time",
        evidence=[evidence_path, "resolution_time", "trust_root"],
    )


def _edge_status_event_from_payload(
    payload: dict[str, Any],
) -> dict[str, Any] | None:
    """Extract a signed ``key.status.v1`` edge-revocation event from a payload.

    Mirror of ``_root_status_event_from_payload``. The R3 revoke producer
    persists the signed event under ``payload_json.key_status_event`` on an
    ``ADMIN_GLOBAL_SCOPE`` governance record; a bare signed event dict is also
    accepted. Only ``key_scope="authority_edge"`` events are returned — events
    for other key scopes (operator/buyer_principal/…) are filtered out here so
    the edge-revocation iterator never adjudicates non-edge key-status rows.
    """

    nested = payload.get("key_status_event")
    if isinstance(nested, dict):
        candidate = nested
    elif (
        payload.get("event_type") == KEY_STATUS_EVENT_TYPE
        and "signature" in payload
        and "status" in payload
    ):
        candidate = payload
    else:
        return None
    if candidate.get("key_scope") != _EDGE_STATUS_KEY_SCOPE:
        return None
    return candidate


def _iter_edge_status_events(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    """Yield ``(event, evidence_path)`` for every edge-scoped key-status event.

    Mirror of ``_iter_root_status_events``: scans the optional top-level
    ``edge_status_events`` / ``edge_status_event`` projections and every export
    chain entry's ``payload_json``, filtering to ``key_scope="authority_edge"``
    via ``_edge_status_event_from_payload``.
    """

    result: list[tuple[dict[str, Any], str]] = []
    top_level = document.get("edge_status_events")
    if isinstance(top_level, list):
        for index, item in enumerate(top_level):
            if isinstance(item, dict):
                event = _edge_status_event_from_payload(item)
                if event is not None:
                    result.append((event, f"edge_status_events[{index}]"))
    elif isinstance(top_level, dict):
        event = _edge_status_event_from_payload(top_level)
        if event is not None:
            result.append((event, "edge_status_events"))

    single = document.get("edge_status_event")
    if isinstance(single, dict):
        event = _edge_status_event_from_payload(single)
        if event is not None:
            result.append((event, "edge_status_event"))

    for entry_index, entry in enumerate(_iter_export_entries(document)):
        payload = _entry_payload_any(entry)
        event = _edge_status_event_from_payload(payload)
        if event is not None:
            result.append((event, f"entries[{entry_index}].payload_json"))
        event = _edge_status_event_from_payload(entry)
        if event is not None:
            result.append((event, f"entries[{entry_index}]"))
    return result


def _edge_status_schema_error(
    event: dict[str, Any],
) -> tuple[str | None, str | None]:
    """Strict schema check for a ``key.status.v1`` edge-revocation event.

    Mirror of ``_root_status_schema_error`` and a faithful offline copy of
    keel-api ``key_status_signing.verify_key_status_event``'s field-set and
    signer checks for the ``revoked`` variant.
    """

    keys = set(event.keys())
    required = set(_EDGE_STATUS_REQUIRED_FIELDS)
    missing = sorted(required - keys)
    if missing:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "key.status event missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(keys - required)
    if extra:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "key.status event has unsupported field(s): " + ", ".join(extra),
        )
    if event.get("event_type") != KEY_STATUS_EVENT_TYPE:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "event_type must be key.status.v1",
        )
    if event.get("key_scope") != _EDGE_STATUS_KEY_SCOPE:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "key_scope must be authority_edge",
        )
    if event.get("status") not in _EDGE_STATUS_VALUES:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "status is outside the edge-revocation taxonomy",
        )
    for field in ("account_id", "key_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return (
                "authority_edge_revocation.status_evidence_missing",
                f"{field} must be a non-empty string",
            )
    if not _SHA256_HEX_RE.fullmatch(str(event.get("key_id") or "")):
        return (
            "authority_edge_revocation.status_evidence_missing",
            "key_id must be a lowercase sha256 hex digest",
        )
    if _parse_iso_or_none(event.get("revoked_at")) is None:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "revoked_at must be an RFC 3339 timestamp",
        )
    signer = event.get("signer")
    if not isinstance(signer, dict):
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer must be an object",
        )
    if set(signer.keys()) != {"purpose", "key_id", "algorithm"}:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer must carry exactly purpose, key_id, and algorithm",
        )
    if signer.get("purpose") != _EDGE_STATUS_SIGNER_PURPOSE:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer.purpose must be the permit-binding signing purpose",
        )
    if signer.get("algorithm") != _EDGE_STATUS_SIGNER_ALGORITHM:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer.algorithm must be ed25519",
        )
    if not isinstance(signer.get("key_id"), str) or not signer["key_id"]:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer.key_id must be a non-empty string",
        )
    if not isinstance(event.get("event_hash"), str) or not _SHA256_HEX_RE.fullmatch(
        str(event.get("event_hash") or "")
    ):
        return (
            "authority_edge_revocation.status_evidence_missing",
            "event_hash must be a lowercase sha256 hex digest",
        )
    if not _raw_ed25519_signature_b64(event.get("signature")):
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signature must be raw base64 Ed25519 bytes",
        )
    return None, None


def _edge_status_canonical_hash(event: dict[str, Any]) -> str:
    """Recompute the ``key.status.v1`` signed-payload hash.

    Byte-faithful mirror of keel-api ``key_status_event_hash_from_payload``:
    sha256 over the canonical JSON of the signed fields (the ``revoked`` variant
    carries ``revoked_at`` and never ``compromised_at``).
    """

    signed_payload = {key: event[key] for key in _EDGE_STATUS_SIGNED_FIELDS if key in event}
    return hashlib.sha256(_canonical_json_bytes(signed_payload)).hexdigest()


def _adjudicate_authority_edge_revocation_v1(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None = None,
    trust_root: dict[str, Any] | None = None,
    expected_public_key: str | None = None,
) -> ClaimVerdict:
    """Offline mirror of keel-api's dispatch-time ``_edge_status`` refusal.

    1:1 structural mirror of ``_adjudicate_authority_root_status_temporal_v1``:
    resolves the authority-chain edges + ``resolution_time``, then iterates the
    signed ``key.status.v1`` edge-revocation evidence. If a signed revocation
    for an in-chain edge digest is effective at/before ``resolution_time`` the
    claim is **disproved**; otherwise it is **supported**.
    """

    input_doc = export_document
    records = _authority_key_records(
        trust_root=trust_root,
        key_manifest_source=key_manifest_source,
    )
    edges = _authority_chain_edges_in_order(input_doc, records)
    resolution_time = _parse_iso_or_none(input_doc.get("resolution_time"))
    if not edges or resolution_time is None:
        return _authority_edge_revocation_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_edge_revocation.status_evidence_missing",
            message="authority chain, edge status events, or resolution_time evidence is incomplete",
            evidence=["authority_edges", "edge_status_events", "resolution_time"],
        )

    project_id = edges[0]["payload"].get("project_id")
    edge_digests = {
        edge.get("edge_digest") for edge in edges if isinstance(edge.get("edge_digest"), str)
    }

    matching: list[tuple[datetime, dict[str, Any], str]] = []
    saw_matching_identity = False
    for event, evidence_path in _iter_edge_status_events(input_doc):
        reason, schema_message = _edge_status_schema_error(event)
        if reason is not None:
            return _authority_edge_revocation_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(reason, edge_revocation=True),
                reason_code=reason,
                message=schema_message or "key.status event schema validation failed",
                evidence=[evidence_path],
            )
        if event.get("key_id") not in edge_digests:
            continue
        if project_id is not None and event.get("account_id") != project_id:
            continue
        saw_matching_identity = True
        revoked_at = _parse_iso_or_none(event.get("revoked_at"))
        assert revoked_at is not None
        canonical_hash = _edge_status_canonical_hash(event)
        if canonical_hash != event.get("event_hash"):
            return _authority_edge_revocation_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_edge_revocation.status_evidence_missing",
                message="key.status event_hash does not match its signed fields",
                evidence=[evidence_path, "event_hash"],
            )
        if expected_public_key is not None:
            candidates, key_error = [{"public_key": expected_public_key}], None
        else:
            candidates, key_error = _permit_binding_key_candidates(
                key_manifest_source=key_manifest_source,
                signing_time=revoked_at,
            )
        if key_error is not None:
            return _authority_edge_revocation_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_edge_revocation.status_evidence_missing",
                message=key_error,
                evidence=[evidence_path, "trust_root"],
            )
        if not any(
            _verify_ed25519(
                str(candidate["public_key"]),
                canonical_hash.encode("utf-8"),
                str(event["signature"]),
            )
            for candidate in candidates
        ):
            return _authority_edge_revocation_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_edge_revocation.status_evidence_missing",
                message="key.status signature does not verify under an active permit-binding key",
                evidence=[evidence_path, "signature", "trust_root"],
            )
        if revoked_at <= resolution_time:
            matching.append((revoked_at, event, evidence_path))

    # Unlike root status (whose root always carries a status lifecycle), a
    # never-revoked edge legitimately has no signed revocation. Absence of an
    # effective revocation is therefore the SUPPORTED case, mirroring the live
    # ``_edge_status`` runtime check returning no refusal.
    if not matching:
        message = (
            "no signed key.status revocation for an authority edge is effective at resolution_time"
            if saw_matching_identity
            else "no signed key.status edge revocation is bound to the authority chain"
        )
        return _authority_edge_revocation_claim(
            input_doc=input_doc,
            verdict="supported",
            reason_code=AUTHORITY_EDGE_REVOCATION_SUPPORTED_CODE,
            message=message,
            evidence=["edge_status_events", "resolution_time", "trust_root"],
        )

    _revoked_at, _event, evidence_path = max(matching, key=lambda item: item[0])
    return _authority_edge_revocation_claim(
        input_doc=input_doc,
        verdict="disproved",
        reason_code="authority_edge_revocation.edge_revoked_at_or_before_resolution",
        message="an authority edge was revoked at or before resolution_time",
        evidence=[evidence_path, "resolution_time"],
    )
