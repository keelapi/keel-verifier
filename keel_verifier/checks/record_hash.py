"""Hashes of ledger records and chain heads."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from keel_verifier.semantics import (
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID,
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID,
)
from keel_verifier.checks.constants import _RECORD_HASH_V2, _INTEGRITY_DIGEST_V2_FIELDS
from keel_verifier.checks.documents import _required_str, _optional_str, _required_int
from keel_verifier.checks.signatures import _canonical_json_bytes, _bundle_canonical_json_bytes


def _parse_record_hash_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        raise TypeError("created_at must be an ISO-8601 string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return datetime.fromisoformat(text)


def _compute_record_hash_v1(
    *,
    event_id: str,
    event_type: str,
    resource_type: str | None,
    resource_id: str | None,
    outcome: str | None,
    severity: str,
    created_at: Any,
    prev_hash: str,
    sequence_number: int,
) -> str:
    normalized_ts = _parse_record_hash_timestamp(created_at)
    normalized_ts = normalized_ts.replace(tzinfo=None) if normalized_ts.tzinfo else normalized_ts
    ts_str = normalized_ts.strftime("%Y-%m-%dT%H:%M:%S.%f")
    parts = "|".join(
        [
            event_id,
            event_type,
            resource_type or "",
            resource_id or "",
            outcome or "",
            severity,
            ts_str,
            prev_hash,
            str(sequence_number),
        ]
    )
    return hashlib.sha256(parts.encode("utf-8")).hexdigest()
_RECORD_HASH_V2_TIMESTAMP = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)?"
)
_LOWER_SHA256 = re.compile(r"[0-9a-f]{64}")


def _chain_format_version(entry: Mapping[str, Any]) -> Any:
    """The record-hash version an entry states. An entry that states none is v1."""
    version = entry.get("chain_format_version")
    return "v1" if version is None else version


def _record_hash_v2_timestamp(value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if _RECORD_HASH_V2_TIMESTAMP.fullmatch(text) is None:
        raise ValueError(f"unreadable event time {value!r}")
    parsed = _parse_record_hash_timestamp(text)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _chain_format_marker(payload: Any) -> Any:
    """What an event's payload says about its own record-hash version, or None."""
    parent = payload.get("system_revision") if isinstance(payload, Mapping) else None
    return parent.get("chain_format") if isinstance(parent, Mapping) else None


def _compute_record_hash_v2(entry: Mapping[str, Any]) -> str:
    """Recompute the v2 record hash, which covers an event's full contents.

    The hash covers the selectors, the chain scope and two digests: one of the
    payload, one of the other recorded columns. When the entry discloses the
    whole payload, the payload must have the digest and must name this version,
    project and Permit. Raises ``ValueError`` when the entry contradicts itself.
    """
    for name in ("payload_digest", "metadata_digest"):
        value = entry.get(name)
        if not isinstance(value, str) or _LOWER_SHA256.fullmatch(value) is None:
            raise ValueError(f"{name} is missing or is not a SHA-256 digest")
    complete = entry.get("payload_complete")
    if not isinstance(complete, bool):
        raise ValueError("payload_complete is missing or is not true or false")
    occurred_at = _record_hash_v2_timestamp(entry.get("created_at") or entry.get("occurred_at"))
    if (
        entry.get("occurred_at") is not None
        and _record_hash_v2_timestamp(entry["occurred_at"]) != occurred_at
    ):
        raise ValueError("created_at and occurred_at differ")
    if complete:
        payload = entry.get("payload_json")
        if payload is None:
            payload = entry.get("payload")
        elif entry.get("payload") not in (None, payload):
            raise ValueError("payload and payload_json differ")
        digest = hashlib.sha256(_bundle_canonical_json_bytes(payload)).hexdigest()
        if digest != entry["payload_digest"]:
            raise ValueError("the payload does not match payload_digest")
        marker = _chain_format_marker(payload)
        if not isinstance(marker, Mapping) or marker.get("version") != _RECORD_HASH_V2:
            raise ValueError("the payload does not name record hash version v2")
        for name in ("project_id", "permit_id"):
            if entry.get(name) is not None and entry[name] != marker.get(name):
                raise ValueError(f"{name} differs from the one recorded in the payload")
    material = {
        "chain_format_version": _RECORD_HASH_V2,
        "chain_scope": _required_str(entry, "chain_scope"),
        "event_id": _required_str(entry, "event_id"),
        "event_type": _required_str(entry, "event_type"),
        "resource_type": _optional_str(entry, "resource_type"),
        "resource_id": _optional_str(entry, "resource_id"),
        "outcome": _optional_str(entry, "outcome"),
        "severity": _required_str(entry, "severity"),
        "occurred_at": occurred_at,
        "prev_hash": _required_str(entry, "prev_hash"),
        "sequence_number": _required_int(entry, "sequence_number"),
        "payload_digest": entry["payload_digest"],
        "metadata_digest": entry["metadata_digest"],
    }
    return hashlib.sha256(_bundle_canonical_json_bytes(material)).hexdigest()


def _early_record_hash_v2_problem(entry: Mapping[str, Any]) -> str | None:
    """Why a v2 entry with a verified hash has the shape v2 had before its release.

    A released v2 event covers a random value and names its organization. Only a
    whole payload can be judged: a part of one, or an erased one, shows neither.
    """
    if entry.get("payload_complete") is not True:
        return None
    payload = entry.get("payload_json")
    marker = _chain_format_marker(entry.get("payload") if payload is None else payload)
    nonce = marker.get("nonce")
    if not isinstance(nonce, str) or _LOWER_SHA256.fullmatch(nonce) is None:
        missing = "nonce"
    elif "org_id" not in marker or not isinstance(marker["org_id"], (str, type(None))):
        missing = "org_id"
    else:
        return None
    return (
        "this event has an early form of record hash v2, which Keel never released: "
        f"its payload has no valid {missing} in system_revision.chain_format"
    )


def _refuse_restated_v1(entry: Mapping[str, Any]) -> None:
    """An entry given as v1 must not carry a payload that names another version."""
    for name in ("payload_json", "payload"):
        marker = _chain_format_marker(entry.get(name))
        if marker is not None and (
            not isinstance(marker, Mapping) or marker.get("version") != "v1"
        ):
            raise ValueError("the entry is given as v1 but its payload names another version")


def _compute_record_hash(
    *,
    event_id: str,
    event_type: str,
    resource_type: str | None,
    resource_id: str | None,
    outcome: str | None,
    severity: str,
    occurred_at: Any,
    prev_hash: str,
    sequence_number: int,
) -> str:
    return _compute_record_hash_v1(
        event_id=event_id,
        event_type=event_type,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        severity=severity,
        created_at=occurred_at,
        prev_hash=prev_hash,
        sequence_number=sequence_number,
    )


def _event_payload(event: dict[str, Any]) -> dict[str, Any]:
    payload = event.get("payload_json")
    if payload is None:
        payload = event.get("payload")
    return payload if isinstance(payload, dict) else {}


def _string_or_none(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def _governance_event_integrity_material(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": event.get("event_id"),
        "project_id": _string_or_none(event.get("project_id")),
        "project_name": event.get("project_name"),
        "request_id": event.get("request_id"),
        "permit_id": _string_or_none(event.get("permit_id")),
        "category": event.get("category"),
        "event_type": event.get("event_type"),
        "severity": event.get("severity"),
        "payload_json": _event_payload(event),
        "source_stage": event.get("source_stage"),
        "lineage_type": event.get("lineage_type"),
        "provider": event.get("provider"),
        "model": event.get("model"),
        "operation": event.get("operation"),
        "decision": event.get("decision"),
        "surface": event.get("surface"),
        "trace_id": event.get("trace_id"),
        "span_id": event.get("span_id"),
        "occurred_at": event.get("occurred_at"),
        "schema_version": event.get("schema_version"),
        "actor_id": event.get("actor_id"),
        "actor_type": event.get("actor_type"),
        "outcome": event.get("outcome"),
        "resource_type": event.get("resource_type"),
        "resource_id": event.get("resource_id"),
    }


def _compute_governance_event_integrity_hash(event: dict[str, Any]) -> str:
    return hashlib.sha256(
        _canonical_json_bytes(_governance_event_integrity_material(event))
    ).hexdigest()


def _governance_event_integrity_material_v2(event: dict[str, Any]) -> dict[str, Any]:
    material = _governance_event_integrity_material(event)
    return {**material, **{name: event.get(name) for name in _INTEGRITY_DIGEST_V2_FIELDS}}


def _compute_governance_event_integrity_hash_v2(event: dict[str, Any]) -> str:
    return hashlib.sha256(
        _canonical_json_bytes(_governance_event_integrity_material_v2(event))
    ).hexdigest()


_EVENT_INTEGRITY_HASHERS: dict[str, Callable[[dict[str, Any]], str]] = {
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID: _compute_governance_event_integrity_hash,
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID: _compute_governance_event_integrity_hash_v2,
}


def _unstated_integrity_fields(event: dict[str, Any]) -> list[str]:
    """Hashed fields this record leaves out. One stated as null is not left out."""
    return [
        name
        for name in _governance_event_integrity_material_v2({})
        if name not in event and not (name == "payload_json" and "payload" in event)
    ]


def _judge_event_integrity_hash(
    event: dict[str, Any], stated: str, hashers: Mapping[str, Callable[[dict[str, Any]], str]]
) -> tuple[str, str | None, str | None]:
    """Compare a stored event hash with the recipes to check: status, detail, recipe."""
    for recipe in reversed(_EVENT_INTEGRITY_HASHERS):
        if recipe in hashers and hashers[recipe](event) == stated:
            return "supported", None, recipe
    for recipe, hasher in _EVENT_INTEGRITY_HASHERS.items():
        if recipe not in hashers and hasher(event) == stated:
            # The event is what Keel recorded. The evidence names the wrong recipe.
            return "insufficient_evidence", "payload_integrity_recipe_mismatch", recipe
    unstated = _unstated_integrity_fields(event)
    if unstated and GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID in hashers:
        return "insufficient_evidence", f"payload_integrity_fields:{','.join(unstated)}", None
    return "disproved", "payload_integrity_mismatch", None


def _compute_integrity_batch_hash(covered_events: list[dict[str, str]]) -> str:
    return hashlib.sha256(_canonical_json_bytes(covered_events)).hexdigest()


class AmbiguousChainHeadsError(ValueError):
    """Chain heads whose signed text can be read as other heads."""


_CHAIN_SCOPE_RE = re.compile(r'[^\x00-\x20\x7f",{\[][^\x00-\x20\x7f",]{0,255}')
_CHAIN_HEAD_HASH_RE = re.compile(r"(?:sha256:)?[0-9a-f]{64}")


def _composite_hash(chain_heads: dict[str, dict[str, Any]]) -> str:
    """Hash the heads as ``scope:sequence:record_hash`` lines.

    The signed text has no escaping, so a line break inside a name or a hash,
    or a further colon inside a hash, lets one text stand for different heads:
    a scope could be folded into its neighbour and vanish under a valid
    signature. Text that Keel signed as something else, such as a row of an
    export, could be cut into a scope, number and hash the same way. Heads that
    do not have the form of chain heads are refused. Keel never writes them.
    """

    parts: list[str] = []
    for scope_key in sorted(chain_heads.keys()):
        head = chain_heads[scope_key]
        sequence, record_hash = head["sequence_number"], head["last_record_hash"]
        if (
            not _CHAIN_SCOPE_RE.fullmatch(scope_key)
            or type(sequence) is not int
            or sequence < 0
            or not isinstance(record_hash, str)
            or not _CHAIN_HEAD_HASH_RE.fullmatch(record_hash)
        ):
            raise AmbiguousChainHeadsError(
                f"chain_heads[{scope_key!r}] has a form that can be read as other chain heads "
                "or as another signed text"
            )
        parts.append(f"{scope_key}:{sequence}:{record_hash}")
    combined = "\n".join(parts)
    return f"sha256:{hashlib.sha256(combined.encode('utf-8')).hexdigest()}"
