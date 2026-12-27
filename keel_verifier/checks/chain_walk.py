"""Walking a hash chain of events."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping
from typing import Any

from keel_verifier.signed_details import EXPORT_ENVELOPE_VERSION, WHOLE_MANIFEST_ENVELOPE_VERSION
from keel_verifier.semantics import SemanticsDispatch
from keel_verifier.checks.constants import (
    WALK_UNKNOWN_CHAIN_FORMAT,
    WALK_CHECKPOINT_INVALID,
    WALK_END_NOT_CONFIRMED,
    WALK_LIMIT_PAYLOADS,
    WALK_LIMIT_END,
    _RECORD_HASH_V2,
)
from keel_verifier.checks.documents import (
    _walk_fail,
    _entry_id,
    _required_str,
    _optional_str,
    _required_int,
    _optional_sequence_number,
    _load_export_json_document,
    _entry_payload,
    _first_present,
)
from keel_verifier.checks.record_hash import (
    _parse_record_hash_timestamp,
    _compute_record_hash_v1,
    _chain_format_version,
    _compute_record_hash_v2,
    _early_record_hash_v2_problem,
    _refuse_restated_v1,
)
from keel_verifier.checks.key_trust import _key_manifest_source_for_args
from keel_verifier.checks.allowlist import _legacy_dispatch
from keel_verifier.checks.tsa import _load_checkpoint_body_for_tsa_trust
from keel_verifier.checks.scope import _scope_export_declaration_present, _normalize_scope_record
from keel_verifier.checks.checkpoint import verify_checkpoint


WALK_RECORD_HASH_MISMATCH = "WALK_RECORD_HASH_MISMATCH"
WALK_PREV_HASH_DISCONTINUITY = "WALK_PREV_HASH_DISCONTINUITY"
WALK_SEQUENCE_INVERSION = "WALK_SEQUENCE_INVERSION"
WALK_CHECKPOINT_MISMATCH = "WALK_CHECKPOINT_MISMATCH"


# Keel signs exports, checkpoints, key lists and export envelopes the same way:
# a bare "sha256:<hex>" string that does not say which one it is, today with
# one key. Until the signed message carries a type, each reader refuses bytes
# that have the form of another signed document.
_CHECKPOINT_PREIMAGE_LINE_RE = re.compile(rb"[^\n]+:\d+:(sha256:)?[0-9a-f]{64}")
_SINGLE_FILE_PROFILES = (
    "keel.permit_exact/",
    "keel.permit_co_signature/",
    "keel.mcp_review_journey/",
)


def _export_signed_as_other_type(export_data: bytes) -> str | None:
    """Name the other signed document these export bytes are, or None."""

    lines = export_data.rstrip(b"\n").split(b"\n")
    if all(_CHECKPOINT_PREIMAGE_LINE_RE.fullmatch(line) for line in lines):
        return "an integrity checkpoint"
    if not export_data.lstrip().startswith(b"{"):
        return None
    try:
        document = json.loads(export_data.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    if document.get("manifest_version") == "keel.public_key_manifest.v1":
        return "a public key list"
    if document.get("version") in (EXPORT_ENVELOPE_VERSION, WHOLE_MANIFEST_ENVELOPE_VERSION):
        return "an export envelope"
    profile = document.get("profile")
    if isinstance(profile, str) and profile.startswith(_SINGLE_FILE_PROFILES):
        return f"the body of a single-file {profile} bundle"
    return None


def _walk_structure_fail(message: str) -> int:
    print(f"FAILED: {message}", file=sys.stderr)
    return 1


def _scope_label(chain_scope: Any) -> str:
    return "<none>" if chain_scope is None else str(chain_scope)


def _sequence_sort_key(entry: dict[str, Any]) -> tuple[bool, int]:
    sequence_number = _optional_sequence_number(entry)
    return (
        sequence_number is None,
        sequence_number if sequence_number is not None else 0,
    )


def _walk_array_order_fail(
    chain_scope: Any,
    entries: list[dict[str, Any]],
) -> int | None:
    for index in range(1, len(entries)):
        previous = entries[index - 1]
        current = entries[index]
        try:
            previous_sequence = _optional_sequence_number(previous)
            current_sequence = _optional_sequence_number(current)
        except (TypeError, ValueError) as exc:
            return _walk_fail(
                WALK_SEQUENCE_INVERSION,
                f"event_id={_entry_id(current)} {exc}",
            )
        if previous_sequence is None or current_sequence is None:
            continue
        if current_sequence < previous_sequence:
            return _walk_fail(
                WALK_SEQUENCE_INVERSION,
                (
                    f"chain_scope={_scope_label(chain_scope)} "
                    f"prev_event_id={_entry_id(previous)} "
                    f"prev_sequence_number={previous_sequence} "
                    f"event_id={_entry_id(current)} "
                    f"sequence_number={current_sequence}"
                ),
            )
    return None


def _walk_duplicate_sequence_fail(
    chain_scope: Any,
    entries: list[dict[str, Any]],
) -> int | None:
    seen: dict[int, dict[str, Any]] = {}
    for entry in entries:
        try:
            sequence_number = _optional_sequence_number(entry)
        except (TypeError, ValueError) as exc:
            return _walk_fail(
                WALK_SEQUENCE_INVERSION,
                f"event_id={_entry_id(entry)} {exc}",
            )
        if sequence_number is None:
            continue
        if sequence_number in seen:
            return _walk_fail(
                WALK_SEQUENCE_INVERSION,
                (
                    f"chain_scope={_scope_label(chain_scope)} "
                    f"event_id={_entry_id(entry)} "
                    f"previous_event_id={_entry_id(seen[sequence_number])} "
                    f"duplicate_sequence_number={sequence_number}"
                ),
            )
        seen[sequence_number] = entry
    return None


def _load_audit_export_bundle_for_optional_check(
    export_data: bytes,
    *,
    label: str,
) -> tuple[dict[str, Any] | None, int | None]:
    try:
        bundle = _load_export_json_document(export_data)
    except Exception as exc:
        return None, _walk_structure_fail(f"export is not JSON: {exc}")

    if not isinstance(bundle, dict):
        return None, _walk_structure_fail("bundle must be a JSON object")
    if bundle.get("bundle_type") != "audit_export_bundle":
        return None, _walk_structure_fail(
            "bundle_type must be 'audit_export_bundle'",
        )

    schema_version = bundle.get("schema_version")
    if schema_version not in {1, 2}:
        return None, _walk_structure_fail(
            "schema_version must be 1 or 2",
        )
    if schema_version == 1:
        print(
            f"{label}: bundle has no chain entries (schema_version=1, "
            "request with ?include_chain_entries=true to enable verification)"
        )
        return None, 0
    if bundle.get("include_chain_entries") is not True:
        return None, _walk_structure_fail(
            "schema_version=2 requires include_chain_entries=true",
        )
    return bundle, None


def _record_permit_id(record: dict[str, Any]) -> str | None:
    permit = record.get("permit")
    if not isinstance(permit, dict):
        return None
    permit_id = permit.get("id")
    return permit_id if isinstance(permit_id, str) and permit_id else None


def _record_permit_binding_request_hash(record: dict[str, Any]) -> str | None:
    permit = record.get("permit")
    if not isinstance(permit, dict):
        return None
    value = permit.get("binding_request_hash")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _entry_inline_permit_id(entry: dict[str, Any]) -> str | None:
    value = entry.get("permit_id")
    if isinstance(value, str) and value:
        return value
    payload = _entry_payload(entry)
    value = payload.get("permit_id")
    if isinstance(value, str) and value:
        return value
    if entry.get("resource_type") == "permit":
        value = entry.get("resource_id")
        if isinstance(value, str) and value:
            return value
    return None


def _flatten_chain_entries(
    bundle: dict[str, Any],
) -> tuple[list[dict[str, Any]] | None, int | None]:
    records = bundle.get("records")
    if not isinstance(records, list):
        return None, _walk_structure_fail("records must be a list")

    record_binding_by_permit: dict[str, str] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        record_permit_id = _record_permit_id(record)
        record_binding_request_hash = _record_permit_binding_request_hash(record)
        if record_permit_id is not None and record_binding_request_hash is not None:
            record_binding_by_permit[record_permit_id] = record_binding_request_hash

    bundle_chain_entries = bundle.get("chain_entries")
    if bundle_chain_entries is not None:
        if not isinstance(bundle_chain_entries, list):
            return None, _walk_structure_fail("chain_entries must be a list")
        flattened: list[dict[str, Any]] = []
        for entry_index, entry in enumerate(bundle_chain_entries):
            if not isinstance(entry, dict):
                return None, _walk_structure_fail(
                    f"chain_entries[{entry_index}] must be an object",
                )
            permit_id = _entry_inline_permit_id(entry)
            flattened.append(
                {
                    "entry": entry,
                    "record_index": None,
                    "entry_index": entry_index,
                    "record_permit_id": permit_id,
                    "record_binding_request_hash": record_binding_by_permit.get(
                        permit_id or "",
                    ),
                }
            )
        return flattened, None

    flattened: list[dict[str, Any]] = []
    for record_index, record in enumerate(records):
        if not isinstance(record, dict):
            return None, _walk_structure_fail(
                f"records[{record_index}] must be an object",
            )
        record_permit_id = _record_permit_id(record)
        record_binding_request_hash = _record_permit_binding_request_hash(record)
        chain_entries = record.get("chain_entries")
        if chain_entries is None:
            return None, _walk_structure_fail(
                f"records[{record_index}].chain_entries missing",
            )
        if not isinstance(chain_entries, list):
            return None, _walk_structure_fail(
                f"records[{record_index}].chain_entries must be a list",
            )
        for entry_index, entry in enumerate(chain_entries):
            if not isinstance(entry, dict):
                return None, _walk_structure_fail(
                    f"records[{record_index}].chain_entries[{entry_index}] must be an object",
                )
            flattened.append(
                {
                    "entry": entry,
                    "record_index": record_index,
                    "entry_index": entry_index,
                    "record_permit_id": record_permit_id,
                    "record_binding_request_hash": record_binding_request_hash,
                }
            )
    return flattened, None


# Fields the v1 record hash covers that a proof-bridge record carries as
# selector metadata rather than at the top level. The hash covers no payload
# content, so these four plus the top-level identity, sequence, timestamp and
# hash fields are the complete preimage.
_PROOF_BRIDGE_SELECTOR_HASH_FIELDS = ("resource_type", "resource_id", "outcome", "severity")


def _proof_bridge_walk_entry(
    record: dict[str, Any],
    *,
    derived_chain_scope: str | None,
) -> dict[str, Any]:
    """Turn one scope-faithfulness proof-bridge record into a walkable entry.

    A bridge record stands in for an event the export's filter left out. It
    carries that event's chain-hash preimage as selector metadata only: event
    identity, sequence, timestamp and hashes at the top level, and
    ``resource_type``, ``resource_id``, ``outcome`` and ``severity`` in the
    selector-only ``payload_json``. The fields are copied verbatim and the walk
    recomputes the record hash from them, so a bridge whose metadata was
    altered, or whose hash was invented to connect two records, fails exactly
    as a tampered record would. Links alone (sequence and hashes) would prove
    nothing: without the preimage, any made-up run of hashes connects.
    """

    normalized = _normalize_scope_record(record)
    source = record.get("chain_entry_ref")
    if not isinstance(source, dict):
        source = record
    payload = normalized.get("payload_json") if isinstance(normalized, dict) else None
    if not isinstance(payload, dict):
        payload = {}
    entry: dict[str, Any] = {
        "event_id": normalized.get("event_id"),
        "event_type": normalized.get("event_type"),
        "chain_scope": normalized.get("chain_scope") or derived_chain_scope,
        "sequence_number": normalized.get("sequence_number"),
        "record_hash": normalized.get("record_hash"),
        "prev_hash": normalized.get("prev_hash"),
        "created_at": normalized.get("created_at"),
        "chain_format_version": _chain_format_version(normalized),
        "payload_json": payload,
    }
    for field in ("payload_digest", "metadata_digest", "payload_complete"):
        value = _first_present(record, field)
        if value is None:
            value = _first_present(source, field)
        if value is not None:
            entry[field] = value
    for field in _PROOF_BRIDGE_SELECTOR_HASH_FIELDS:
        if field in record:
            entry[field] = record[field]
        elif field in source:
            entry[field] = source[field]
        else:
            entry[field] = payload.get(field)
    return entry


def _walk_entry_identity(entry: dict[str, Any]) -> tuple[Any, ...] | None:
    """Everything a record hash commits to, plus the stated hashes.

    Two entries with the same identity are the same chain entry supplied
    twice, so keeping one loses nothing: the kept copy's hash is still
    recomputed. Anything short of full equality is left for the walk's
    duplicate-sequence check to refuse.
    """

    try:
        created_at = _parse_record_hash_timestamp(entry.get("created_at"))
    except (TypeError, ValueError):
        return None
    if created_at.tzinfo is not None:
        created_at = created_at.replace(tzinfo=None)
    sequence_number = entry.get("sequence_number")
    if isinstance(sequence_number, bool) or not isinstance(sequence_number, int):
        return None
    return (
        entry.get("chain_scope"),
        sequence_number,
        entry.get("event_id"),
        entry.get("event_type"),
        entry.get("resource_type") or "",
        entry.get("resource_id") or "",
        entry.get("outcome") or "",
        entry.get("severity"),
        created_at.strftime("%Y-%m-%dT%H:%M:%S.%f"),
        entry.get("prev_hash"),
        entry.get("record_hash"),
        str(_chain_format_version(entry)),
        str(entry.get("payload_digest")),
        str(entry.get("metadata_digest")),
    )


def _governance_events_proof_bridge_arrays(
    bundle: dict[str, Any],
    *,
    derived_chain_scope: str | None,
) -> tuple[list[list[dict[str, Any]]], int | None]:
    """Return the export's own proof-bridge records, one array per segment.

    They are read only from the signed payload's ``scope_faithfulness``
    block, whose released semantics define ``proof_bridge_records`` as
    out-of-scope records "supplied only to satisfy continuity". An export
    without that block contributes nothing, which leaves the walk exactly as
    it was. A block that is present but whose bridge list is not a list of
    objects fails closed rather than being skipped.
    """

    block = bundle.get("scope_faithfulness")
    if not isinstance(block, dict):
        return [], None
    segments = block.get("segments")
    if not isinstance(segments, list):
        return [], None
    arrays: list[list[dict[str, Any]]] = []
    for segment_index, segment in enumerate(segments):
        if not isinstance(segment, dict):
            continue
        evidence = segment.get("chain_evidence")
        if not isinstance(evidence, dict) or "proof_bridge_records" not in evidence:
            continue
        bridges = evidence.get("proof_bridge_records")
        label = f"scope_faithfulness.segments[{segment_index}].chain_evidence.proof_bridge_records"
        if not isinstance(bridges, list):
            return [], _walk_structure_fail(f"{label} must be a list")
        converted: list[dict[str, Any]] = []
        for bridge_index, bridge in enumerate(bridges):
            if not isinstance(bridge, dict):
                return [], _walk_structure_fail(f"{label}[{bridge_index}] must be an object")
            converted.append(
                _proof_bridge_walk_entry(bridge, derived_chain_scope=derived_chain_scope)
            )
        arrays.append(converted)
    return arrays, None


def _derived_chain_scope(export: Mapping[str, Any]) -> str | None:
    """The chain a project's events are on, for records that do not state it."""
    project_id = export.get("project_id")
    return f"project:{project_id}" if isinstance(project_id, str) and project_id else None


def _governance_record_as_chain_entry(
    record: dict[str, Any], *, derived_chain_scope: str | None
) -> dict[str, Any]:
    """Read an exported event record as the chain entry its record hash covers.

    ``created_at`` in a record is when the row was written. The hash covers
    ``occurred_at``. A chain scope the record states itself is kept, so a wrong
    one still fails.
    """
    entry = dict(record)
    entry["chain_format_version"] = _chain_format_version(record)
    entry["created_at"] = record.get("occurred_at") or record.get("created_at")
    if "payload_json" not in entry and isinstance(record.get("payload"), dict):
        entry["payload_json"] = record["payload"]
    if not entry.get("chain_scope") and derived_chain_scope is not None:
        entry["chain_scope"] = derived_chain_scope
    return entry


def _governance_events_export_as_walk_bundle(
    bundle: dict[str, Any],
) -> tuple[dict[str, Any] | None, int | None, int]:
    """Convert a governance-events export into walkable chain-entry arrays.

    The records are the disclosed events. A filtered export's records are not
    contiguous, so on their own they cannot show that the chain runs unbroken
    from one to the next. The export's proof-bridge records supply the
    omitted events' chain-hash preimages (selector metadata only), and are
    walked alongside the records: every hash is recomputed and every link
    checked across the union. Bridges are never counted as disclosed records.

    The third return value is the number of bridge entries added to the walk.
    """

    records = bundle.get("records")
    if not isinstance(records, list):
        return None, _walk_structure_fail("records must be a list"), 0

    chain_entries: list[dict[str, Any]] = []
    derived_chain_scope = _derived_chain_scope(bundle)
    for record_index, record in enumerate(records):
        if not isinstance(record, dict):
            return None, _walk_structure_fail(
                f"records[{record_index}] must be an object",
            ), 0
        chain_entries.append(
            _governance_record_as_chain_entry(record, derived_chain_scope=derived_chain_scope)
        )

    bridge_arrays, bridge_failure = _governance_events_proof_bridge_arrays(
        bundle,
        derived_chain_scope=derived_chain_scope,
    )
    if bridge_failure is not None:
        return None, bridge_failure, 0

    # A bridge that is byte-for-byte the same chain entry as a record (or as a
    # bridge in another segment) is dropped rather than walked twice. A bridge
    # that shares a sequence number with a record but differs in any hashed
    # field is kept, and the walk refuses the duplicate.
    seen_identities: set[tuple[Any, ...]] = set()
    for entry in chain_entries:
        identity = _walk_entry_identity(entry)
        if identity is not None:
            seen_identities.add(identity)
    walk_arrays: list[list[dict[str, Any]]] = [chain_entries]
    bridge_count = 0
    for bridges in bridge_arrays:
        kept: list[dict[str, Any]] = []
        for bridge in bridges:
            identity = _walk_entry_identity(bridge)
            if identity is not None and identity in seen_identities:
                continue
            if identity is not None:
                seen_identities.add(identity)
            kept.append(bridge)
        if kept:
            walk_arrays.append(kept)
            bridge_count += len(kept)

    if bridge_count == 0:
        return {
            "bundle_type": "audit_export_bundle",
            "schema_version": 2,
            "include_chain_entries": True,
            "chain_entries": chain_entries,
            "records": [],
        }, None, 0

    # Each source array keeps its own array-order check; the walk then sorts
    # the union per chain scope.
    return {
        "bundle_type": "audit_export_bundle",
        "schema_version": 2,
        "include_chain_entries": True,
        "records": [{"chain_entries": array} for array in walk_arrays],
    }, None, bridge_count


def _bare_hash(value: Any) -> str:
    return str(value).removeprefix("sha256:")


def _walked_end_against_checkpoint(
    chain_scope: Any,
    entries: list[dict[str, Any]],
    heads: Mapping[str, Any],
) -> tuple[str | None, str]:
    """Compare one walked scope with the scope's head in a verified checkpoint.

    ``entries`` are in sequence order. Returns a reason code, or None when the
    export holds the very event the checkpoint names as the last one.
    """
    scope = _scope_label(chain_scope)
    head = heads.get(scope)
    if not isinstance(head, Mapping):
        return WALK_END_NOT_CONFIRMED, f"the checkpoint has no chain head for chain_scope={scope}"
    sequence, record_hash = head.get("sequence_number"), head.get("last_record_hash")
    first, last = entries[0]["sequence_number"], entries[-1]["sequence_number"]
    entry = next((e for e in entries if e["sequence_number"] == sequence), None)
    if entry is not None:
        if _bare_hash(entry["record_hash"]) == _bare_hash(record_hash):
            later = f"; events {sequence + 1} to {last} are newer than it" if last > sequence else ""
            return None, (
                f"chain_scope={scope} end confirmed by the checkpoint through "
                f"sequence_number={sequence}{later}"
            )
        return WALK_CHECKPOINT_MISMATCH, (
            f"chain_scope={scope} sequence_number={sequence} has another record_hash in the "
            "checkpoint than in this export"
        )
    if isinstance(sequence, int) and sequence > last:
        return WALK_END_NOT_CONFIRMED, (
            f"chain_scope={scope} ends at sequence_number={last} in this export, but had reached "
            f"{sequence} at the checkpoint: later events are not in this export"
        )
    return WALK_END_NOT_CONFIRMED, (
        f"chain_scope={scope} covers sequence_number {first} to {last} in this export, without "
        f"the checkpoint's event {sequence}"
    )


def _walk_checkpoint_heads(args: argparse.Namespace) -> tuple[Mapping[str, Any] | None, str | None]:
    """The chain heads of the checkpoint given with ``--checkpoint``, once it verifies."""
    path = getattr(args, "checkpoint", None)
    if not path:
        return None, None
    result = verify_checkpoint(
        path,
        expected_public_key=getattr(args, "expected_public_key", None),
        key_manifest=_key_manifest_source_for_args(args),
        self_attested=bool(getattr(args, "self_attested", False)),
    )
    if not result.ok:
        return None, f"the checkpoint does not verify: {result.error}"
    body = _load_checkpoint_body_for_tsa_trust(path)
    heads = body.get("chain_heads") if body is not None else None
    if not isinstance(heads, dict):
        return None, "the checkpoint has no chain_heads"
    return heads, None


def _walk_requested_events(
    export_data: bytes,
    args: argparse.Namespace,
    semantics_dispatch: SemanticsDispatch | None = None,
) -> int:
    """Walk the export's events, against the ``--checkpoint`` file if there is one."""
    heads, error = _walk_checkpoint_heads(args)
    if error is not None:
        return _walk_fail(WALK_CHECKPOINT_INVALID, error)
    return _walk_export_events(export_data, semantics_dispatch, checkpoint_heads=heads)


def _walk_export_events(
    export_data: bytes,
    semantics_dispatch: SemanticsDispatch | None = None,
    checkpoint_heads: Mapping[str, Any] | None = None,
) -> int:
    if semantics_dispatch is None:
        semantics_dispatch = _legacy_dispatch()
    # The version is a property of each entry, so both are read whichever the pack pins.
    record_hashers = {"v1": _compute_record_hash_v1, **semantics_dispatch.record_hashers}
    readable_versions = {*record_hashers, _RECORD_HASH_V2}
    try:
        bundle = _load_export_json_document(export_data)
    except Exception as exc:
        return _walk_structure_fail(f"export is not JSON: {exc}")

    if not isinstance(bundle, dict):
        return _walk_structure_fail("bundle must be a JSON object")
    proof_bridge_entries = 0
    declares_scope = _scope_export_declaration_present(export_data)
    if bundle.get("schema") == "keel.governance_events/v1":
        bundle, conversion_result, proof_bridge_entries = (
            _governance_events_export_as_walk_bundle(bundle)
        )
        if conversion_result is not None:
            return conversion_result
        if bundle is None:
            return _walk_structure_fail("could not load governance events export")
    elif bundle.get("bundle_type") != "audit_export_bundle":
        return _walk_structure_fail(
            "bundle_type must be 'audit_export_bundle'",
        )

    schema_version = bundle.get("schema_version")
    if schema_version not in {1, 2}:
        return _walk_structure_fail(
            "schema_version must be 1 or 2",
        )
    if schema_version == 1:
        print(
            "WALK-EVENTS: bundle has no chain entries (schema_version=1, "
            "request with ?include_chain_entries=true to enable walk)"
        )
        return 0
    if bundle.get("include_chain_entries") is not True:
        return _walk_structure_fail(
            "schema_version=2 requires include_chain_entries=true",
        )

    by_scope: dict[Any, list[dict[str, Any]]] = {}
    entries_walked = 0

    bundle_chain_entries = bundle.get("chain_entries")
    if bundle_chain_entries is not None:
        if not isinstance(bundle_chain_entries, list):
            return _walk_structure_fail("chain_entries must be a list")
        bundle_entries_by_scope: dict[Any, list[dict[str, Any]]] = {}
        for entry_index, entry in enumerate(bundle_chain_entries):
            if not isinstance(entry, dict):
                return _walk_structure_fail(
                    f"chain_entries[{entry_index}] must be an object",
                )
            version = _chain_format_version(entry)
            if not isinstance(version, str) or version not in readable_versions:
                return _walk_fail(
                    WALK_UNKNOWN_CHAIN_FORMAT,
                    (f"event_id={_entry_id(entry)} chain_format_version={version!r}"),
                )
            try:
                _optional_sequence_number(entry)
            except (TypeError, ValueError) as exc:
                return _walk_fail(
                    WALK_SEQUENCE_INVERSION,
                    f"event_id={_entry_id(entry)} {exc}",
                )
            chain_scope = entry.get("chain_scope")
            by_scope.setdefault(chain_scope, []).append(entry)
            bundle_entries_by_scope.setdefault(chain_scope, []).append(entry)
            entries_walked += 1
        for chain_scope, scope_entries in bundle_entries_by_scope.items():
            sequence_failure = _walk_array_order_fail(chain_scope, scope_entries)
            if sequence_failure is not None:
                return sequence_failure
    else:
        records = bundle.get("records")
        if not isinstance(records, list):
            return _walk_structure_fail("records must be a list")

        for record_index, record in enumerate(records):
            if not isinstance(record, dict):
                return _walk_structure_fail(
                    f"records[{record_index}] must be an object",
                )
            chain_entries = record.get("chain_entries")
            if chain_entries is None:
                return _walk_structure_fail(
                    f"records[{record_index}].chain_entries missing",
                )
            if not isinstance(chain_entries, list):
                return _walk_structure_fail(
                    f"records[{record_index}].chain_entries must be a list",
                )
            record_entries_by_scope: dict[Any, list[dict[str, Any]]] = {}
            for entry_index, entry in enumerate(chain_entries):
                if not isinstance(entry, dict):
                    return _walk_structure_fail(
                        f"records[{record_index}].chain_entries[{entry_index}] must be an object",
                    )
                version = _chain_format_version(entry)
                if not isinstance(version, str) or version not in readable_versions:
                    return _walk_fail(
                        WALK_UNKNOWN_CHAIN_FORMAT,
                        (f"event_id={_entry_id(entry)} chain_format_version={version!r}"),
                    )
                try:
                    _optional_sequence_number(entry)
                except (TypeError, ValueError) as exc:
                    return _walk_fail(
                        WALK_SEQUENCE_INVERSION,
                        f"event_id={_entry_id(entry)} {exc}",
                    )
                chain_scope = entry.get("chain_scope")
                by_scope.setdefault(chain_scope, []).append(entry)
                record_entries_by_scope.setdefault(chain_scope, []).append(entry)
                entries_walked += 1
            for chain_scope, scope_entries in record_entries_by_scope.items():
                sequence_failure = _walk_array_order_fail(chain_scope, scope_entries)
                if sequence_failure is not None:
                    return sequence_failure

    record_hash_checks = 0
    contents_checked = 0
    contents_not_checked = 0
    prev_hash_checks = 0
    sequence_checks = 0
    for chain_scope, entries in sorted(
        by_scope.items(),
        key=lambda item: _scope_label(item[0]),
    ):
        sequence_failure = _walk_duplicate_sequence_fail(chain_scope, entries)
        if sequence_failure is not None:
            return sequence_failure
        entries.sort(key=_sequence_sort_key)
        first = entries[0]
        print(
            "WALK-EVENTS: "
            f"chain_scope={_scope_label(chain_scope)} "
            f"first sequence_number={first['sequence_number']}, "
            "prev_hash unverifiable from this bundle "
            "(continuity prior to window requires server-side "
            "verify_chain_integrity)"
        )

        previous: dict[str, Any] | None = None
        for entry in entries:
            event_id = _entry_id(entry)
            try:
                sequence_number = _required_int(entry, "sequence_number")
                record_hash = _required_str(entry, "record_hash")
                prev_hash = _required_str(entry, "prev_hash")
                version = _chain_format_version(entry)
                if version == _RECORD_HASH_V2:
                    expected_hash = _compute_record_hash_v2(entry)
                    if entry["payload_complete"]:
                        contents_checked += 1
                    else:
                        contents_not_checked += 1
                else:
                    _refuse_restated_v1(entry)
                    expected_hash = record_hashers[version](
                        event_id=_required_str(entry, "event_id"),
                        event_type=_required_str(entry, "event_type"),
                        resource_type=_optional_str(entry, "resource_type"),
                        resource_id=_optional_str(entry, "resource_id"),
                        outcome=_optional_str(entry, "outcome"),
                        severity=_required_str(entry, "severity"),
                        created_at=entry.get("created_at"),
                        prev_hash=prev_hash,
                        sequence_number=sequence_number,
                    )
            except (TypeError, ValueError, RecursionError) as exc:
                return _walk_fail(
                    WALK_RECORD_HASH_MISMATCH,
                    f"event_id={event_id} could not recompute hash: {exc}",
                )

            record_hash_checks += 1
            if record_hash != expected_hash:
                return _walk_fail(
                    WALK_RECORD_HASH_MISMATCH,
                    (f"event_id={event_id} expected={expected_hash} actual={record_hash}"),
                )
            if version == _RECORD_HASH_V2:
                early = _early_record_hash_v2_problem(entry)
                if early is not None:
                    return _walk_fail(WALK_UNKNOWN_CHAIN_FORMAT, f"event_id={event_id} {early}")

            if previous is not None:
                prev_hash_checks += 1
                expected_prev = _required_str(previous, "record_hash")
                if prev_hash != expected_prev:
                    return _walk_fail(
                        WALK_PREV_HASH_DISCONTINUITY,
                        (
                            f"chain_scope={_scope_label(chain_scope)} "
                            f"event_id={event_id} "
                            f"sequence_number={sequence_number} "
                            f"expected_prev={expected_prev} actual_prev={prev_hash}"
                        ),
                    )

                sequence_checks += 1
                previous_sequence = _required_int(previous, "sequence_number")
                if sequence_number <= previous_sequence:
                    return _walk_fail(
                        WALK_SEQUENCE_INVERSION,
                        (
                            f"chain_scope={_scope_label(chain_scope)} "
                            f"event_id={event_id} "
                            f"previous_sequence_number={previous_sequence} "
                            f"sequence_number={sequence_number}"
                        ),
                    )

            previous = entry

    confirmed_ends: list[str] = []
    unconfirmed_ends: list[str] = []
    if checkpoint_heads is not None:
        outcomes = [
            _walked_end_against_checkpoint(chain_scope, entries, checkpoint_heads)
            for chain_scope, entries in by_scope.items()
        ]
        for code, detail in outcomes:
            if code == WALK_CHECKPOINT_MISMATCH:
                return _walk_fail(code, detail)
        confirmed_ends = [detail for code, detail in outcomes if code is None]
        unconfirmed_ends = [detail for code, detail in outcomes if code is not None]
        # An export that declares its own signed scope states where it ends, and
        # export.scope_faithfulness.v1 checks that. Only a contradiction fails it here.
        if unconfirmed_ends and not declares_scope:
            return _walk_fail(WALK_END_NOT_CONFIRMED, "; ".join(unconfirmed_ends))

    # Printed before the summary: these lines name scopes the export supplied.
    for detail in confirmed_ends:
        print(f"WALK-EVENTS: {detail}")
    for detail in unconfirmed_ends:
        print(f"WALK-EVENTS: end not confirmed: {detail}")
    print("WALK-EVENTS: VERIFIED")
    print(f"  chain_scopes:        {len(by_scope)}")
    print(f"  entries_walked:      {entries_walked}")
    if proof_bridge_entries:
        # Bridges are walked and hash-checked like any entry but are not
        # disclosed records, so they are reported apart from them.
        print(f"  proof_bridge_entries: {proof_bridge_entries} (selector metadata only)")
    print(f"  record_hash_checks:  {record_hash_checks} PASS")
    if contents_checked:
        print(f"  contents_checked:    {contents_checked} PASS (whole payload matches the record hash)")
    if contents_not_checked:
        print(f"  contents_not_checked: {contents_not_checked} (payload partly shown or erased)")
    print(f"  prev_hash_checks:    {prev_hash_checks} PASS (excludes window-edge entries)")
    print(f"  sequence_checks:     {sequence_checks} PASS")
    print(f"  NOT CHECKED: {WALK_LIMIT_PAYLOADS}")
    if not confirmed_ends or unconfirmed_ends:
        print(f"  NOT CHECKED: {WALK_LIMIT_END}")
    return 0
