"""Small readers for evidence documents. Nothing here decides whether to trust one."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from typing import Any

from keel_verifier import strict_json
from keel_verifier.checks.constants import (
    SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS,
    _SHA256_HEX_RE,
)


def _content_hash(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _is_self_attesting_bundle(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and value.get("schema_version") in SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS
        and isinstance(value.get("body"), dict)
        and isinstance(value.get("signature_envelope"), dict)
    )


# ─── Key manifest loading ──────────────────────────────────────────


def _parse_iso_or_none(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp. Returns None if missing or unparseable.

    Accepts ``Z`` and ``+00:00`` suffixes; bare strings without an
    explicit zone are assumed UTC. Used for both artifact signing times
    (``signed_at`` / ``computed_at``) and manifest entry windows
    (``valid_from`` / ``valid_to``).
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# ─── Mode 1: export ────────────────────────────────────────────────


def _walk_fail(code: str, message: str) -> int:
    print(f"FAILED: {code}: {message}", file=sys.stderr)
    return 1


def _entry_id(entry: dict[str, Any]) -> str:
    event_id = entry.get("event_id")
    return event_id if isinstance(event_id, str) and event_id else "<unknown>"


def _required_str(entry: dict[str, Any], field: str) -> str:
    value = entry.get(field)
    if not isinstance(value, str) or value == "":
        raise TypeError(f"{field} must be a non-empty string")
    return value


def _optional_str(entry: dict[str, Any], field: str) -> str | None:
    value = entry.get(field)
    if value is None or isinstance(value, str):
        return value
    raise TypeError(f"{field} must be a string or null")


def _required_int(entry: dict[str, Any], field: str) -> int:
    value = entry.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field} must be an integer")
    return value


def _optional_sequence_number(entry: dict[str, Any]) -> int | None:
    if entry.get("sequence_number") is None:
        return None
    return _required_int(entry, "sequence_number")


def _decode_export_json_payload(export_data: bytes) -> bytes:
    if export_data.startswith(b"\x1f\x8b"):
        try:
            return gzip.decompress(export_data)
        except OSError as exc:
            raise ValueError(f"gzip decompression failed: {exc}") from exc
    return export_data


def _export_json_ambiguity(export_data: bytes) -> str | None:
    """Why a JSON or JSON Lines export payload cannot be read one way, or None."""
    try:
        text = _decode_export_json_payload(export_data).decode("utf-8")
    except Exception:
        return None
    try:
        strict_json.loads(text)
        return None
    except strict_json.AmbiguousJSONError as exc:
        return str(exc)
    except ValueError:
        pass
    for line in text.splitlines():
        try:
            if line.strip():
                strict_json.loads(line)
        except strict_json.AmbiguousJSONError as exc:
            return str(exc)
        except ValueError:
            return None
    return None


def _load_export_json_document(export_data: bytes) -> Any:
    decoded = _decode_export_json_payload(export_data).decode("utf-8")
    try:
        return strict_json.loads(decoded)
    except json.JSONDecodeError as exc:
        records: list[dict[str, Any]] = []
        for line_number, line in enumerate(decoded.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                record = strict_json.loads(line)
            except json.JSONDecodeError as line_exc:
                raise ValueError(
                    f"JSONL line {line_number} is not valid JSON: {line_exc}"
                ) from line_exc
            if not isinstance(record, dict):
                raise ValueError(f"JSONL line {line_number} must be a JSON object")
            records.append(record)
        if not records:
            raise exc
        project_id = next(
            (
                record.get("project_id")
                for record in records
                if isinstance(record.get("project_id"), str) and record.get("project_id")
            ),
            None,
        )
        return {
            "schema": "keel.governance_events/v1",
            "project_id": project_id,
            "record_count": len(records),
            "records": records,
        }


def _entry_payload(entry: dict[str, Any]) -> dict[str, Any]:
    payload = entry.get("payload_json")
    if isinstance(payload, dict):
        return payload
    return {}


def _entry_payload_any(entry: dict[str, Any]) -> dict[str, Any]:
    payload = entry.get("payload_json")
    if isinstance(payload, dict):
        return payload
    payload = entry.get("payload")
    if isinstance(payload, dict):
        return payload
    return {}


def _iter_export_entries(document: dict[str, Any]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    bundle_entries = document.get("chain_entries")
    if isinstance(bundle_entries, list):
        entries.extend(entry for entry in bundle_entries if isinstance(entry, dict))
    records = document.get("records")
    if isinstance(records, list):
        for record in records:
            if not isinstance(record, dict):
                continue
            chain_entries = record.get("chain_entries")
            if isinstance(chain_entries, list):
                entries.extend(entry for entry in chain_entries if isinstance(entry, dict))
            else:
                entries.append(record)
    return entries


def _string_field(*values: Any) -> str | None:
    for value in values:
        if isinstance(value, str) and value:
            return value
    return None


def _is_uuid_text(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        uuid.UUID(value)
    except (TypeError, ValueError):
        return False
    return True


def _actor_id_has_pii_shape(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    return _EMAIL_RE.fullmatch(text) is not None or "@" in text or bool(re.search(r"\s", text))


def _raw_ed25519_signature_b64(value: Any) -> bool:
    if not isinstance(value, str) or value.startswith("ed25519:"):
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == 64
    except Exception:
        return False


def _permit_v2_sha256_hexish(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if text.startswith("sha256:"):
        text = text.removeprefix("sha256:")
    return text if _SHA256_HEX_RE.fullmatch(text) else None


def _permit_v2_envelope_version(permit: dict[str, Any]) -> str | None:
    value = permit.get("binding_version")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _entry_permit_id(context: dict[str, Any]) -> str | None:
    entry = context["entry"]
    payload = _entry_payload(entry)
    permit_id = payload.get("permit_id")
    if isinstance(permit_id, str) and permit_id:
        return permit_id
    return context.get("record_permit_id")


def _digest_value(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _digest_candidates(
    contexts: list[dict[str, Any]],
    *,
    permit_id: str,
    event_types: tuple[str, ...],
) -> list[dict[str, Any]]:
    accepted = set(event_types)
    return [
        context
        for context in contexts
        if _entry_permit_id(context) == permit_id and context["entry"].get("event_type") in accepted
    ]


def _prefixed_sha256(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _hash_bytes(value: str) -> bytes:
    text = value.removeprefix("sha256:")
    return bytes.fromhex(text)


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _is_uuid_str(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _is_nonbool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _exact_keys(value: Any, keys: set[str]) -> bool:
    return isinstance(value, dict) and set(value.keys()) == keys


def _first_present(mapping: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _json_or_none(data: bytes) -> Any:
    try:
        return _load_export_json_document(data)
    except Exception:
        return None
