"""The signed envelope around authority records."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from keel_verifier.checks.constants import AUTHORITY_ENVELOPE_VERSION


AUTHORITY_ENVELOPE_SET_FIELDS = (
    "actions",
    "tools",
    "providers",
    "models",
    "data_classes",
    "regions",
)
AUTHORITY_ENVELOPE_FIELDS = (*AUTHORITY_ENVELOPE_SET_FIELDS, "expires_at")


class AuthorityEnvelopeError(ValueError):
    """Raised when an authority envelope cannot be interpreted under v0."""


class UnsupportedAuthorityEnvelopeVersion(AuthorityEnvelopeError):
    """Raised when a caller asks for unsupported envelope semantics."""


class AuthorityEnvelopeComparison:
    __slots__ = ("allowed", "child", "details", "failed_fields", "parent")

    def __init__(
        self,
        *,
        allowed: bool,
        failed_fields: tuple[str, ...],
        parent: dict[str, Any],
        child: dict[str, Any],
        details: dict[str, Any],
    ) -> None:
        self.allowed = allowed
        self.failed_fields = failed_fields
        self.parent = parent
        self.child = child
        self.details = details


def _normalize_authority_envelope_version(version: str | None) -> str:
    normalized = str(version or "").strip()
    return normalized or AUTHORITY_ENVELOPE_VERSION


def _ensure_supported_authority_envelope_version(version: str | None) -> str:
    normalized = _normalize_authority_envelope_version(version)
    if normalized != AUTHORITY_ENVELOPE_VERSION:
        raise UnsupportedAuthorityEnvelopeVersion(
            f"Unsupported authority envelope version: {normalized}"
        )
    return normalized


def _plain_authority_mapping(value: Any) -> dict[str, Any]:
    if value is None:
        raise AuthorityEnvelopeError("authority_envelope is required")
    if not isinstance(value, dict):
        raise AuthorityEnvelopeError("authority_envelope must be an object")
    return dict(value)


def _canonical_authority_set(raw: Any, *, field: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple, set, frozenset)):
        raise AuthorityEnvelopeError(f"{field} must be a list of strings")
    values: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise AuthorityEnvelopeError(f"{field} members must be strings")
        values.add(item)
    return sorted(values)


def _parse_authority_datetime(raw: Any, *, field: str) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        parsed = raw
    elif isinstance(raw, str):
        normalized = raw.strip()
        if not normalized:
            return None
        try:
            parsed = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
        except ValueError as exc:
            raise AuthorityEnvelopeError(f"{field} must be an RFC 3339 timestamp") from exc
    else:
        raise AuthorityEnvelopeError(f"{field} must be an RFC 3339 timestamp")
    if parsed.tzinfo is None:
        raise AuthorityEnvelopeError(f"{field} must include a timezone offset")
    return parsed.astimezone(timezone.utc)


def _rfc3339_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        raise AuthorityEnvelopeError("timestamp must include a timezone offset")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_authority_envelope(value: Any) -> dict[str, Any]:
    raw = _plain_authority_mapping(value)
    unknown_fields = sorted(set(raw) - set(AUTHORITY_ENVELOPE_FIELDS))
    if unknown_fields:
        raise AuthorityEnvelopeError(
            "authority_envelope contains unsupported fields: " + ", ".join(unknown_fields)
        )
    canonical: dict[str, Any] = {
        field: _canonical_authority_set(raw.get(field), field=field)
        for field in AUTHORITY_ENVELOPE_SET_FIELDS
    }
    canonical["expires_at"] = _rfc3339_utc(
        _parse_authority_datetime(raw.get("expires_at"), field="expires_at")
    )
    return canonical


def compare_authority_envelopes(
    *,
    parent: Any,
    child: Any,
    version: str | None,
) -> AuthorityEnvelopeComparison:
    _ensure_supported_authority_envelope_version(version)
    parent_canonical = canonical_authority_envelope(parent)
    child_canonical = canonical_authority_envelope(child)

    failed: list[str] = []
    details: dict[str, Any] = {}
    for field in AUTHORITY_ENVELOPE_SET_FIELDS:
        parent_set = set(parent_canonical[field])
        child_set = set(child_canonical[field])
        extra = sorted(child_set - parent_set)
        if extra:
            failed.append(field)
            details[field] = {
                "extra_child_members": extra,
                "parent": parent_canonical[field],
                "child": child_canonical[field],
            }

    parent_expires = _parse_authority_datetime(parent_canonical["expires_at"], field="expires_at")
    child_expires = _parse_authority_datetime(child_canonical["expires_at"], field="expires_at")
    if parent_expires is None or child_expires is None:
        if parent_expires != child_expires:
            failed.append("expires_at")
            details["expires_at"] = {
                "parent": parent_canonical["expires_at"],
                "child": child_canonical["expires_at"],
                "violation": "missing_comparable_timestamp",
            }
    elif child_expires > parent_expires:
        failed.append("expires_at")
        details["expires_at"] = {
            "parent": parent_canonical["expires_at"],
            "child": child_canonical["expires_at"],
            "violation": "child_expires_after_parent",
        }

    return AuthorityEnvelopeComparison(
        allowed=not failed,
        failed_fields=tuple(failed),
        parent=parent_canonical,
        child=child_canonical,
        details=details,
    )
