"""Canonical permit-binding payload builders.

Ported from keel-api ``app/services/permit_binding.py`` at commit
03bcd1d964c6f25f9c985850d1452a19ee771a5a. Keep these builders byte-stable:
the verifier must not import keel-api, but it must produce identical canonical
bytes for legitimate permits.

``v8`` is defined here first (earned-autonomy spec v4, piece V, section 1.10):
the verifier ships before keel-api emits it. keel-api's v8 builder must mirror
``canonical_binding_payload_v8`` exactly.

Provider wire-body request canonicalization ``v6`` (``canonical_provider_wire_body``
with ``binding_request_canonical_version="v6"``) mirrors keel-api
``app/services/permit_binding.py`` at commit 0b22118ca: RFC 8785 JCS after
stripping volatile and credential keys from the top level of the body only.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from typing import Any

import rfc8785

SUPPORTED_BINDING_VERSIONS = frozenset(
    {"v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11"}
)
CLOSURE_RFC8785_BINDING_VERSION = "closure_v3"
RFC8785_BINDING_VERSIONS = frozenset({"v5", "v6", "v7", "v8", "v9", "v10", "v11"})
# v9 and later are bound only with the v6 fidelity request canonicalizer.
_FIDELITY_ONLY_BINDING_VERSIONS = frozenset({"v9", "v10", "v11"})
_RFC8785_SIGNED_SURFACE_VERSIONS = frozenset(
    {*RFC8785_BINDING_VERSIONS, CLOSURE_RFC8785_BINDING_VERSION}
)
LEGACY_CHAIN_CANONICAL_VERSIONS = frozenset({"v1", "closure_v1", "closure_v2"})
RFC8785_CHAIN_CANONICAL_VERSIONS = frozenset({"closure_v3", "chain_v3"})
LEGACY_BINDING_REQUEST_CANONICAL_VERSION = "v1"
RFC8785_BINDING_REQUEST_CANONICAL_VERSION = "v5"
# v6: RFC 8785 JCS like v5, but volatile and credential keys are stripped from
# the top level of the provider body only; nested content (tool arguments,
# schemas, message parts) is bound verbatim. keel-api binds every newly issued
# v5-v8 Permit with v6 and keeps v5 for Permits first bound before v6 existed.
FIDELITY_BINDING_REQUEST_CANONICAL_VERSION = "v6"
# Request canonicalizers keel-api can have used for an RFC 8785-family binding.
# The choice is not part of the signed binding payload.
RFC8785_BINDING_REQUEST_CANONICAL_VERSIONS = frozenset(
    {
        RFC8785_BINDING_REQUEST_CANONICAL_VERSION,
        FIDELITY_BINDING_REQUEST_CANONICAL_VERSION,
    }
)
_V5_BINDING_FIELD_NAMES: frozenset[str] = frozenset()
_V6_BINDING_FIELD_NAMES: frozenset[str] = frozenset(
    {"resource_attributes_canonical_hash"}
)
_V7_BINDING_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "authority_chain_digest",
        "quota_reservation_id",
        "subject_id",
        "subject_type",
        "account_id",
        "org_id",
    }
)
# v8: v7 plus the standing approval that satisfied the admin review. Only
# permits whose signed reason is ``platform_safety_floor.standing_approval_covered``
# are bound with v8.
_V8_BINDING_FIELD_NAMES: frozenset[str] = frozenset(
    {"standing_approval_version_id", "terms_digest"}
)
CANONICAL_PERMIT_SUBJECT_TYPES: frozenset[str] = frozenset(
    {"agent", "user", "service_principal", "system"}
)
_PERMIT_SUBJECT_TYPE_ALIASES: dict[str, str] = {
    "agent": "agent",
    "agent_principal": "agent",
    "ai_agent": "agent",
    "user": "user",
    "human": "user",
    "person": "user",
    "service_account": "service_principal",
    "service-account": "service_principal",
    "service account": "service_principal",
    "service_principal": "service_principal",
    "service-principal": "service_principal",
    "service principal": "service_principal",
    "serviceprincipal": "service_principal",
    "service_token": "service_principal",
    "service-token": "service_principal",
    "api_key": "service_principal",
    "api-key": "service_principal",
    "apikey": "service_principal",
    "system": "system",
    "internal": "system",
}

_VOLATILE_REQUEST_KEYS = frozenset(
    {
        "requestid",
        "traceid",
        "spanid",
        "idempotencykey",
        "keelrequestid",
        "xrequestid",
        "xkeeltimestamp",
        "timestamp",
        "keelidempotencykey",
    }
)

_SENSITIVE_REQUEST_KEYS = frozenset(
    {
        "authorization",
        "apikey",
        "xapikey",
        "openaiapikey",
        "anthropicapikey",
        "xgoogapikey",
        "proxyauthorization",
    }
)


def _legacy_canonical_json_v1_to_v4(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        # Infinity and NaN are not JSON; another reader cannot reproduce them.
        allow_nan=False,
    ).encode("utf-8")


def canonical_binding_bytes(binding_version: str, payload: Mapping[str, Any]) -> bytes:
    normalized = str(binding_version or "").strip()
    if normalized in {"v1", "v2", "v3", "v4"}:
        return _legacy_canonical_json_v1_to_v4(payload)
    if normalized in RFC8785_BINDING_VERSIONS:
        return rfc8785.dumps(payload)
    raise ValueError(f"Unsupported binding_version: {binding_version}")


def chain_canonical_bytes(chain_format_version: str, payload: Mapping[str, Any]) -> bytes:
    normalized = str(chain_format_version or "").strip()
    if normalized in RFC8785_CHAIN_CANONICAL_VERSIONS:
        return rfc8785.dumps(payload)
    if normalized in LEGACY_CHAIN_CANONICAL_VERSIONS:
        return _legacy_canonical_json_v1_to_v4(payload)
    raise ValueError(f"Unsupported chain_format_version: {chain_format_version}")


def binding_request_canonical_version_for_binding(
    binding_version: str | None,
) -> str:
    """Request canonical version for a Permit that records none.

    Mirrors keel-api: a Permit row without a stored
    ``binding_request_canonical_version`` was bound before v6 existed, so an
    RFC 8785-family binding means v5 and anything older means v1.
    """

    if str(binding_version or "").strip() in _FIDELITY_ONLY_BINDING_VERSIONS:
        return FIDELITY_BINDING_REQUEST_CANONICAL_VERSION
    return (
        RFC8785_BINDING_REQUEST_CANONICAL_VERSION
        if str(binding_version or "").strip() in RFC8785_BINDING_VERSIONS
        else LEGACY_BINDING_REQUEST_CANONICAL_VERSION
    )


def binding_request_canonical_version_for_issuance(
    binding_version: str | None,
) -> str:
    """Request canonical version keel-api uses for a Permit's first binding."""

    if str(binding_version or "").strip() in RFC8785_BINDING_VERSIONS:
        return FIDELITY_BINDING_REQUEST_CANONICAL_VERSION
    return LEGACY_BINDING_REQUEST_CANONICAL_VERSION


def binding_request_canonical_versions_for_binding(
    binding_version: str | None,
) -> frozenset[str]:
    """Every request canonical version keel-api can pair with a binding version.

    keel-api keeps a Permit's binding version when it re-signs it, and keeps
    the request canonical version the Permit was first bound with, so a v5-v8
    binding was hashed with v5 (bound before v6 existed) or v6, and a v1-v4
    binding always with v1.
    """

    if str(binding_version or "").strip() in _FIDELITY_ONLY_BINDING_VERSIONS:
        return frozenset({FIDELITY_BINDING_REQUEST_CANONICAL_VERSION})
    if str(binding_version or "").strip() in RFC8785_BINDING_VERSIONS:
        return RFC8785_BINDING_REQUEST_CANONICAL_VERSIONS
    return frozenset({LEGACY_BINDING_REQUEST_CANONICAL_VERSION})


def _is_volatile_key(key: Any) -> bool:
    if not isinstance(key, str):
        return False
    normalized = "".join(ch for ch in key.lower() if ch.isalnum())
    return normalized in _VOLATILE_REQUEST_KEYS or normalized in _SENSITIVE_REQUEST_KEYS


_MCP_TOOL_ARGUMENT_IDEMPOTENCY_PATH: tuple[str, ...] = (
    "params",
    "arguments",
    "idempotency_key",
)


def _mcp_tool_argument_idempotency_paths(
    payload: Mapping[str, Any] | None,
) -> frozenset[tuple[str, ...]]:
    """keel-api's one exception to v1/v5 stripping, for MCP ``tools/call``.

    ``params.arguments.idempotency_key`` is a registered tool argument, not
    Keel observability metadata, so keel-api keeps it in the bound and
    dispatched bytes when the dispatch provider is ``mcp``.
    """

    if not isinstance(payload, Mapping) or payload.get("method") != "tools/call":
        return frozenset()
    params = payload.get("params")
    if not isinstance(params, Mapping):
        return frozenset()
    arguments = params.get("arguments")
    if not isinstance(arguments, Mapping) or "idempotency_key" not in arguments:
        return frozenset()
    return frozenset({_MCP_TOOL_ARGUMENT_IDEMPOTENCY_PATH})


def _strip_volatile(
    value: Any,
    *,
    preserved_paths: frozenset[tuple[str, ...]] = frozenset(),
    path: tuple[str, ...] = (),
    top_level_only: bool = False,
) -> Any:
    # Mirrors keel-api ``_strip_volatile``. With ``top_level_only`` (request
    # canonicalization v6) only the outermost object is stripped; list items
    # count as nested. ``preserved_paths`` keeps exact key paths (v1/v5 MCP).
    if is_dataclass(value) and not isinstance(value, type):
        return _strip_volatile(
            asdict(value),
            preserved_paths=preserved_paths,
            path=path,
            top_level_only=top_level_only,
        )
    if isinstance(value, Mapping):
        strip_here = not (top_level_only and path)
        return {
            str(key): _strip_volatile(
                item,
                preserved_paths=preserved_paths,
                path=(*path, str(key)),
                top_level_only=top_level_only,
            )
            for key, item in value.items()
            if not strip_here
            or not _is_volatile_key(key)
            or (*path, str(key)) in preserved_paths
        }
    item_path = (*path, "[]") if top_level_only else path
    if isinstance(value, (list, tuple)):
        return [
            _strip_volatile(
                item,
                preserved_paths=preserved_paths,
                path=item_path,
                top_level_only=top_level_only,
            )
            for item in value
        ]
    if isinstance(value, (set, frozenset)):
        return sorted(
            _strip_volatile(
                item,
                preserved_paths=preserved_paths,
                path=item_path,
                top_level_only=top_level_only,
            )
            for item in value
        )
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if isinstance(value, datetime):
        return _normalize_datetime(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def canonical_provider_wire_body(
    payload: Mapping[str, Any] | None,
    *,
    binding_request_canonical_version: str | None = None,
    preserve_mcp_tool_argument_idempotency: bool = False,
) -> bytes:
    """Canonical provider request-body bytes keel-api hashes and dispatches.

    v6: RFC 8785 JCS after stripping volatile and credential keys from the top
    level only. v5: RFC 8785 JCS after stripping them at every depth. Anything
    else (v1): legacy sorted-key JSON after stripping them at every depth.
    keel-api passes ``preserve_mcp_tool_argument_idempotency`` when the
    dispatch provider is ``mcp``; it only matters for v1 and v5.
    """

    normalized_version = str(
        binding_request_canonical_version
        or LEGACY_BINDING_REQUEST_CANONICAL_VERSION
    ).strip()
    if normalized_version == FIDELITY_BINDING_REQUEST_CANONICAL_VERSION:
        return rfc8785.dumps(_strip_volatile(payload or {}, top_level_only=True))
    preserved_paths = (
        _mcp_tool_argument_idempotency_paths(payload)
        if preserve_mcp_tool_argument_idempotency
        else frozenset()
    )
    sanitized = _strip_volatile(payload or {}, preserved_paths=preserved_paths)
    if normalized_version == RFC8785_BINDING_REQUEST_CANONICAL_VERSION:
        return rfc8785.dumps(sanitized)
    return _legacy_canonical_json_v1_to_v4(sanitized)


def nested_request_keys_outside_binding(
    payload: Mapping[str, Any] | None,
    *,
    binding_request_canonical_version: str | None,
    preserve_mcp_tool_argument_idempotency: bool = False,
) -> tuple[str, ...]:
    """Nested body paths the request canonicalizer drops before hashing.

    v1 and v5 drop volatile and credential key names at every depth, so a
    value under such a key below the top level is not covered by the bound
    hash. v6 binds everything below the top level, so it returns nothing.
    Paths are dotted, with ``[]`` for a list item.
    """

    normalized_version = str(
        binding_request_canonical_version
        or LEGACY_BINDING_REQUEST_CANONICAL_VERSION
    ).strip()
    if normalized_version == FIDELITY_BINDING_REQUEST_CANONICAL_VERSION:
        return ()
    preserved_paths = (
        _mcp_tool_argument_idempotency_paths(payload)
        if preserve_mcp_tool_argument_idempotency
        else frozenset()
    )
    dropped: list[str] = []

    def _walk(value: Any, path: tuple[str, ...]) -> None:
        if isinstance(value, Mapping):
            for key, item in value.items():
                child = (*path, str(key))
                if _is_volatile_key(key) and child not in preserved_paths:
                    # Every version strips the top level, subtree included.
                    if path:
                        dropped.append(".".join(child))
                    continue
                _walk(item, child)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _walk(item, (*path, "[]"))

    _walk(payload or {}, ())
    return tuple(dropped)


def canonical_provider_wire_body_hash(
    payload: Mapping[str, Any] | None,
    *,
    binding_request_canonical_version: str | None = None,
    preserve_mcp_tool_argument_idempotency: bool = False,
) -> str:
    return _sha256_hex(
        canonical_provider_wire_body(
            payload,
            binding_request_canonical_version=binding_request_canonical_version,
            preserve_mcp_tool_argument_idempotency=(
                preserve_mcp_tool_argument_idempotency
            ),
        )
    )


def _sha256_hex(value: bytes | str) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def canonical_resource_attributes_payload(
    resource_attributes: Mapping[str, Any] | None,
) -> str | None:
    """Return the v6 SHA-256 digest for RFC 8785 resource attributes bytes."""

    if resource_attributes is None:
        return None
    return _sha256_hex(rfc8785.dumps(resource_attributes))


# Evidence can hold a value that has no canonical bytes: a lone surrogate, an
# integer beyond 2^53, a non-finite number. Keel cannot have signed it, and no
# digest equals this text.
NO_CANONICAL_FORM = "no-canonical-form"


def digest_or_no_canonical_form(digest: Any, *args: Any, **kwargs: Any) -> str | None:
    """Call a digest function on evidence; a value it cannot encode matches nothing."""

    try:
        return digest(*args, **kwargs)
    except (ValueError, TypeError, RecursionError):
        return NO_CANONICAL_FORM


def _normalize_datetime(value: Any) -> str | None:
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        parse_value = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            value = datetime.fromisoformat(parse_value)
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    aware = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).isoformat()


def _normalize_uuid(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return str(value)
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        return None


def normalize_permit_subject_type_for_binding(value: Any) -> str:
    raw = str(value or "").strip()
    normalized = raw.lower().replace("_", " ")
    normalized = " ".join(normalized.split())
    aliases = {
        key.lower().replace("_", " "): canonical
        for key, canonical in _PERMIT_SUBJECT_TYPE_ALIASES.items()
    }
    canonical = aliases.get(normalized)
    if canonical in CANONICAL_PERMIT_SUBJECT_TYPES:
        return canonical
    raise ValueError(
        "v7 permit binding subject_type must be one of "
        f"{sorted(CANONICAL_PERMIT_SUBJECT_TYPES)}."
    )


def _normalize_required_text(value: Any, *, field_name: str) -> str:
    normalized = str(value or "").strip()
    if not normalized:
        raise ValueError(f"v7 permit binding requires {field_name}.")
    return normalized


def _normalize_target_list(targets: Iterable[Any] | None) -> list[dict[str, str]]:
    if not targets:
        return []
    out: list[dict[str, str]] = []
    for target in targets:
        provider = getattr(target, "provider", None) or (
            target.get("provider") if isinstance(target, Mapping) else None
        )
        model = getattr(target, "model", None) or (
            target.get("model") if isinstance(target, Mapping) else None
        )
        if provider is None or model is None:
            continue
        out.append(
            {"provider": str(provider).strip().lower(), "model": str(model).strip()}
        )
    return out


def canonical_binding_payload_v1(
    *,
    permit_id: uuid.UUID | str,
    project_id: uuid.UUID | str,
    parent_permit_id: uuid.UUID | str | None,
    decision: str,
    reason: str,
    provider: str,
    model: str,
    operation: str | None,
    action_name: str,
    request_fingerprint: str | None,
    constraints: Mapping[str, Any] | None,
    routing: Mapping[str, Any] | None,
    policy_id: str,
    policy_version: str,
    policy_snapshot_hash: str | None,
    issued_at: datetime | str,
    expires_at: datetime | str | None,
    is_dry_run: bool = False,
    binding_key_id: str | None = None,
    final_request_hash: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "binding_version": "v1",
        "permit_id": _normalize_uuid(permit_id),
        "project_id": _normalize_uuid(project_id),
        "parent_permit_id": _normalize_uuid(parent_permit_id),
        "decision": (decision or "").strip().lower(),
        "reason": (reason or "").strip(),
        "provider": (provider or "").strip().lower(),
        "model": (model or "").strip(),
        "operation": (operation or "").strip().lower() or None,
        "action_name": (action_name or "").strip(),
        "request_fingerprint": (request_fingerprint or "").strip().lower() or None,
        "constraints": _to_canonical(constraints),
        "routing": _canonical_routing(routing),
        "policy_id": (policy_id or "").strip(),
        "policy_version": (policy_version or "").strip(),
        "policy_snapshot_hash": (policy_snapshot_hash or "").strip().lower() or None,
        "issued_at": _normalize_datetime(issued_at),
        "expires_at": _normalize_datetime(expires_at),
        "is_dry_run": bool(is_dry_run),
        "binding_key_id": (binding_key_id or "").strip() or None,
        "final_request_hash": (final_request_hash or "").strip().lower() or None,
    }
    return payload


def canonical_binding_payload_v2(
    *,
    permit_id: uuid.UUID | str,
    project_id: uuid.UUID | str,
    parent_permit_id: uuid.UUID | str | None,
    decision: str,
    reason: str,
    provider: str,
    model: str,
    operation: str | None,
    action_name: str,
    request_fingerprint: str | None,
    constraints: Mapping[str, Any] | None,
    routing: Mapping[str, Any] | None,
    policy_id: str,
    policy_version: str,
    policy_snapshot_hash: str | None,
    issued_at: datetime | str,
    expires_at: datetime | str | None,
    is_dry_run: bool = False,
    binding_key_id: str | None = None,
    final_request_hash: str | None = None,
    binding_session_id: str | None = None,
    binding_session_event_hash: str | None = None,
    binding_project_anchor_hash: str | None = None,
    permit_chain_role: str | None = "session_root",
    inherits_from: uuid.UUID | str | None = None,
    authority_delta: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "binding_version": "v2",
        "permit_id": _normalize_uuid(permit_id),
        "project_id": _normalize_uuid(project_id),
        "parent_permit_id": _normalize_uuid(parent_permit_id),
        "decision": (decision or "").strip().lower(),
        "reason": (reason or "").strip(),
        "provider": (provider or "").strip().lower(),
        "model": (model or "").strip(),
        "operation": (operation or "").strip().lower() or None,
        "action_name": (action_name or "").strip(),
        "request_fingerprint": (request_fingerprint or "").strip().lower() or None,
        "constraints": _to_canonical(constraints),
        "routing": _canonical_routing(routing),
        "policy_id": (policy_id or "").strip(),
        "policy_version": (policy_version or "").strip(),
        "policy_snapshot_hash": (policy_snapshot_hash or "").strip().lower() or None,
        "issued_at": _normalize_datetime(issued_at),
        "expires_at": _normalize_datetime(expires_at),
        "is_dry_run": bool(is_dry_run),
        "binding_key_id": (binding_key_id or "").strip() or None,
        "final_request_hash": (final_request_hash or "").strip().lower() or None,
        "binding_session_id": (binding_session_id or "").strip() or None,
        "binding_session_event_hash": (
            binding_session_event_hash or ""
        ).strip().lower()
        or None,
        "binding_project_anchor_hash": (
            binding_project_anchor_hash or ""
        ).strip().lower()
        or None,
        "permit_chain_role": _normalize_permit_chain_role(permit_chain_role),
        "inherits_from": _normalize_uuid(inherits_from),
        "authority_delta": _to_canonical(authority_delta),
    }
    return payload


def canonical_binding_payload_v3(
    *,
    permit_id: uuid.UUID | str,
    project_id: uuid.UUID | str,
    parent_permit_id: uuid.UUID | str | None,
    decision: str,
    reason: str,
    provider: str,
    model: str,
    operation: str | None,
    action_name: str,
    request_fingerprint: str | None,
    constraints: Mapping[str, Any] | None,
    routing: Mapping[str, Any] | None,
    policy_id: str,
    policy_version: str,
    policy_snapshot_hash: str | None,
    issued_at: datetime | str,
    expires_at: datetime | str | None,
    is_dry_run: bool = False,
    binding_key_id: str | None = None,
    final_request_hash: str | None = None,
    binding_session_id: str | None = None,
    binding_session_event_hash: str | None = None,
    binding_project_anchor_hash: str | None = None,
    permit_chain_role: str | None = "session_root",
    inherits_from: uuid.UUID | str | None = None,
    authority_delta: Mapping[str, Any] | None = None,
    spend_scope_hash: str | None = None,
) -> dict[str, Any]:
    payload = canonical_binding_payload_v2(
        permit_id=permit_id,
        project_id=project_id,
        parent_permit_id=parent_permit_id,
        decision=decision,
        reason=reason,
        provider=provider,
        model=model,
        operation=operation,
        action_name=action_name,
        request_fingerprint=request_fingerprint,
        constraints=constraints,
        routing=routing,
        policy_id=policy_id,
        policy_version=policy_version,
        policy_snapshot_hash=policy_snapshot_hash,
        issued_at=issued_at,
        expires_at=expires_at,
        is_dry_run=is_dry_run,
        binding_key_id=binding_key_id,
        final_request_hash=final_request_hash,
        binding_session_id=binding_session_id,
        binding_session_event_hash=binding_session_event_hash,
        binding_project_anchor_hash=binding_project_anchor_hash,
        permit_chain_role=permit_chain_role,
        inherits_from=inherits_from,
        authority_delta=authority_delta,
    )
    payload["binding_version"] = "v3"
    payload["spend_scope_hash"] = (spend_scope_hash or "").strip().lower() or None
    return payload


def canonical_binding_payload_v4(
    *,
    delegation_policy_hash: str | None = None,
    **v3_fields: Any,
) -> dict[str, Any]:
    payload = canonical_binding_payload_v3(
        **_filter_fields_for_version(v3_fields, "v3")
    )
    payload["binding_version"] = "v4"
    payload["delegation_policy_hash"] = (
        (delegation_policy_hash or "").strip().lower() or None
    )
    return payload


def canonical_binding_payload_v5(
    *,
    delegation_policy_hash: str | None = None,
    **v3_fields: Any,
) -> dict[str, Any]:
    payload = canonical_binding_payload_v4(
        delegation_policy_hash=delegation_policy_hash,
        **v3_fields,
    )
    payload["binding_version"] = "v5"
    return payload


def canonical_binding_payload_v6(
    *,
    resource_attributes_canonical_hash: str | None = None,
    **v5_fields: Any,
) -> dict[str, Any]:
    payload = canonical_binding_payload_v5(**v5_fields)
    payload["binding_version"] = "v6"
    payload["resource_attributes_canonical_hash"] = (
        (resource_attributes_canonical_hash or "").strip().lower() or None
    )
    return payload


def canonical_binding_payload_v7(
    *,
    authority_chain_digest: str | None,
    quota_reservation_id: str | None = None,
    subject_id: str,
    subject_type: str,
    account_id: uuid.UUID | str | None = None,
    org_id: uuid.UUID | str | None = None,
    resource_attributes_canonical_hash: str | None,
    **v5_fields: Any,
) -> dict[str, Any]:
    payload = canonical_binding_payload_v6(
        resource_attributes_canonical_hash=resource_attributes_canonical_hash,
        **v5_fields,
    )
    payload["binding_version"] = "v7"
    payload["authority_chain_digest"] = (
        (authority_chain_digest or "").strip().lower() or None
    )
    payload["quota_reservation_id"] = (
        _normalize_uuid(quota_reservation_id)
        if quota_reservation_id is not None
        else None
    )
    payload["subject_id"] = _normalize_required_text(
        subject_id,
        field_name="subject_id",
    )
    payload["subject_type"] = normalize_permit_subject_type_for_binding(subject_type)
    payload["account_id"] = _normalize_uuid(account_id)
    payload["org_id"] = _normalize_uuid(org_id)
    return payload


_TERMS_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def canonical_binding_payload_v8(
    *,
    standing_approval_version_id: uuid.UUID | str,
    terms_digest: str,
    **v7_fields: Any,
) -> dict[str, Any]:
    """v8 canonical payload: the v7 shape plus the covering standing approval.

    ``standing_approval_version_id`` is the immutable approval version that
    satisfied the admin review; ``terms_digest`` is that version's
    ``sha256:<hex>`` terms digest (the value the approver's passkey assertion
    signs). Both are required: a v8 binding without them is not issued.
    """

    payload = canonical_binding_payload_v7(**v7_fields)
    payload["binding_version"] = "v8"
    version_id = _normalize_uuid(standing_approval_version_id)
    if version_id is None:
        raise ValueError("v8 permit binding requires standing_approval_version_id.")
    normalized_terms_digest = str(terms_digest or "").strip().lower()
    if not _TERMS_DIGEST_RE.fullmatch(normalized_terms_digest):
        raise ValueError("v8 permit binding requires terms_digest as sha256:<hex>.")
    payload["standing_approval_version_id"] = version_id
    payload["terms_digest"] = normalized_terms_digest
    return payload


EXACT_ACTION_FIELDS = frozenset({
    "tool", "tool_version", "schema_digest", "target", "arguments_commitment",
})


def exact_action_is_well_formed(exact_action: Any) -> bool:
    return not (
        not isinstance(exact_action, Mapping)
        or set(exact_action) != EXACT_ACTION_FIELDS
        or not isinstance(exact_action["tool"], str)
        or not exact_action["tool"].strip()
        or any(
            value is not None and (not isinstance(value, str) or not value.strip())
            for value in exact_action.values()
        )
        or any(
            exact_action[field] is not None and not _TERMS_DIGEST_RE.fullmatch(exact_action[field])
            for field in ("schema_digest", "arguments_commitment")
        )
    )


def canonical_binding_payload_v9(
    *,
    exact_action: Mapping[str, Any],
    **v7_fields: Any,
) -> dict[str, Any]:
    """Bind the action envelope to the existing subject and authority fields."""
    if not exact_action_is_well_formed(exact_action):
        raise ValueError("v9 permit binding has a malformed exact_action envelope.")
    payload = canonical_binding_payload_v7(**v7_fields)
    payload["binding_version"] = "v9"
    payload["exact_action"] = dict(exact_action)
    return payload


DECISION_CONTEXT_BINDING_VERSION = "v10"
DECISION_CONTEXT_V2_VERSION = "keel.permit_decision_context.v2"
RECEIPT_DUE_BINDING_VERSION = "v11"
# Both sign v10's fixed field set. v11 adds that a replay receipt is due.
FIXED_FIELD_BINDING_VERSIONS = frozenset(
    {DECISION_CONTEXT_BINDING_VERSION, RECEIPT_DUE_BINDING_VERSION}
)


def canonical_binding_payload_v10(
    *,
    decision_context: Mapping[str, Any],
    exact_action: Mapping[str, Any] | None = None,
    standing_approval_version_id: uuid.UUID | str | None = None,
    terms_digest: str | None = None,
    **v7_fields: Any,
) -> dict[str, Any]:
    """v10 (keel-api integration/offline-p5-proof): every v7 field, v8's standing approval and
    v9's exact action, plus the signed ``decision_context`` (keel-permit
    permit-decision-context-v2) at the top level of the payload, never in ``constraints``.

    One fixed field set: ``exact_action`` is the v9 envelope or null;
    ``standing_approval_version_id`` and ``terms_digest`` are both set or both null.
    """

    return _fixed_field_payload(
        DECISION_CONTEXT_BINDING_VERSION,
        decision_context=decision_context,
        exact_action=exact_action,
        standing_approval_version_id=standing_approval_version_id,
        terms_digest=terms_digest,
        **v7_fields,
    )


def canonical_binding_payload_v11(
    *,
    replay_receipt_due: bool,
    decision_context: Mapping[str, Any] | None = None,
    exact_action: Mapping[str, Any] | None = None,
    standing_approval_version_id: uuid.UUID | str | None = None,
    terms_digest: str | None = None,
    **v7_fields: Any,
) -> dict[str, Any]:
    """v11: every v10 field, plus ``replay_receipt_due``, which is always true.

    Keel signs that it recorded this decision with a replay receipt, so a missing receipt was
    removed. ``decision_context`` is the v10 block, or null where Keel recorded none.
    """

    if replay_receipt_due is not True:
        raise ValueError("v11 permit binding must say that a replay receipt is due.")
    payload = _fixed_field_payload(
        RECEIPT_DUE_BINDING_VERSION,
        decision_context=decision_context,
        exact_action=exact_action,
        standing_approval_version_id=standing_approval_version_id,
        terms_digest=terms_digest,
        **v7_fields,
    )
    payload["replay_receipt_due"] = True
    return payload


def _fixed_field_payload(
    version: str,
    *,
    decision_context: Mapping[str, Any] | None,
    exact_action: Mapping[str, Any] | None,
    standing_approval_version_id: uuid.UUID | str | None,
    terms_digest: str | None,
    **v7_fields: Any,
) -> dict[str, Any]:
    payload = canonical_binding_payload_v7(**v7_fields)
    payload["binding_version"] = version
    if exact_action is not None and not exact_action_is_well_formed(exact_action):
        raise ValueError(f"{version} permit binding has a malformed exact_action envelope.")
    version_id = _normalize_uuid(standing_approval_version_id)
    normalized_terms_digest = str(terms_digest).strip().lower() if terms_digest is not None else None
    if (version_id is None) != (normalized_terms_digest is None) or (
        normalized_terms_digest is not None and not _TERMS_DIGEST_RE.fullmatch(normalized_terms_digest)
    ):
        raise ValueError(f"{version} permit binding needs standing_approval_version_id and terms_digest together, "
                         "or neither.")
    context_missing = decision_context is None and version == RECEIPT_DUE_BINDING_VERSION
    if not context_missing and (
        not isinstance(decision_context, Mapping)
        or decision_context.get("context_version") != DECISION_CONTEXT_V2_VERSION
        or decision_context.get("record_purpose") != "authorization"
        or decision_context.get("mode") != "online"
    ):
        raise ValueError(f"{version} permit binding needs an online decision context v2 block.")
    payload["exact_action"] = dict(exact_action) if exact_action is not None else None
    payload["standing_approval_version_id"] = version_id
    payload["terms_digest"] = normalized_terms_digest
    payload["decision_context"] = None if context_missing else _to_canonical(dict(decision_context))
    return payload


CANONICAL_PAYLOAD_BUILDERS = {
    "v1": canonical_binding_payload_v1,
    "v2": canonical_binding_payload_v2,
    "v3": canonical_binding_payload_v3,
    "v4": canonical_binding_payload_v4,
    "v5": canonical_binding_payload_v5,
    "v6": canonical_binding_payload_v6,
    "v7": canonical_binding_payload_v7,
    "v8": canonical_binding_payload_v8,
    "v9": canonical_binding_payload_v9,
    "v10": canonical_binding_payload_v10,
    "v11": canonical_binding_payload_v11,
}


def _filter_fields_for_version(
    fields: Mapping[str, Any],
    binding_version: str,
) -> dict[str, Any]:
    builder = CANONICAL_PAYLOAD_BUILDERS.get(binding_version)
    if builder is None:
        raise ValueError(f"Unsupported binding_version: {binding_version}")
    signature = inspect.signature(builder)
    if any(
        parameter.kind == inspect.Parameter.VAR_KEYWORD
        for parameter in signature.parameters.values()
    ):
        return dict(fields)
    accepted = set(signature.parameters)
    return {key: value for key, value in fields.items() if key in accepted}


def canonical_binding_payload(
    *,
    binding_version: str,
    **fields: Any,
) -> dict[str, Any]:
    normalized_version = (binding_version or "").strip()
    builder = CANONICAL_PAYLOAD_BUILDERS.get(normalized_version)
    if builder is None:
        raise ValueError(f"Unsupported binding_version: {binding_version}")
    return builder(**_filter_fields_for_version(fields, normalized_version))


def _canonical_routing(routing: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(routing, Mapping):
        return None
    requested_provider = routing.get("requested_provider")
    requested_model = routing.get("requested_model")
    selected_provider = routing.get("selected_provider")
    selected_model = routing.get("selected_model")
    fallback_chain = routing.get("fallback_chain") or []
    fallback_occurred = routing.get("fallback_occurred")
    canonical: dict[str, Any] = {
        "requested_provider": (
            str(requested_provider).strip().lower() if requested_provider else None
        ),
        "requested_model": str(requested_model).strip() if requested_model else None,
        "selected_provider": (
            str(selected_provider).strip().lower() if selected_provider else None
        ),
        "selected_model": str(selected_model).strip() if selected_model else None,
        "fallback_chain": _normalize_target_list(fallback_chain),
        "reason_code": (
            str(routing.get("reason_code")).strip()
            if routing.get("reason_code")
            else None
        ),
        "fallback_occurred": (
            bool(fallback_occurred) if fallback_occurred is not None else None
        ),
        "reason_metadata": _to_canonical(routing.get("reason_metadata")),
    }
    return canonical


def _to_canonical(value: Any) -> Any:
    if value is None:
        return None
    if is_dataclass(value) and not isinstance(value, type):
        return _to_canonical(asdict(value))
    if isinstance(value, Mapping):
        return {str(k): _to_canonical(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        if isinstance(value, (set, frozenset)):
            return sorted(_to_canonical(v) for v in value)
        return [_to_canonical(v) for v in value]
    if isinstance(value, datetime):
        return _normalize_datetime(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def canonical_spend_scope_payload(spend_scope: Mapping[str, Any] | None) -> str | None:
    """Return the canonical SHA-256 digest for a spend_scope block."""

    if spend_scope is None:
        return None
    if not isinstance(spend_scope, Mapping):
        return None

    try:
        canonical = {
            "amount_max": int(spend_scope["amount_max"]),
            "currency_class": str(spend_scope["currency_class"]).strip().upper(),
            "cadence": str(spend_scope["cadence"]).strip().lower(),
            "ttl_seconds": int(spend_scope["ttl_seconds"]),
            "purpose_binding": str(spend_scope.get("purpose_binding", "other"))
            .strip()
            .lower(),
            "recipient_address_digest": (
                (spend_scope.get("recipient_address_digest") or "").strip().lower()
                or None
            ),
            "merchant_id_digest": (
                (spend_scope.get("merchant_id_digest") or "").strip().lower() or None
            ),
            "description_digest": (
                (spend_scope.get("description_digest") or "").strip().lower() or None
            ),
        }
    except (KeyError, TypeError, ValueError):
        return None
    return _sha256_hex(_legacy_canonical_json_v1_to_v4(canonical))


def canonical_delegation_policy_payload(
    delegation_policy: Mapping[str, Any] | None,
) -> str | None:
    """Return the canonical SHA-256 digest for a delegation_policy block."""

    if not isinstance(delegation_policy, Mapping):
        return None
    raw_delegations = delegation_policy.get("delegations")
    if not isinstance(raw_delegations, list):
        return None

    try:
        entries: list[dict[str, Any]] = []
        for raw_delegation in raw_delegations:
            if not isinstance(raw_delegation, Mapping):
                return None
            allowed_purpose_bindings = raw_delegation.get(
                "allowed_purpose_bindings"
            )
            entries.append(
                {
                    "verb": str(raw_delegation["verb"]).strip().lower(),
                    "amount_max": (
                        int(raw_delegation["amount_max"])
                        if raw_delegation.get("amount_max") is not None
                        else None
                    ),
                    "currency_class": (
                        str(raw_delegation["currency_class"]).strip().upper()
                        if raw_delegation.get("currency_class") is not None
                        else None
                    ),
                    "ttl_seconds": (
                        int(raw_delegation["ttl_seconds"])
                        if raw_delegation.get("ttl_seconds") is not None
                        else None
                    ),
                    "allowed_purpose_bindings": (
                        sorted(
                            {
                                str(purpose_binding).strip().lower()
                                for purpose_binding in allowed_purpose_bindings
                            }
                        )
                        if allowed_purpose_bindings is not None
                        else None
                    ),
                }
            )
        canonical = {"delegations": sorted(entries, key=lambda item: item["verb"])}
    except (KeyError, TypeError, ValueError):
        return None
    return _sha256_hex(_legacy_canonical_json_v1_to_v4(canonical))


def compute_canonical_binding_hash(payload: Mapping[str, Any]) -> str:
    binding_version = str(payload.get("binding_version") or "").strip()
    if binding_version in SUPPORTED_BINDING_VERSIONS:
        return _sha256_hex(canonical_binding_bytes(binding_version, payload))
    if binding_version in _RFC8785_SIGNED_SURFACE_VERSIONS:
        return _sha256_hex(rfc8785.dumps(payload))
    return _sha256_hex(_legacy_canonical_json_v1_to_v4(payload))


def _normalize_permit_chain_role(value: str | None) -> str:
    normalized = str(value or "").strip().lower()
    return normalized or "session_root"


__all__ = [
    "NO_CANONICAL_FORM",
    "digest_or_no_canonical_form",
    "SUPPORTED_BINDING_VERSIONS",
    "CLOSURE_RFC8785_BINDING_VERSION",
    "LEGACY_BINDING_REQUEST_CANONICAL_VERSION",
    "RFC8785_BINDING_REQUEST_CANONICAL_VERSION",
    "_V5_BINDING_FIELD_NAMES",
    "_V6_BINDING_FIELD_NAMES",
    "_V7_BINDING_FIELD_NAMES",
    "_V8_BINDING_FIELD_NAMES",
    "RFC8785_BINDING_VERSIONS",
    "CANONICAL_PERMIT_SUBJECT_TYPES",
    "_legacy_canonical_json_v1_to_v4",
    "binding_request_canonical_version_for_binding",
    "canonical_binding_bytes",
    "canonical_binding_payload",
    "canonical_binding_payload_v1",
    "canonical_binding_payload_v2",
    "canonical_binding_payload_v3",
    "canonical_binding_payload_v4",
    "canonical_binding_payload_v5",
    "canonical_binding_payload_v6",
    "canonical_binding_payload_v7",
    "canonical_binding_payload_v8",
    "canonical_binding_payload_v9",
    "canonical_delegation_policy_payload",
    "canonical_provider_wire_body",
    "canonical_provider_wire_body_hash",
    "canonical_resource_attributes_payload",
    "canonical_spend_scope_payload",
    "chain_canonical_bytes",
    "compute_canonical_binding_hash",
    "normalize_permit_subject_type_for_binding",
]
