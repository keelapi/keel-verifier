"""Signed closures of a permit or workflow, and what they cover."""

from __future__ import annotations

import argparse
import sys
from typing import Any

from keel_verifier.checks.constants import (
    WALK_CLOSURE_SIGNATURE_INVALID,
    WALK_CLOSURE_DIGEST_MISMATCH,
    WALK_CLOSURE_DIGEST_MISSING,
    WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH,
    PERMIT_BINDING_SIGNING_PURPOSE,
    CLOSURE_STATUS_CLOSED,
    CLOSURE_STATUS_MISSING_CLOSURE,
)
from keel_verifier.checks.documents import (
    _parse_iso_or_none,
    _walk_fail,
    _entry_id,
    _entry_payload,
    _digest_value,
    _digest_candidates,
)
from keel_verifier.checks.signatures import (
    _verify_ed25519,
    _compute_canonical_binding_hash,
    _binding_key_id_from_public_key,
)
from keel_verifier.checks.key_trust import _resolve_trust_key, _key_manifest_source_for_args


DISPATCH_REQUEST_DIGEST_SEMANTICS = "approved_request_body_bytes_at_dispatch_time"
PROVIDER_RESPONSE_DIGEST_SEMANTICS = "provider_bytes_received_by_keel"
CLIENT_RESPONSE_DIGEST_SEMANTICS = "response_bytes_handed_to_asgi_not_tcp_receipt"


_SIGNED_CLOSURE_V1_REQUIRED_KEYS = (
    "binding_version",
    "permit_id",
    "execution_id",
    "correlation_id",
    "provider",
    "model",
    "provider_response_digest_v1",
    "client_response_digest_v1",
    "closure_status",
    "status_code",
    "provider_response_id",
    "provider_response_digest_semantics",
    "client_response_digest_semantics",
    "request_created_at",
    "started_at",
    "completed_at",
    "provider_response_received_at",
    "client_response_delivered_at",
    "closure_signed_at",
    "binding_key_id",
)
_SIGNED_CLOSURE_V1_OPTIONAL_KEYS = ("usage_reported_at",)
_SIGNED_CLOSURE_V2_REQUIRED_KEYS = (
    "binding_version",
    "permit_id",
    "execution_id",
    "correlation_id",
    "provider",
    "model",
    "dispatch_request_digest_v1",
    "provider_response_digest_v1",
    "client_response_digest_v1",
    "closure_status",
    "status_code",
    "provider_response_id",
    "dispatch_request_digest_semantics",
    "provider_response_digest_semantics",
    "client_response_digest_semantics",
    "request_created_at",
    "started_at",
    "completed_at",
    "provider_response_received_at",
    "client_response_delivered_at",
    "closure_signed_at",
    "binding_key_id",
)
_SIGNED_CLOSURE_V2_OPTIONAL_KEYS = ("usage_reported_at",)


def _closure_signature_value(payload: dict[str, Any]) -> str | None:
    value = payload.get("closure_signature_b64")
    if isinstance(value, str) and value.strip():
        return value.strip()
    value = payload.get("binding_signature")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _closure_canonical_hash_value(payload: dict[str, Any]) -> str | None:
    value = payload.get("closure_canonical_hash")
    if isinstance(value, str) and value.strip():
        return value.strip()
    value = payload.get("binding_canonical_hash")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _closure_v1_signed_payload(payload: dict[str, Any]) -> dict[str, Any]:
    missing = [key for key in _SIGNED_CLOSURE_V1_REQUIRED_KEYS if key not in payload]
    if missing:
        raise ValueError(f"closure payload missing signed field(s): {', '.join(missing)}")
    signed = {key: payload.get(key) for key in _SIGNED_CLOSURE_V1_REQUIRED_KEYS}
    for key in _SIGNED_CLOSURE_V1_OPTIONAL_KEYS:
        if key in payload:
            signed[key] = payload.get(key)
    return signed


def _closure_v2_signed_payload(payload: dict[str, Any]) -> dict[str, Any]:
    missing = [key for key in _SIGNED_CLOSURE_V2_REQUIRED_KEYS if key not in payload]
    if missing:
        raise ValueError(f"closure payload missing signed field(s): {', '.join(missing)}")
    signed = {key: payload.get(key) for key in _SIGNED_CLOSURE_V2_REQUIRED_KEYS}
    for key in _SIGNED_CLOSURE_V2_OPTIONAL_KEYS:
        if key in payload:
            signed[key] = payload.get(key)
    return signed


def _verify_closure_v1_signature(
    *,
    payload: dict[str, Any],
    args: argparse.Namespace,
) -> tuple[bool, str]:
    try:
        signed_payload = _closure_v1_signed_payload(payload)
    except ValueError as exc:
        return False, str(exc)

    canonical_hash = _closure_canonical_hash_value(payload)
    signature = _closure_signature_value(payload)
    permit_id = signed_payload.get("permit_id")
    if not isinstance(canonical_hash, str) or not canonical_hash:
        return False, f"permit_id={permit_id} closure_canonical_hash missing"
    if not isinstance(signature, str) or not signature:
        return False, f"permit_id={permit_id} closure_signature_b64 missing"

    recomputed = _compute_canonical_binding_hash(signed_payload)
    if recomputed != canonical_hash:
        return (
            False,
            (
                f"permit_id={permit_id} canonical_hash mismatch "
                f"expected={recomputed} actual={canonical_hash}"
            ),
        )

    closure_signed_at = _parse_iso_or_none(signed_payload.get("closure_signed_at"))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=None,
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=closure_signed_at,
    )
    if err is not None or trusted_pub is None:
        return False, f"permit_id={permit_id} {err}"

    binding_key_id = signed_payload.get("binding_key_id")
    if isinstance(binding_key_id, str) and binding_key_id:
        try:
            actual_key_id = _binding_key_id_from_public_key(trusted_pub)
        except Exception as exc:
            return False, f"permit_id={permit_id} invalid trusted public key: {exc}"
        if actual_key_id != binding_key_id:
            return (
                False,
                (
                    f"permit_id={permit_id} binding_key_id mismatch "
                    f"expected={binding_key_id} actual={actual_key_id}"
                ),
            )

    if not _verify_ed25519(trusted_pub, canonical_hash.encode("utf-8"), signature):
        return (
            False,
            f"permit_id={permit_id} Ed25519 signature invalid ({trust_source})",
        )
    return True, trust_source


def _verify_closure_v2_signature(
    *,
    payload: dict[str, Any],
    args: argparse.Namespace,
) -> tuple[bool, str]:
    try:
        signed_payload = _closure_v2_signed_payload(payload)
    except ValueError as exc:
        return False, str(exc)

    canonical_hash = _closure_canonical_hash_value(payload)
    signature = _closure_signature_value(payload)
    permit_id = signed_payload.get("permit_id")
    if not isinstance(canonical_hash, str) or not canonical_hash:
        return False, f"permit_id={permit_id} closure_canonical_hash missing"
    if not isinstance(signature, str) or not signature:
        return False, f"permit_id={permit_id} closure_signature_b64 missing"

    recomputed = _compute_canonical_binding_hash(signed_payload)
    if recomputed != canonical_hash:
        return (
            False,
            (
                f"permit_id={permit_id} canonical_hash mismatch "
                f"expected={recomputed} actual={canonical_hash}"
            ),
        )

    closure_signed_at = _parse_iso_or_none(signed_payload.get("closure_signed_at"))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=None,
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=closure_signed_at,
    )
    if err is not None or trusted_pub is None:
        return False, f"permit_id={permit_id} {err}"

    binding_key_id = signed_payload.get("binding_key_id")
    if isinstance(binding_key_id, str) and binding_key_id:
        try:
            actual_key_id = _binding_key_id_from_public_key(trusted_pub)
        except Exception as exc:
            return False, f"permit_id={permit_id} invalid trusted public key: {exc}"
        if actual_key_id != binding_key_id:
            return (
                False,
                (
                    f"permit_id={permit_id} binding_key_id mismatch "
                    f"expected={binding_key_id} actual={actual_key_id}"
                ),
            )

    if not _verify_ed25519(trusted_pub, canonical_hash.encode("utf-8"), signature):
        return (
            False,
            f"permit_id={permit_id} Ed25519 signature invalid ({trust_source})",
        )
    return True, trust_source


def _verify_closure_digest_reference(
    *,
    closure_payload: dict[str, Any],
    contexts: list[dict[str, Any]],
    permit_id: str,
    field: str,
    event_types: tuple[str, ...],
) -> int | None:
    closure_status = str(closure_payload.get("closure_status") or "").strip().lower()
    if closure_status == CLOSURE_STATUS_MISSING_CLOSURE:
        return None

    closure_digest = _digest_value(closure_payload.get(field))
    if closure_digest is None:
        if closure_status == CLOSURE_STATUS_CLOSED:
            return _walk_fail(
                WALK_CLOSURE_DIGEST_MISSING,
                f"permit_id={permit_id} closure_status=closed missing {field}",
            )
        return None

    candidates = _digest_candidates(
        contexts,
        permit_id=permit_id,
        event_types=event_types,
    )
    if not candidates:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISSING,
            (f"permit_id={permit_id} missing {'/'.join(event_types)} evidence for {field}"),
        )

    candidate_values = [
        _digest_value(_entry_payload(context["entry"]).get(field)) for context in candidates
    ]
    present_values = [value for value in candidate_values if value is not None]
    if not present_values:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISSING,
            (f"permit_id={permit_id} {'/'.join(event_types)} evidence missing {field}"),
        )
    if closure_digest not in present_values:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            (
                f"permit_id={permit_id} {field} mismatch "
                f"closure={closure_digest} events={present_values}"
            ),
        )
    return None


def _verify_closure_dispatch_digest_reference(
    *,
    closure_payload: dict[str, Any],
    closure_context: dict[str, Any],
    permit_id: str,
) -> int | None:
    closure_status = str(closure_payload.get("closure_status") or "").strip().lower()
    if closure_status == CLOSURE_STATUS_MISSING_CLOSURE:
        return None

    closure_digest = _digest_value(closure_payload.get("dispatch_request_digest_v1"))
    if closure_digest is None:
        if closure_status == CLOSURE_STATUS_CLOSED:
            return _walk_fail(
                WALK_CLOSURE_DIGEST_MISSING,
                (f"permit_id={permit_id} closure_status=closed missing dispatch_request_digest_v1"),
            )
        print(
            "WARNING: "
            f"permit_id={permit_id} closure_status={closure_status or 'unknown'} "
            "missing dispatch_request_digest_v1; abnormal closures should carry "
            "the dispatch-time request digest when dispatch occurred.",
            file=sys.stderr,
        )
        return None

    record_digest = _digest_value(closure_context.get("record_binding_request_hash"))
    if record_digest is None:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISSING,
            (
                f"permit_id={permit_id} export permit missing binding_request_hash "
                "for dispatch_request_digest_v1"
            ),
        )
    if closure_digest != record_digest:
        return _walk_fail(
            WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH,
            (
                "permit_id="
                f"{permit_id} dispatch_request_digest_v1 mismatch "
                f"closure={closure_digest} binding_request_hash={record_digest}"
            ),
        )
    return None


def _verify_closure_v1(
    *,
    closure_context: dict[str, Any],
    contexts: list[dict[str, Any]],
    args: argparse.Namespace,
) -> int | None:
    closure_entry = closure_context["entry"]
    closure_payload = _entry_payload(closure_entry)
    permit_id = closure_payload.get("permit_id")
    if not isinstance(permit_id, str) or not permit_id:
        return _walk_fail(
            WALK_CLOSURE_SIGNATURE_INVALID,
            f"event_id={_entry_id(closure_entry)} permit_id missing",
        )

    ok, reason = _verify_closure_v1_signature(payload=closure_payload, args=args)
    if not ok:
        return _walk_fail(
            WALK_CLOSURE_SIGNATURE_INVALID,
            f"permit_id={permit_id} event_id={_entry_id(closure_entry)} {reason}",
        )

    if closure_payload.get("provider_response_digest_semantics") not in {
        PROVIDER_RESPONSE_DIGEST_SEMANTICS,
        None,
    }:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} provider_response_digest_semantics mismatch",
        )
    if closure_payload.get("client_response_digest_semantics") not in {
        CLIENT_RESPONSE_DIGEST_SEMANTICS,
        None,
    }:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} client_response_digest_semantics mismatch",
        )

    for field, event_types in (
        (
            "provider_response_digest_v1",
            ("provider.response.received", "execution.completed"),
        ),
        (
            "client_response_digest_v1",
            ("client.response.delivered", "execution.completed"),
        ),
    ):
        failure = _verify_closure_digest_reference(
            closure_payload=closure_payload,
            contexts=contexts,
            permit_id=permit_id,
            field=field,
            event_types=event_types,
        )
        if failure is not None:
            return failure
    return None


def _verify_closure_v2(
    *,
    closure_context: dict[str, Any],
    contexts: list[dict[str, Any]],
    args: argparse.Namespace,
) -> int | None:
    closure_entry = closure_context["entry"]
    closure_payload = _entry_payload(closure_entry)
    permit_id = closure_payload.get("permit_id")
    if not isinstance(permit_id, str) or not permit_id:
        return _walk_fail(
            WALK_CLOSURE_SIGNATURE_INVALID,
            f"event_id={_entry_id(closure_entry)} permit_id missing",
        )

    ok, reason = _verify_closure_v2_signature(payload=closure_payload, args=args)
    if not ok:
        return _walk_fail(
            WALK_CLOSURE_SIGNATURE_INVALID,
            f"permit_id={permit_id} event_id={_entry_id(closure_entry)} {reason}",
        )

    if (
        closure_payload.get("dispatch_request_digest_semantics")
        != DISPATCH_REQUEST_DIGEST_SEMANTICS
    ):
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} dispatch_request_digest_semantics mismatch",
        )
    if closure_payload.get("provider_response_digest_semantics") not in {
        PROVIDER_RESPONSE_DIGEST_SEMANTICS,
        None,
    }:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} provider_response_digest_semantics mismatch",
        )
    if closure_payload.get("client_response_digest_semantics") not in {
        CLIENT_RESPONSE_DIGEST_SEMANTICS,
        None,
    }:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} client_response_digest_semantics mismatch",
        )

    failure = _verify_closure_dispatch_digest_reference(
        closure_payload=closure_payload,
        closure_context=closure_context,
        permit_id=permit_id,
    )
    if failure is not None:
        return failure

    for field, event_types in (
        (
            "provider_response_digest_v1",
            ("provider.response.received", "execution.completed"),
        ),
        (
            "client_response_digest_v1",
            ("client.response.delivered", "execution.completed"),
        ),
    ):
        failure = _verify_closure_digest_reference(
            closure_payload=closure_payload,
            contexts=contexts,
            permit_id=permit_id,
            field=field,
            event_types=event_types,
        )
        if failure is not None:
            return failure
    return None
