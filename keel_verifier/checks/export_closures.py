"""Closures and end-of-work records carried in an export."""

from __future__ import annotations

import argparse
import re
import uuid
from typing import Any

from keel_verifier.canonical.permit_binding import CLOSURE_RFC8785_BINDING_VERSION
from keel_verifier.semantics import SemanticsDispatch
from keel_verifier.checks.constants import (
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
    _is_nonbool_int,
)
from keel_verifier.checks.signatures import (
    _verify_ed25519,
    _compute_canonical_binding_hash,
    _binding_key_id_from_public_key,
)
from keel_verifier.checks.key_trust import _resolve_trust_key, _key_manifest_source_for_args
from keel_verifier.checks.allowlist import _legacy_dispatch
from keel_verifier.checks.chain_walk import (
    _scope_label,
    _load_audit_export_bundle_for_optional_check,
    _flatten_chain_entries,
)


WALK_UNKNOWN_CLOSURE_FORMAT = "WALK_UNKNOWN_CLOSURE_FORMAT"


def _verify_work_authority_end(context: dict[str, Any], args: argparse.Namespace) -> int | None:
    """Authenticate authority termination separately from execution closure."""
    entry = context["entry"]
    signed = _entry_payload(entry).get("work_authority_ended_event")
    fields = {"version", "project_id", "root_permit_id", "actor_id", "actor_kind",
              "reason_code", "close_request_hash", "ended_at", "released_reservation_count",
              "asserts_business_job_completed", "binding_key_id"}
    if not isinstance(signed, dict) or set(signed) != fields | {"canonical_hash", "signature"}:
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end signed fields missing or unknown")
    root_id = signed.get("root_permit_id")
    if (signed.get("version") != "keel.work_authority_ended.v1"
        or signed.get("asserts_business_job_completed") is not False
        or not isinstance(root_id, str) or not root_id
        or root_id != context.get("record_permit_id")
        or entry.get("chain_scope") != "project:" + str(signed.get("project_id"))
        or (entry.get("project_id") is not None and signed.get("project_id") != entry["project_id"])
        or (entry.get("actor_id") is not None and signed.get("actor_id") != entry["actor_id"])
        or (entry.get("actor_type") is not None and signed.get("actor_kind") != entry["actor_type"])
        or signed.get("actor_kind") not in {"user", "api_key", "service_account", "system"}
        or signed.get("reason_code") not in {"customer_requested", "job_no_longer_authorized", "replaced"}
        or not isinstance(signed.get("close_request_hash"), str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", signed["close_request_hash"]) is None
        or not _is_nonbool_int(signed.get("released_reservation_count"))
        or signed["released_reservation_count"] < 0):
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end identity or lifecycle fields conflict")
    try:
        for field_name in ("project_id", "root_permit_id", "actor_id"):
            uuid.UUID(signed[field_name])
    except (ValueError, TypeError, AttributeError):
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end identifiers are malformed")
    ended_at = _parse_iso_or_none(signed.get("ended_at"))
    event_at = _parse_iso_or_none(entry.get("occurred_at") or entry.get("created_at"))
    if ended_at is None or event_at is None or ended_at > event_at:
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end time conflicts with its governance event")
    digest = _compute_canonical_binding_hash({key: signed[key] for key in fields})
    if signed.get("canonical_hash") != digest:
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end canonical hash mismatch")
    key, _source, error = _resolve_trust_key(
        artifact_pub=None, artifact_key_id=signed["binding_key_id"],
        purpose=PERMIT_BINDING_SIGNING_PURPOSE, expected_public_key=None,
        public_key_url=None, key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=ended_at,
    )
    if error or key is None or _binding_key_id_from_public_key(key) != signed["binding_key_id"]:
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end trusted signing key unavailable")
    if not _verify_ed25519(key, digest.encode("utf-8"), str(signed.get("signature") or "")):
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end signature invalid")
    return None


def _verify_export_closures(
    export_data: bytes,
    args: argparse.Namespace,
    semantics_dispatch: SemanticsDispatch | None = None,
) -> int:
    if semantics_dispatch is None:
        semantics_dispatch = _legacy_dispatch()
    closure_verifiers = semantics_dispatch.closure_verifiers
    bundle, bundle_result = _load_audit_export_bundle_for_optional_check(
        export_data,
        label="VERIFY-CLOSURE",
    )
    if bundle_result is not None:
        return bundle_result
    assert bundle is not None

    contexts, flatten_result = _flatten_chain_entries(bundle)
    if flatten_result is not None:
        return flatten_result
    assert contexts is not None

    closures_checked = 0
    authority_lifecycles_checked = 0
    digest_checks = 0
    dispatch_digest_checks = 0
    dispatch_digest_warnings = 0
    chain_scopes: set[str] = set()
    for context in contexts:
        entry = context["entry"]
        if entry.get("event_type") != "permit.closed":
            continue
        payload = _entry_payload(entry)
        if payload.get("closure_status") == "authority_ended":
            failure = _verify_work_authority_end(context, args)
            if failure is not None:
                return failure
            authority_lifecycles_checked += 1
            continue
        binding_version = payload.get("binding_version")
        verifier = closure_verifiers.get(binding_version)
        if verifier is None:
            return _walk_fail(
                WALK_UNKNOWN_CLOSURE_FORMAT,
                (
                    f"event_id={_entry_id(entry)} "
                    f"permit_id={payload.get('permit_id')} "
                    f"binding_version={binding_version!r}"
                ),
            )
        failure = verifier(closure_context=context, contexts=contexts, args=args)
        if failure is not None:
            return failure
        closures_checked += 1
        chain_scopes.add(_scope_label(entry.get("chain_scope")))
        closure_status = str(payload.get("closure_status") or "").strip().lower()
        if closure_status != CLOSURE_STATUS_MISSING_CLOSURE:
            if _digest_value(payload.get("provider_response_digest_v1")) is not None:
                digest_checks += 1
            if _digest_value(payload.get("client_response_digest_v1")) is not None:
                digest_checks += 1
            if binding_version in {"closure_v2", CLOSURE_RFC8785_BINDING_VERSION}:
                if _digest_value(payload.get("dispatch_request_digest_v1")) is not None:
                    dispatch_digest_checks += 1
                elif closure_status != CLOSURE_STATUS_CLOSED:
                    dispatch_digest_warnings += 1

    print("VERIFY-CLOSURE: VERIFIED")
    print(f"  chain_scopes:        {len(chain_scopes)}")
    print(f"  closures_verified:   {closures_checked}")
    print(f"  authority_lifecycles_verified: {authority_lifecycles_checked} (not execution closure or business completion)")
    print(f"  signature_checks:    {closures_checked} PASS")
    print(f"  digest_checks:       {digest_checks} PASS")
    if dispatch_digest_checks:
        print("  dispatch_digest_check: PASS")
    else:
        print("  dispatch_digest_check: SKIPPED")
    if dispatch_digest_warnings:
        print(f"  dispatch_digest_warnings: {dispatch_digest_warnings}")
    return 0
