"""Key status records and whether the set is complete."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from keel_verifier import strict_json
from keel_verifier.verdicts import ClaimVerdict, verdict_value
from keel_verifier.semantics import SemanticsDispatch
from keel_verifier.checks.constants import (
    PERMIT_BINDING_SIGNING_PURPOSE,
    KEY_STATUS_EVENT_TYPE,
    _SHA256_HEX_RE,
)
from keel_verifier.checks.documents import (
    _parse_iso_or_none,
    _is_nonempty_str,
    _is_uuid_str,
    _is_nonbool_int,
    _exact_keys,
)
from keel_verifier.checks.signatures import _verify_ed25519, _canonical_json, _canonical_json_bytes
from keel_verifier.checks.key_trust import (
    _select_pinned_trust_key,
    _load_key_manifest,
    _pinned_key_manifest_source,
)
from keel_verifier.checks.scope import (
    _key_status_completeness_claim,
    _predicate_hash,
    _adjudicate_checkpoint_scope_state_v1,
)


KEY_STATUS_MANIFEST_TYPE = "permit_v2.key_status_manifest.v1"
KEY_STATUS_MANIFEST_CANONICALIZATION_PROFILE = "keel.canonical_json.payload.v1"
KEY_STATUS_MANIFEST_SCOPES = (
    "operator",
    "buyer_principal",
    "mcp_server",
    "provider_principal",
    "co_signer",
)
LEGACY_KEY_STATUS_MANIFEST_SCOPES = KEY_STATUS_MANIFEST_SCOPES[:-1]
KEY_STATUS_MANIFEST_SIGNED_FIELDS = (
    "manifest_type",
    "canonicalization_profile",
    "computed_at",
    "account_id",
    "key_scopes",
    "keys",
    "signer",
)
KEY_STATUS_MANIFEST_FIELDS = (
    *KEY_STATUS_MANIFEST_SIGNED_FIELDS,
    "manifest_hash",
    "signature",
)
KEY_STATUS_COMPLETENESS_PREDICATE = {
    "version": "keel.scope_predicate.v1",
    "operator": "and",
    "equals": {"event_type": KEY_STATUS_EVENT_TYPE},
    "ranges": {},
}


def _key_status_manifest_hash_from_payload(manifest: Mapping[str, Any]) -> str:
    unsigned = {field: manifest[field] for field in KEY_STATUS_MANIFEST_SIGNED_FIELDS}
    return hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest()


def _key_status_manifest_schema_error(manifest: Any) -> str | None:
    if not _exact_keys(manifest, set(KEY_STATUS_MANIFEST_FIELDS)):
        return "key-status manifest top-level fields do not match v1"
    if manifest.get("manifest_type") != KEY_STATUS_MANIFEST_TYPE:
        return "key-status manifest_type is unsupported"
    if manifest.get("canonicalization_profile") != KEY_STATUS_MANIFEST_CANONICALIZATION_PROFILE:
        return "key-status canonicalization_profile is unsupported"
    if _parse_iso_or_none(manifest.get("computed_at")) is None:
        return "key-status computed_at is missing or malformed"
    if manifest.get("account_id") is not None and not _is_uuid_str(manifest.get("account_id")):
        return "key-status account_id must be a UUID string or null"
    key_scopes = manifest.get("key_scopes")
    if key_scopes not in (
        list(LEGACY_KEY_STATUS_MANIFEST_SCOPES),
        list(KEY_STATUS_MANIFEST_SCOPES),
    ):
        return "key-status key_scopes do not match v1"
    signer = manifest.get("signer")
    if not _exact_keys(signer, {"purpose", "key_id", "algorithm"}):
        return "key-status signer fields do not match v1"
    if signer.get("purpose") != PERMIT_BINDING_SIGNING_PURPOSE:
        return "key-status manifest signer purpose must be permit_binding_signing"
    if signer.get("algorithm") != "ed25519" or not _is_nonempty_str(signer.get("key_id")):
        return "key-status manifest signer is malformed"
    if not _SHA256_HEX_RE.fullmatch(str(manifest.get("manifest_hash") or "")):
        return "key-status manifest_hash must be lowercase sha256 hex"
    if not _is_nonempty_str(manifest.get("signature")):
        return "key-status signature is missing"
    keys = manifest.get("keys")
    if not isinstance(keys, list):
        return "key-status keys must be an array"
    if any(
        isinstance(entry, dict) and entry.get("key_scope") == "co_signer" for entry in keys
    ) and key_scopes != list(KEY_STATUS_MANIFEST_SCOPES):
        return "co-signer key-status entries require the extended key_scopes list"
    for index, entry in enumerate(keys):
        if not isinstance(entry, dict):
            return f"key-status keys[{index}] must be an object"
        base_required = {
            "account_id",
            "key_scope",
            "key_id",
            "algorithm",
            "public_key",
            "status",
            "valid_from",
            "valid_until",
            "revoked_at",
            "compromised_at",
            "metadata",
            "event_refs",
            "principal",
        }
        co_signer_required = {
            "account_id",
            "key_scope",
            "key_id",
            "credential_id",
            "public_key_cose",
            "cose_alg",
            "rp_id",
            "allowed_origins",
            "custody_tier",
            "status",
            "valid_from",
            "valid_until",
            "revoked_at",
            "compromised_at",
            "aaguid",
            "attestation_format",
            "attestation_statement",
            "backup_eligible",
            "backup_state",
            "metadata",
            "event_refs",
            "principal",
        }
        is_co_signer = entry.get("key_scope") == "co_signer"
        required = co_signer_required if is_co_signer else base_required
        # Protected registration manifests omit both identifying attestation fields.
        allowed_shapes = [required]
        if is_co_signer:
            allowed_shapes.append(required - {"aaguid", "attestation_statement"})
        if set(entry) not in allowed_shapes:
            return f"key-status keys[{index}] fields do not match v1"
        if not _is_uuid_str(entry.get("account_id")):
            return f"key-status keys[{index}].account_id must be a UUID string"
        if entry.get("key_scope") not in KEY_STATUS_MANIFEST_SCOPES:
            return f"key-status keys[{index}].key_scope is unsupported"
        key_id = str(entry.get("key_id") or "")
        if is_co_signer:
            if not re.fullmatch(r"sha256:[a-f0-9]{64}", key_id):
                return f"key-status keys[{index}].key_id must be a sha256 COSE fingerprint"
            if not all(
                _is_nonempty_str(entry.get(field))
                for field in ("credential_id", "public_key_cose", "rp_id")
            ):
                return f"key-status keys[{index}] co-signer key material is malformed"
            if isinstance(entry.get("cose_alg"), bool) or not isinstance(
                entry.get("cose_alg"), int
            ):
                return f"key-status keys[{index}].cose_alg must be an integer"
            if entry.get("custody_tier") != "human_passkey":
                return f"key-status keys[{index}].custody_tier is unsupported"
            origins = entry.get("allowed_origins")
            if (
                not isinstance(origins, list)
                or not origins
                or not all(_is_nonempty_str(origin) for origin in origins)
            ):
                return f"key-status keys[{index}].allowed_origins must be non-empty"
        else:
            if not _SHA256_HEX_RE.fullmatch(key_id):
                return f"key-status keys[{index}].key_id must be lowercase sha256 hex"
            if entry.get("algorithm") != "ed25519" or not _is_nonempty_str(
                entry.get("public_key")
            ):
                return f"key-status keys[{index}] public key is malformed"
        status = entry.get("status")
        if status not in {"active", "revoked", "compromised"}:
            return f"key-status keys[{index}].status is unsupported"
        if _parse_iso_or_none(entry.get("valid_from")) is None:
            return f"key-status keys[{index}].valid_from is malformed"
        for optional_time in ("valid_until", "revoked_at", "compromised_at"):
            if (
                entry.get(optional_time) is not None
                and _parse_iso_or_none(entry.get(optional_time)) is None
            ):
                return f"key-status keys[{index}].{optional_time} is malformed"
        if status == "revoked" and entry.get("revoked_at") is None:
            return f"key-status keys[{index}] revoked status requires revoked_at"
        if status == "compromised" and entry.get("compromised_at") is None:
            return f"key-status keys[{index}] compromised status requires compromised_at"
        if not isinstance(entry.get("event_refs"), list):
            return f"key-status keys[{index}].event_refs must be an array"
        if not isinstance(entry.get("metadata"), dict) or not isinstance(
            entry.get("principal"), dict
        ):
            return f"key-status keys[{index}].metadata and principal must be objects"
        for ref_index, ref in enumerate(entry["event_refs"]):
            if not _exact_keys(
                ref, {"event_type", "event_id", "record_hash", "sequence_number", "status"}
            ):
                return f"key-status keys[{index}].event_refs[{ref_index}] fields do not match v1"
            if ref.get("event_type") != KEY_STATUS_EVENT_TYPE:
                return f"key-status keys[{index}].event_refs[{ref_index}].event_type is unsupported"
            if not _is_nonempty_str(ref.get("event_id")) or not _SHA256_HEX_RE.fullmatch(
                str(ref.get("record_hash") or "")
            ):
                return f"key-status keys[{index}].event_refs[{ref_index}] identity fields are malformed"
            if not _is_nonbool_int(ref.get("sequence_number")) or int(ref["sequence_number"]) < 1:
                return f"key-status keys[{index}].event_refs[{ref_index}].sequence_number must be positive"
            if ref.get("status") not in {"revoked", "compromised"}:
                return f"key-status keys[{index}].event_refs[{ref_index}].status is unsupported"
    return None


def _verify_key_status_manifest_signature(
    manifest: Mapping[str, Any],
    *,
    pinned_key_manifest_source: str | None,
) -> tuple[bool, str | None]:
    computed_at = _parse_iso_or_none(manifest.get("computed_at"))
    if computed_at is None:
        return False, "key-status computed_at is missing or malformed"
    recomputed = _key_status_manifest_hash_from_payload(manifest)
    if recomputed != manifest.get("manifest_hash"):
        return False, "key-status manifest_hash does not match signed fields"
    source = pinned_key_manifest_source or _pinned_key_manifest_source()
    if source is None:
        return False, "no pinned trust root available for key-status manifest"
    try:
        trust_entries = _load_key_manifest(source)
    except Exception as exc:
        return False, f"could not load pinned trust root: {exc}"
    signer = manifest["signer"]
    public_key, error = _select_pinned_trust_key(
        trust_entries,
        key_id=str(signer["key_id"]),
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        signing_time=computed_at,
    )
    if public_key is None:
        return False, error or "key-status signer is not pinned"
    if not _verify_ed25519(public_key, recomputed.encode("utf-8"), str(manifest["signature"])):
        return False, "key-status manifest signature does not verify"
    return True, None


def _flatten_key_status_event_refs(manifest: Mapping[str, Any]) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    for entry in manifest.get("keys", []):
        if not isinstance(entry, dict):
            continue
        for ref in entry.get("event_refs", []):
            if isinstance(ref, dict):
                refs.append(ref)
    return refs


def _find_key_status_entry(
    manifest: Mapping[str, Any],
    *,
    account_id: str,
    key_scope: str,
    key_id: str,
) -> dict[str, Any] | None:
    for entry in manifest.get("keys", []):
        if not isinstance(entry, dict):
            continue
        if (
            entry.get("account_id") == account_id
            and entry.get("key_scope") == key_scope
            and entry.get("key_id") == key_id
        ):
            return entry
    return None


def _key_status_predicate_for_head(head_sequence: int) -> dict[str, Any]:
    predicate = strict_json.loads(_canonical_json(KEY_STATUS_COMPLETENESS_PREDICATE))
    predicate["ranges"] = {"sequence_number": {"gte": 0, "lte": head_sequence}}
    return predicate


def _key_status_scope_commitment(
    sidecar: Mapping[str, Any],
    *,
    head_sequence: int,
) -> Mapping[str, Any] | None:
    expected_hash = _predicate_hash(_key_status_predicate_for_head(head_sequence))
    for commitment in sidecar.get("scope_commitments", []):
        if not isinstance(commitment, dict):
            continue
        if commitment.get("predicate_value_hash") == expected_hash:
            return commitment
    return None


def _key_status_subject_error(subject: Any) -> str | None:
    if not isinstance(subject, Mapping):
        return "key-status subject is missing"
    required = {
        "account_id",
        "key_scope",
        "key_id",
        "comparison_instant",
        "comparison_instant_source",
    }
    if not required <= set(subject):
        return "key-status subject is missing required fields"
    if not _is_uuid_str(subject.get("account_id")):
        return "key-status subject account_id must be a UUID string"
    if not all(_is_nonempty_str(subject.get(field)) for field in ("key_scope", "key_id")):
        return "key-status subject identity fields are malformed"
    if subject.get("key_scope") not in KEY_STATUS_MANIFEST_SCOPES:
        return "key-status subject key_scope is unsupported"
    if not _SHA256_HEX_RE.fullmatch(str(subject.get("key_id") or "")):
        return "key-status subject key_id must be lowercase sha256 hex"
    if subject.get("comparison_instant_source") != "signed_bytes":
        return "key-status comparison_instant must be resolved from signed bytes"
    if _parse_iso_or_none(subject.get("comparison_instant")) is None:
        return "key-status comparison_instant is malformed"
    expected_status = subject.get("expected_status", "revoked")
    if expected_status not in {"revoked", "not_revoked"}:
        return "key-status expected_status is unsupported"
    return None


def _adjudicate_key_status_completeness_v1(
    *,
    key_status_manifest: dict[str, Any] | None,
    subject: Mapping[str, Any] | None,
    sidecar: dict[str, Any] | None,
    checkpoint: dict[str, Any] | None,
    pinned_key_manifest_source: str | None = None,
    semantics_dispatch: SemanticsDispatch | None = None,
) -> ClaimVerdict:
    subject_error = _key_status_subject_error(subject)
    if subject_error is not None:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_SUBJECT_MISSING",
            message=subject_error,
        )
    assert subject is not None
    comparison_instant = _parse_iso_or_none(subject.get("comparison_instant"))
    assert comparison_instant is not None

    if key_status_manifest is None or not isinstance(key_status_manifest, dict):
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_MANIFEST_MISSING",
            message="key-status manifest evidence is absent",
        )
    schema_error = _key_status_manifest_schema_error(key_status_manifest)
    if schema_error is not None:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_MANIFEST_INVALID",
            message=schema_error,
        )
    signature_ok, signature_error = _verify_key_status_manifest_signature(
        key_status_manifest,
        pinned_key_manifest_source=pinned_key_manifest_source,
    )
    if not signature_ok:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_MANIFEST_SIGNATURE_INVALID",
            message=signature_error or "key-status manifest signature is invalid",
        )

    computed_at = _parse_iso_or_none(key_status_manifest["computed_at"])
    assert computed_at is not None
    if computed_at <= comparison_instant:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_STALE_MANIFEST",
            message="key-status manifest computed_at must be strictly after comparison_instant",
        )
    manifest_account_id = key_status_manifest.get("account_id")
    if manifest_account_id is not None and manifest_account_id != subject["account_id"]:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_SUBJECT_MISMATCH",
            message="key-status manifest account_id does not match subject account_id",
        )

    scope_result = _adjudicate_checkpoint_scope_state_v1(
        sidecar,
        checkpoint=checkpoint,
        key_manifest_source=pinned_key_manifest_source or _pinned_key_manifest_source(),
        semantics_dispatch=semantics_dispatch,
    )
    if scope_result.claim.aggregate_verdict != verdict_value("supported"):
        return _key_status_completeness_claim(
            subject=subject,
            verdict=scope_result.claim.aggregate_verdict,
            reason_code=scope_result.claim.reason_code
            or "KEY_STATUS_COMPLETENESS_SCOPE_STATE_UNSUPPORTED",
            message=scope_result.claim.message
            or "checkpoint.scope_state.v1 did not support key-status completeness",
            evidence=["checkpoint.scope_state.v1", "key_status_manifest"],
        )
    assert sidecar is not None and checkpoint is not None
    chain_heads = checkpoint.get("chain_heads") if isinstance(checkpoint, dict) else {}
    head = chain_heads.get(sidecar.get("chain_scope")) if isinstance(chain_heads, dict) else None
    head_sequence = head.get("sequence_number") if isinstance(head, dict) else None
    if not _is_nonbool_int(head_sequence) or int(head_sequence) < 0:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_SCOPE_BOUNDARY_INVALID",
            message="checkpoint head sequence_number is malformed",
        )
    commitment = _key_status_scope_commitment(sidecar, head_sequence=int(head_sequence))
    if commitment is None:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_SCOPE_COMMITMENT_MISSING",
            message="scope-state sidecar has no [0, head] key.status.v1 commitment",
        )

    event_refs = _flatten_key_status_event_refs(key_status_manifest)
    seen_refs: set[tuple[str, str]] = set()
    for ref in event_refs:
        seq = ref.get("sequence_number")
        if not _is_nonbool_int(seq) or int(seq) < 1 or int(seq) > int(head_sequence):
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_EVENT_REF_OUT_OF_SCOPE",
                message="key-status event_ref sequence_number is outside [1, checkpoint head]",
            )
        identity = (str(ref.get("event_id")), str(ref.get("record_hash")))
        if identity in seen_refs:
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_EVENT_REF_DUPLICATE",
                message="key-status manifest contains duplicate event_refs",
            )
        seen_refs.add(identity)

    matching_count = commitment.get("matching_count")
    if not _is_nonbool_int(matching_count) or int(matching_count) != len(event_refs):
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_EVENT_REF_COUNT_MISMATCH",
            message="key-status manifest event_refs do not match scope-state key.status.v1 count",
        )

    entry = _find_key_status_entry(
        key_status_manifest,
        account_id=str(subject["account_id"]),
        key_scope=str(subject["key_scope"]),
        key_id=str(subject["key_id"]),
    )
    if entry is None:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_KEY_MISSING",
            message="key-status manifest has no entry for the subject key",
        )
    expected_status = subject.get("expected_status", "revoked")
    if expected_status == "revoked":
        if entry.get("status") != "revoked":
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_STATUS_NOT_REVOKED",
                message="subject key status is not revoked in the signed key-status manifest",
            )
        revoked_at = _parse_iso_or_none(entry.get("revoked_at"))
        if revoked_at is None or revoked_at > comparison_instant:
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_REVOKED_AFTER_COMPARISON",
                message="subject key was not revoked at or before the signed comparison instant",
            )
        subject_refs = [
            ref
            for ref in entry.get("event_refs", [])
            if isinstance(ref, dict) and ref.get("status") == "revoked"
        ]
        if not subject_refs:
            return _key_status_completeness_claim(
                subject=subject,
                verdict="insufficient_evidence",
                reason_code="KEY_STATUS_COMPLETENESS_EVENT_REF_MISSING",
                message="revoked subject key has no key.status.v1 event_ref",
            )
    else:
        terminal_times = [
            parsed
            for field in ("revoked_at", "compromised_at")
            if (parsed := _parse_iso_or_none(entry.get(field))) is not None
        ]
        if any(terminal_time <= comparison_instant for terminal_time in terminal_times):
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_TERMINAL_STATUS_AT_COMPARISON",
                message="subject key was revoked or compromised at or before the signed comparison instant",
            )

    return _key_status_completeness_claim(
        subject=subject,
        verdict="supported",
        reason_code="KEY_STATUS_COMPLETENESS_SUPPORTED",
        message="signed key-status manifest is fresh, pinned, and complete against checkpoint scope-state count",
    )
