"""Voice session attestations."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from keel_verifier.checks.documents import _parse_iso_or_none
from keel_verifier.checks.signatures import _verify_ed25519
from keel_verifier.checks.key_trust import (
    _signed_key_manifest_trust_root,
    _select_pinned_trust_key,
    _load_key_manifest,
    _resolve_trust_key,
    _pinned_key_manifest_source,
)
from keel_verifier.checks.tsa import (
    _default_tsa_trust,
    _build_tsa_trust_report,
    _tsa_chain_is_validated,
)


VOICE_ATTESTATION_ARTIFACT_SCHEMA = "keel.voice.attestation.phase_a"
VOICE_ATTESTATION_ARTIFACT_VERSION_BY_SCHEMA = {
    1: "1.0.0",
    3: "1.2.0",
    4: "1.3.0",
}
SUPPORTED_VOICE_ATTESTATION_SCHEMA_VERSIONS = frozenset(
    VOICE_ATTESTATION_ARTIFACT_VERSION_BY_SCHEMA
)
VOICE_ATTESTATION_CANONICALIZATION_PROFILE = "keel.canonical_json.attestation_artifact.v1"
VOICE_ATTESTATION_CHAIN_GENESIS_HASH = (
    "sha256:" + hashlib.sha256(b"keel-voice-session-artifact-chain-genesis-v1").hexdigest()
)
_VOICE_ATTESTATION_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


# ─── Programmatic and legacy checkpoint API ─────────────────────────


def _voice_attestation_check(
    name: str,
    ok: bool,
    reason: str,
    **detail: Any,
) -> dict[str, Any]:
    if ok:
        return {"name": name, "result": "pass", **detail}
    return {"name": name, "result": "fail", "reason": reason, **detail}


def _voice_attestation_canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _voice_attestation_sha256_prefixed(value: bytes) -> str:
    return f"sha256:{hashlib.sha256(value).hexdigest()}"


def _voice_attestation_signature_payload(
    artifact: Mapping[str, Any],
) -> dict[str, Any]:
    payload = dict(artifact)
    payload.pop("signatures", None)
    return payload


def _voice_attestation_chain_entry_hash(entry: Mapping[str, Any]) -> str:
    material = dict(entry)
    material.pop("content_hash", None)
    return _voice_attestation_sha256_prefixed(_voice_attestation_canonical_json_bytes(material))


def _is_voice_attestation_artifact(value: Any) -> bool:
    return isinstance(value, dict) and isinstance(
        value.get("verifier_compatibility"),
        dict,
    )


def _voice_attestation_v4_identity_error(artifact: Mapping[str, Any]) -> str | None:
    """Schema v4 (artifact 1.3.0) keeps erasable identity out of the artifact.

    The session names its subject only through ``evidence_subject_ref`` and each
    permit carries ``custom_metadata_hash`` in place of the v3 ``custom_metadata``.
    """
    metadata = artifact.get("session_metadata")
    if not isinstance(metadata, Mapping) or "evidence_subject_ref" not in metadata:
        return "schema v4 session_metadata must carry evidence_subject_ref"
    subject_ref = metadata.get("evidence_subject_ref")
    if subject_ref is not None and (not isinstance(subject_ref, str) or not subject_ref):
        return "schema v4 session_metadata.evidence_subject_ref is invalid"
    permits = artifact.get("permits")
    if not isinstance(permits, Mapping):
        return "schema v4 permits must be an object"
    parent = permits.get("parent_session_permit")
    children = permits.get("child_tool_call_permits")
    if not isinstance(children, list):
        return "schema v4 permits.child_tool_call_permits must be an array"
    entries = ([] if parent is None else [parent]) + children
    for permit in entries:
        if not isinstance(permit, Mapping):
            return "schema v4 permit entry is invalid"
        if "custom_metadata" in permit:
            return "schema v4 permit embeds custom_metadata"
        if "custom_metadata_hash" not in permit:
            return "schema v4 permit must carry custom_metadata_hash"
        metadata_hash = permit.get("custom_metadata_hash")
        if metadata_hash is not None and (
            not isinstance(metadata_hash, str)
            or not _VOICE_ATTESTATION_SHA256_RE.fullmatch(metadata_hash)
        ):
            return "schema v4 permit custom_metadata_hash is invalid"
    return None


def _verify_voice_attestation_schema(artifact: Mapping[str, Any]) -> dict[str, Any]:
    schema_version = artifact.get("schema_version")
    expected_artifact_version = VOICE_ATTESTATION_ARTIFACT_VERSION_BY_SCHEMA.get(schema_version)
    supported = (
        # v1 is the original voice-session artifact with embedded canonical payloads;
        # v3 is the hash-only materialization; v4 is v3 with erasable identity
        # (evidence_subject_ref, permit custom_metadata_hash). All use the same
        # signature and chain hash primitives, but their artifact versions differ.
        expected_artifact_version is not None
        and artifact.get("artifact_version") == expected_artifact_version
        and artifact.get("schema") == VOICE_ATTESTATION_ARTIFACT_SCHEMA
        and schema_version in SUPPORTED_VOICE_ATTESTATION_SCHEMA_VERSIONS
        and artifact.get("canonicalization_profile") == VOICE_ATTESTATION_CANONICALIZATION_PROFILE
    )
    if supported and schema_version == 4:
        identity_error = _voice_attestation_v4_identity_error(artifact)
        if identity_error is not None:
            return _voice_attestation_check("artifact_schema", False, identity_error)
    return _voice_attestation_check(
        "artifact_schema",
        supported,
        "unsupported voice-session attestation schema/version",
    )


def _verify_voice_attestation_signature(
    artifact: Mapping[str, Any],
    *,
    public_key: str | None,
    public_key_url: str | None,
    key_manifest: str | None,
    self_attested: bool,
) -> dict[str, Any]:
    signatures = artifact.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return _voice_attestation_check("issuer_signature", False, "missing signatures")

    canonical = _voice_attestation_canonical_json_bytes(
        _voice_attestation_signature_payload(artifact)
    )
    content_hash = _voice_attestation_sha256_prefixed(canonical)
    for entry in signatures:
        if not isinstance(entry, Mapping):
            continue
        if str(entry.get("algorithm") or "").lower() != "ed25519":
            continue
        if entry.get("content_hash") not in (None, content_hash):
            continue
        embedded_key = entry.get("public_key")
        signature = entry.get("signature")
        key_id = entry.get("key_id")
        if not isinstance(signature, str):
            continue
        if key_manifest is not None and public_key is None and public_key_url is None:
            # issued_at is covered by the signature; signatures[].signed_at is not.
            signing_time = _parse_iso_or_none(artifact.get("issued_at"))
            if not isinstance(key_id, str) or signing_time is None:
                continue
            try:
                trusted_key, error = _select_pinned_trust_key(
                    _load_key_manifest(key_manifest),
                    key_id=key_id,
                    purpose="export_signing",
                    signing_time=signing_time,
                )
            except Exception:
                continue
            trust_source = f"key manifest ({key_manifest})"
        else:
            trusted_key, trust_source, error = _resolve_trust_key(
                artifact_pub=embedded_key if self_attested and isinstance(embedded_key, str) else None,
                artifact_key_id=key_id if isinstance(key_id, str) else None,
                purpose="export_signing",
                expected_public_key=public_key,
                public_key_url=public_key_url,
                key_manifest_source=None,
            )
        if error is not None or trusted_key is None:
            continue
        if embedded_key is not None and (
            not isinstance(embedded_key, str)
            or embedded_key.removeprefix("ed25519:") != trusted_key.removeprefix("ed25519:")
        ):
            continue
        if _verify_ed25519(trusted_key, canonical, signature):
            return {
                "name": "issuer_signature",
                "result": "pass",
                "key_id": entry.get("key_id"),
                "key_purpose": "export_signing",
                "public_key": trusted_key,
                "trust_source": trust_source,
                "self_attested": trust_source.startswith("self-attested"),
                "content_hash": content_hash,
            }

    return _voice_attestation_check(
        "issuer_signature",
        False,
        "no trusted valid Ed25519 signature over canonical artifact bytes",
    )


def _verify_voice_attestation_chain_v1(artifact: Mapping[str, Any]) -> dict[str, Any]:
    chain = artifact.get("chain")
    if not isinstance(chain, list):
        return _voice_attestation_check("chain_integrity", False, "chain must be an array")

    previous = VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    last_hash = VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    last_artifact_sequence = 0
    for index, item in enumerate(chain, start=1):
        if not isinstance(item, Mapping):
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} invalid",
            )
        if item.get("previous_content_hash") != previous:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} previous_content_hash mismatch",
            )
        artifact_sequence = item.get("artifact_sequence")
        if not isinstance(artifact_sequence, int) or artifact_sequence <= last_artifact_sequence:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} artifact_sequence is not strictly increasing",
            )
        recomputed = _voice_attestation_chain_entry_hash(item)
        if item.get("content_hash") != recomputed:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} content_hash mismatch",
            )
        previous = recomputed
        last_hash = recomputed
        last_artifact_sequence = artifact_sequence

    head = artifact.get("chain_head")
    if not isinstance(head, Mapping):
        return _voice_attestation_check("chain_integrity", False, "chain_head missing")
    if head.get("content_hash") != last_hash:
        return _voice_attestation_check(
            "chain_integrity",
            False,
            "chain_head hash mismatch",
        )
    if int(head.get("event_count") or 0) != len(chain):
        return _voice_attestation_check(
            "chain_integrity",
            False,
            "chain_head event_count mismatch",
        )
    return {
        "name": "chain_integrity",
        "result": "pass",
        "events_verified": len(chain),
    }


def _voice_attestation_v4_wire_binding_error(item: Mapping[str, Any]) -> str | None:
    """Optional v4 binding of a verified voice atom to its accepted wire form."""
    has_hash = "voice_wire_event_hash" in item
    has_key = "voice_verified_key_id" in item
    if not has_hash and not has_key:
        return None
    if not (has_hash and has_key):
        return "voice_wire_event_hash and voice_verified_key_id must appear together"
    wire_hash = item.get("voice_wire_event_hash")
    if not isinstance(wire_hash, str) or not _VOICE_ATTESTATION_SHA256_RE.fullmatch(wire_hash):
        return "voice_wire_event_hash is invalid"
    key_id = item.get("voice_verified_key_id")
    if not isinstance(key_id, str) or not key_id:
        return "voice_verified_key_id is invalid"
    return None


def _verify_voice_attestation_chain_v3(artifact: Mapping[str, Any]) -> dict[str, Any]:
    return _verify_voice_attestation_chain_hash_only(artifact, schema_version=3)


def _verify_voice_attestation_chain_v4(artifact: Mapping[str, Any]) -> dict[str, Any]:
    return _verify_voice_attestation_chain_hash_only(artifact, schema_version=4)


def _verify_voice_attestation_chain_hash_only(
    artifact: Mapping[str, Any],
    *,
    schema_version: int,
) -> dict[str, Any]:
    chain = artifact.get("chain")
    if not isinstance(chain, list):
        return _voice_attestation_check("chain_integrity", False, "chain must be an array")

    previous = VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    last_hash = VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    last_artifact_sequence = 0
    for index, item in enumerate(chain, start=1):
        if not isinstance(item, Mapping):
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} invalid",
            )
        if "canonicalized_payload" in item:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} embeds payload material in schema v{schema_version}",
            )
        if schema_version >= 4:
            wire_error = _voice_attestation_v4_wire_binding_error(item)
            if wire_error is not None:
                return _voice_attestation_check(
                    "chain_integrity",
                    False,
                    f"chain entry {index} {wire_error}",
                )
        if item.get("payload_materialization") != "hash_only":
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} payload_materialization must be hash_only",
            )
        payload_hash = item.get("canonicalized_payload_hash")
        if not isinstance(payload_hash, str) or not payload_hash.startswith("sha256:"):
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} canonicalized_payload_hash is invalid",
            )
        if item.get("previous_content_hash") != previous:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} previous_content_hash mismatch",
            )
        artifact_sequence = item.get("artifact_sequence")
        if not isinstance(artifact_sequence, int) or artifact_sequence <= last_artifact_sequence:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} artifact_sequence is not strictly increasing",
            )
        recomputed = _voice_attestation_chain_entry_hash(item)
        if item.get("content_hash") != recomputed:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} content_hash mismatch",
            )
        previous = recomputed
        last_hash = recomputed
        last_artifact_sequence = artifact_sequence

    head = artifact.get("chain_head")
    if not isinstance(head, Mapping):
        return _voice_attestation_check("chain_integrity", False, "chain_head missing")
    if head.get("content_hash") != last_hash:
        return _voice_attestation_check(
            "chain_integrity",
            False,
            "chain_head hash mismatch",
        )
    if int(head.get("event_count") or 0) != len(chain):
        return _voice_attestation_check(
            "chain_integrity",
            False,
            "chain_head event_count mismatch",
        )
    return {
        "name": "chain_integrity",
        "result": "pass",
        "events_verified": len(chain),
    }


def _verify_voice_attestation_chain(artifact: Mapping[str, Any]) -> dict[str, Any]:
    schema_version = artifact.get("schema_version")
    if schema_version == 1:
        return _verify_voice_attestation_chain_v1(artifact)
    if schema_version == 3:
        return _verify_voice_attestation_chain_v3(artifact)
    if schema_version == 4:
        return _verify_voice_attestation_chain_v4(artifact)
    return _voice_attestation_check(
        "chain_integrity",
        False,
        "unsupported voice-session attestation schema/version",
    )


def _verify_voice_attestation_policy_snapshot_hash(
    artifact: Mapping[str, Any],
) -> dict[str, Any]:
    metadata = artifact.get("session_metadata")
    snapshot = artifact.get("policy_snapshot")
    if not isinstance(metadata, Mapping) or not isinstance(snapshot, Mapping):
        return _voice_attestation_check(
            "policy_snapshot_hash",
            False,
            "policy snapshot missing",
        )

    embedded = dict(snapshot)
    embedded.pop("snapshot_id", None)
    embedded.pop("snapshot_hash", None)
    computed = hashlib.sha256(_voice_attestation_canonical_json_bytes(embedded)).hexdigest()
    expected = str(metadata.get("policy_snapshot_hash") or "").strip().lower()
    if computed != expected:
        return _voice_attestation_check(
            "policy_snapshot_hash",
            False,
            "embedded policy_snapshot hash does not match session metadata",
            computed=f"sha256:{computed}",
            expected=f"sha256:{expected}" if expected else None,
        )
    return {
        "name": "policy_snapshot_hash",
        "result": "pass",
        "policy_snapshot_hash": f"sha256:{expected}",
    }


def _voice_attestation_receipts(artifact: Mapping[str, Any]) -> list[dict[str, Any]]:
    receipts: list[dict[str, Any]] = []
    raw_receipts = artifact.get("timestamp_receipts")
    if isinstance(raw_receipts, list):
        receipts.extend(receipt for receipt in raw_receipts if isinstance(receipt, dict))
    single = artifact.get("rfc3161_timestamp_receipt")
    if isinstance(single, dict) and single not in receipts:
        receipts.insert(0, single)
    return receipts


def _verify_voice_attestation_timestamp_receipt(
    artifact: Mapping[str, Any],
    *,
    check_tsa: bool,
) -> dict[str, Any]:
    receipts = _voice_attestation_receipts(artifact)
    if not receipts:
        return _voice_attestation_check(
            "rfc3161_timestamp_receipt",
            False,
            "missing RFC 3161 timestamp receipt",
        )
    if not check_tsa:
        return {
            "name": "rfc3161_timestamp_receipt",
            "result": "pass",
            "checked": False,
            "receipts_verified": 0,
        }

    project_head = artifact.get("project_chain_head")
    project_head_hash = (
        project_head.get("content_hash") if isinstance(project_head, Mapping) else None
    )
    if not isinstance(project_head_hash, str) or not project_head_hash.startswith("sha256:"):
        return _voice_attestation_check(
            "rfc3161_timestamp_receipt", False, "project_chain_head content_hash missing",
        )
    verified = 0
    trust_reports = []
    for index, receipt in enumerate(receipts, start=1):
        request_hash = str(receipt.get("request_hash") or "").strip()
        response_b64 = receipt.get("tsa_response_base64")
        covers_hash = receipt.get("covers_chain_head_hash")
        if not request_hash.startswith("sha256:") or not isinstance(response_b64, str):
            return _voice_attestation_check(
                "rfc3161_timestamp_receipt",
                False,
                f"receipt {index} is incomplete",
            )
        if project_head_hash is not None and request_hash != project_head_hash:
            return _voice_attestation_check(
                "rfc3161_timestamp_receipt",
                False,
                f"receipt {index} request_hash does not match project_chain_head",
            )
        if covers_hash is not None and covers_hash != request_hash:
            return _voice_attestation_check(
                "rfc3161_timestamp_receipt",
                False,
                f"receipt {index} covers_chain_head_hash does not match request_hash",
            )
        trust = _build_tsa_trust_report(
            [{"receipt_b64": response_b64, "provider": receipt.get("provider")}],
            request_hash.removeprefix("sha256:"),
            ca_bundle_path=None,
        )
        if not _tsa_chain_is_validated(trust):
            reasons = "; ".join(
                str(item.get("verification_error") or item.get("reason_code"))
                for item in trust["receipts"]
            )
            return _voice_attestation_check(
                "rfc3161_timestamp_receipt",
                False,
                f"receipt {index}: TSA authenticity not validated: {reasons}",
                tsa_trust=trust,
            )
        trust_reports.append(trust)
        verified += 1

    return {
        "name": "rfc3161_timestamp_receipt",
        "result": "pass",
        "checked": True,
        "receipts_verified": verified,
        "tsa_trust": {
            **trust_reports[0],
            "receipts": [item for report in trust_reports for item in report["receipts"]],
        },
    }


def verify_attestation_artifact(
    artifact: Mapping[str, Any],
    *,
    public_key: str | None = None,
    public_key_url: str | None = None,
    key_manifest: str | None = None,
    self_attested: bool = False,
    check_tsa: bool = True,
    trust_root: str | None = None,
) -> dict[str, Any]:
    """Verify a voice artifact against independent issuer and TSA trust.

    Explicit self-attestation proves internal consistency only. Disabling TSA
    checks does not authenticate the artifact's timestamp.
    """
    with _signed_key_manifest_trust_root(trust_root):
        if not (key_manifest or self_attested or public_key or public_key_url):
            key_manifest = _pinned_key_manifest_source()
        signature_check = _verify_voice_attestation_signature(
            artifact, public_key=public_key, public_key_url=public_key_url,
            key_manifest=key_manifest, self_attested=self_attested,
        )
    timestamp_check = _verify_voice_attestation_timestamp_receipt(artifact, check_tsa=check_tsa)
    checks = [
        _verify_voice_attestation_schema(artifact),
        signature_check,
        _verify_voice_attestation_chain(artifact),
        _verify_voice_attestation_policy_snapshot_hash(artifact),
        timestamp_check,
    ]
    failed = [check for check in checks if check.get("result") != "pass"]
    metadata = artifact.get("session_metadata")
    chain_head = artifact.get("chain_head")
    return {
        "verdict": "fail" if failed else "pass",
        "self_attested": signature_check.get("self_attested", False),
        "trust_source": signature_check.get("trust_source"),
        "public_key": signature_check.get("public_key"),
        "key_id": signature_check.get("key_id"),
        "tsa_trust": timestamp_check.get("tsa_trust", _default_tsa_trust()),
        "schema": artifact.get("schema"),
        "session_id": (
            metadata.get("session_id")
            if isinstance(metadata, Mapping) and isinstance(metadata.get("session_id"), str)
            else None
        ),
        "checks": checks,
        "failed_checks": failed,
        "head_hash": (
            chain_head.get("content_hash")
            if isinstance(chain_head, Mapping) and isinstance(chain_head.get("content_hash"), str)
            else None
        ),
        "head_sequence": (
            chain_head.get("sequence")
            if isinstance(chain_head, Mapping) and isinstance(chain_head.get("sequence"), int)
            else None
        ),
    }
