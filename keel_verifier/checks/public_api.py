"""The functions other programs call."""

from __future__ import annotations

import argparse
import hashlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import rfc8785

from keel_verifier import strict_json
from keel_verifier.verdicts import verdict_value
from keel_verifier.checks.constants import (
    PERMIT_OPERATOR_APPROVAL_CLAIM_NAME,
    PERMIT_COUNTER_SIGNATURE_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTATION_CLAIM_NAME,
    PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME,
    PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME,
    PERMIT_OPERATOR_APPROVED_CLAIM_NAME,
    PERMIT_COUNTER_SIGNED_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTED_CLAIM_NAME,
)
from keel_verifier.checks.documents import _parse_iso_or_none, _is_uuid_text, _is_nonempty_str
from keel_verifier.checks.signatures import (
    _verify_ed25519,
    _canonical_json_bytes,
    _binding_key_id_from_public_key,
)
from keel_verifier.checks.key_trust import (
    _signed_key_manifest_trust_root,
    _key_source_options,
    _bundled_key_manifest_source,
    _cached_key_manifest_source,
    _pinned_key_manifest_source,
)
from keel_verifier.checks.tsa import _tsa_chain_is_validated
from keel_verifier.checks.checkpoint import (
    VerifyResult,
    _checkpoint_artifact_dict,
    _attach_artifact_ref,
    verify_checkpoint,
)
from keel_verifier.checks.chain_walk import _walk_export_events
from keel_verifier.checks.permit_decision import _adjudicate_permit_decision_v1
from keel_verifier.checks.export_closures import _verify_export_closures
from keel_verifier.checks.permit_v2_slots import (
    PERMIT_V2_OPERATOR_APPROVAL_SPEC,
    PERMIT_V2_COUNTER_SIGNATURE_SPEC,
    PERMIT_V2_AUDIT_ATTESTATION_SPEC,
    PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
    PERMIT_V2_COUNTER_SIGNATURE_V2_SPEC,
    PERMIT_V2_AUDIT_ATTESTATION_V2_SPEC,
    PERMIT_V2_LEGACY_OPERATOR_APPROVED_SPEC,
    PERMIT_V2_LEGACY_COUNTER_SIGNED_SPEC,
    PERMIT_V2_LEGACY_AUDIT_ATTESTED_SPEC,
    _adjudicate_permit_v2_signature_slot,
)
from keel_verifier.checks.export import verify_export_structured
from keel_verifier.checks.delegation import _load_json_evidence
from keel_verifier.checks.voice import _is_voice_attestation_artifact, verify_attestation_artifact


def verify_scope_faithfulness_claim(
    *,
    export_file: str,
    manifest: str,
    sidecar: str | None = None,
    checkpoint: str | None = None,
    key_manifest: str | None = None,
    trust_root: str | None = None,
) -> dict[str, Any]:
    args = argparse.Namespace(
        trust_root=trust_root,
        export_file=export_file,
        manifest=manifest,
        sidecar=sidecar,
        checkpoint=checkpoint,
        key_manifest=key_manifest,
        key_manifest_url=None,
        expected_public_key=None,
        public_key=None,
        self_attested=False,
        offline=False,
        allow_unsigned=False,
        walk_events=False,
        verify_closure=False,
        as_json=True,
    )
    report = verify_export_structured(args)
    scope_claims = [
        claim.to_dict()
        for claim in report.claims
        if claim.name
        in {
            "checkpoint.scope_state.v1",
            "export.scope_faithfulness.v1",
        }
    ]
    export_claim = next(
        (claim for claim in report.claims if claim.name == "export.scope_faithfulness.v1"),
        None,
    )
    status = (
        export_claim.aggregate_verdict
        if export_claim is not None
        else ("supported" if report.ok else "insufficient_evidence")
    )
    return {
        "claim_type": "scope_faithfulness",
        "status": status,
        "ok": report.ok and status == "supported",
        "reason_code": export_claim.reason_code if export_claim is not None else None,
        "message": export_claim.message if export_claim is not None else report.error,
        "claims": scope_claims,
        "report": report.to_dict(),
    }


def verify_permit_v2_signature_claim(
    *,
    claim_type: str,
    export_file: str,
    manifest: str | None = None,
    key_manifest: str | None = None,
    key_status_manifest: str | None = None,
    key_status_sidecar: str | None = None,
    key_status_checkpoint: str | None = None,
    trust_root: str | None = None,
) -> dict[str, Any]:
    spec_by_claim_type = {
        "operator_approval": PERMIT_V2_OPERATOR_APPROVAL_SPEC,
        PERMIT_OPERATOR_APPROVAL_CLAIM_NAME: PERMIT_V2_OPERATOR_APPROVAL_SPEC,
        "counter_signature": PERMIT_V2_COUNTER_SIGNATURE_SPEC,
        PERMIT_COUNTER_SIGNATURE_CLAIM_NAME: PERMIT_V2_COUNTER_SIGNATURE_SPEC,
        "audit_attestation": PERMIT_V2_AUDIT_ATTESTATION_SPEC,
        PERMIT_AUDIT_ATTESTATION_CLAIM_NAME: PERMIT_V2_AUDIT_ATTESTATION_SPEC,
        PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME: PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
        PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME: PERMIT_V2_COUNTER_SIGNATURE_V2_SPEC,
        PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME: PERMIT_V2_AUDIT_ATTESTATION_V2_SPEC,
        "operator_approved": PERMIT_V2_OPERATOR_APPROVAL_SPEC,
        PERMIT_OPERATOR_APPROVED_CLAIM_NAME: PERMIT_V2_LEGACY_OPERATOR_APPROVED_SPEC,
        "counter_signed": PERMIT_V2_COUNTER_SIGNATURE_SPEC,
        PERMIT_COUNTER_SIGNED_CLAIM_NAME: PERMIT_V2_LEGACY_COUNTER_SIGNED_SPEC,
        "audit_attested": PERMIT_V2_AUDIT_ATTESTATION_SPEC,
        PERMIT_AUDIT_ATTESTED_CLAIM_NAME: PERMIT_V2_LEGACY_AUDIT_ATTESTED_SPEC,
    }
    spec = spec_by_claim_type[claim_type]
    export_document = _load_json_evidence(export_file)
    if not isinstance(export_document, dict):
        raise ValueError("permit v2 claim evidence must be a JSON object")
    manifest_body: dict[str, Any] = {}
    if manifest is not None:
        loaded_manifest = _load_json_evidence(manifest)
        if not isinstance(loaded_manifest, dict):
            raise ValueError("manifest must be a JSON object")
        manifest_body = loaded_manifest
    key_status_manifest_body: dict[str, Any] | None = None
    key_status_sidecar_body: dict[str, Any] | None = None
    key_status_checkpoint_body: dict[str, Any] | None = None
    if key_status_manifest is not None:
        loaded_key_status_manifest = _load_json_evidence(key_status_manifest)
        if not isinstance(loaded_key_status_manifest, dict):
            raise ValueError("key-status manifest must be a JSON object")
        key_status_manifest_body = loaded_key_status_manifest
    if key_status_sidecar is not None:
        loaded_key_status_sidecar = _load_json_evidence(key_status_sidecar)
        if not isinstance(loaded_key_status_sidecar, dict):
            raise ValueError("key-status sidecar must be a JSON object")
        key_status_sidecar_body = loaded_key_status_sidecar
    if key_status_checkpoint is not None:
        loaded_key_status_checkpoint = _load_json_evidence(key_status_checkpoint)
        if not isinstance(loaded_key_status_checkpoint, dict):
            raise ValueError("key-status checkpoint must be a JSON object")
        key_status_checkpoint_body = loaded_key_status_checkpoint

    with _signed_key_manifest_trust_root(trust_root):
        claim = _adjudicate_permit_v2_signature_slot(
            export_document=export_document,
            manifest=manifest_body,
            key_manifest_source=key_manifest or _pinned_key_manifest_source(),
            spec=spec,
            key_status_manifest=key_status_manifest_body,
            key_status_sidecar=key_status_sidecar_body,
            key_status_checkpoint=key_status_checkpoint_body,
        )

    return {
        "claim_type": claim_type,
        "status": claim.aggregate_verdict,
        "ok": claim.aggregate_verdict == verdict_value("supported"),
        "reason_code": claim.reason_code,
        "message": claim.message,
        "claim": claim.to_dict(),
        "key_list": (
            key_manifest or _cached_key_manifest_source() or _bundled_key_manifest_source()
        ),
    }


def verify_decision_handoff(
    parent: dict[str, Any],
    child: dict[str, Any],
    *,
    public_key: str,
) -> VerifyResult:
    """Verify signed decision linkage and the claimed leaf grant of a handoff."""
    artifact = {"kind": "decision_handoff"}
    claims = [
        _adjudicate_permit_decision_v1(
            export_document={"permit_decision": decision},
            key_manifest_source=None,
            expected_public_key=public_key,
        )
        for decision in (parent, child)
    ]
    if any(claim.aggregate_verdict != "supported" for claim in claims):
        return VerifyResult(ok=False, error="Unverified chain decision.", artifact=artifact, claims=claims)
    parent_payload = parent["canonical_payload"]
    child_payload = child["canonical_payload"]
    parent_attrs = parent.get("resource_attributes_json") or {}
    child_attrs = child.get("resource_attributes_json") or {}
    handoff = child_attrs.get("decision_handoff_v1")
    chain = child_attrs.get("decision_authority_v1")
    if not isinstance(handoff, dict) or not isinstance(chain, dict):
        return VerifyResult(ok=False, error="Signed handoff or grant is missing.", artifact=artifact)
    authority = chain.get("chain")
    if not isinstance(authority, dict):
        return VerifyResult(ok=False, error="Authority chain is missing.", artifact=artifact)
    edge_digests = authority.get("edge_digests")
    parent_depth = parent_attrs.get("decision_delegation_depth")
    if parent_depth is None and parent_payload.get("parent_permit_id") is None:
        parent_depth = 0
    depth = handoff.get("depth")
    if (
        parent_payload["decision"] != "allow"
        or parent_payload.get("is_dry_run")
        or child_payload.get("is_dry_run")
        or parent_payload["project_id"] != child_payload["project_id"]
        or child_payload.get("parent_permit_id") != parent_payload["permit_id"]
        or handoff.get("parent_decision_digest") != f"sha256:{parent['binding_canonical_hash']}"
        or type(depth) is not int
        or type(parent_depth) is not int
        or depth != parent_depth + 1
        or child_attrs.get("decision_delegation_depth") != depth
        or authority.get("leaf_principal_id") != child_payload.get("subject_id")
        or authority.get("project_id") != child_payload["project_id"]
        or not isinstance(edge_digests, list)
        or not edge_digests
        or edge_digests[-1] != handoff.get("grant_digest")
        or hashlib.sha256(rfc8785.dumps(authority)).hexdigest()
        != child_payload.get("authority_chain_digest")
    ):
        return VerifyResult(ok=False, error="Handoff linkage or grant does not match.", artifact=artifact)
    artifact.update(parent_record_id=parent_payload["permit_id"], depth=depth, grant_digest=edge_digests[-1])
    return VerifyResult(
        ok=True, artifact=artifact, claims=claims, trust_source="pinned_public_key",
        diagnostics=["Linkage is signed by Keel. Independent grant validation requires the authority-edge evidence."],
    )


def verify_dispatch_attempt(
    envelope: Mapping[str, Any],
    *,
    decision: dict[str, Any],
    public_key: str,
    approval: Mapping[str, Any] | None = None,
) -> VerifyResult:
    """Check a sealed attempt against the signed decision named by its digest."""
    artifact = {"kind": "dispatch_attempt"}
    claim = _adjudicate_permit_decision_v1(
        export_document={"permit_decision": decision},
        key_manifest_source=None,
        expected_public_key=public_key,
    )
    if claim.aggregate_verdict != "supported":
        return VerifyResult(ok=False, artifact=artifact, claims=[claim], error="Unverified decision.")
    payload = decision["canonical_payload"]
    record = envelope.get("record")
    if (
        payload.get("is_dry_run") is not False
        or not isinstance(record, dict)
        or record.get("kind") != "keel.dispatch_attempt.v1"
        or set(envelope) != {"record", "digest", "signature"}
        or record.get("permit_id") != payload.get("permit_id")
        or record.get("project_id") != payload.get("project_id")
        or record.get("decision_digest") != f"sha256:{decision['binding_canonical_hash']}"
        or not _is_uuid_text(record.get("attempt_id"))
        or type(record.get("sequence")) is not int
        or record["sequence"] < 1
        or not _is_nonempty_str(record.get("destination"))
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(record.get("request_digest") or ""))
        or record.get("consumed_before_send") is not True
        or (
            "phase" in record
            and (record["phase"] != "payment_probe" or payload.get("action_name") != "payment.execute")
        )
    ):
        return VerifyResult(ok=False, artifact=artifact, error="Attempt does not match its decision.")
    issued_at = _parse_iso_or_none(payload.get("issued_at"))
    attempted_at = _parse_iso_or_none(record.get("signed_at"))
    expires_value = payload.get("expires_at")
    expires_at = _parse_iso_or_none(expires_value)
    if (
        not issued_at or not attempted_at or attempted_at < issued_at
        or (expires_value is not None and (expires_at is None or attempted_at >= expires_at))
    ):
        return VerifyResult(ok=False, artifact=artifact, error="Attempt falls outside decision validity.")
    if payload.get("decision") == "challenge":
        approved = approval and approval.get("signed_event")
        approved_at = _parse_iso_or_none(approved.get("decision_at")) if isinstance(approved, Mapping) else None
        if not isinstance(approved, Mapping) or not approved_at or not issued_at <= approved_at <= attempted_at:
            return VerifyResult(ok=False, artifact=artifact, error="The attempt has no prior signed approval.")
        material = {name: value for name, value in approved.items() if name != "signature"}
        approval_digest = hashlib.sha256(_canonical_json_bytes(material)).hexdigest()
        if (
            approved.get("event_type") != "permit.challenge_approved"
            or approved.get("permit_id") != payload["permit_id"]
            or approved.get("project_id") != payload["project_id"]
            or approved.get("from_decision") != "challenge"
            or approved.get("to_decision") != "allow"
            or record.get("approval_digest") != "sha256:" + approval_digest
            or not _verify_ed25519(public_key, approval_digest.encode("ascii"), approved.get("signature") or "")
        ):
            return VerifyResult(ok=False, artifact=artifact, error="Attempt approval does not verify.")
    elif payload.get("decision") != "allow" or "approval_digest" in record:
        return VerifyResult(ok=False, artifact=artifact, error="The decision does not authorize an attempt.")
    signature = envelope["signature"]
    try:
        digest = "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()
        key_id = _binding_key_id_from_public_key(public_key)
    except (ValueError, TypeError):
        return VerifyResult(ok=False, artifact=artifact, error="Invalid attempt or public key.")
    if (
        digest != envelope["digest"]
        or key_id != record.get("key_id")
        or not isinstance(signature, str)
        or not signature.startswith("ed25519:")
        or not _verify_ed25519(public_key, digest.encode("ascii"), signature)
    ):
        return VerifyResult(ok=False, artifact=artifact, error="Attempt signature did not verify.")
    artifact.update(attempt_id=record["attempt_id"], sequence=record["sequence"])
    return VerifyResult(
        ok=True, artifact=artifact, claims=[claim], key_id=key_id,
        trust_source="pinned_public_key",
        diagnostics=["Keel attests to pre-send consumption. Provider receipt and effect require separate evidence."],
    )


def verify_decision_refusal(
    envelope: Mapping[str, Any],
    *,
    public_key: str | None,
) -> VerifyResult:
    """Verify a Keel precondition refusal with a pinned, offline trust key."""
    record = envelope.get("record")
    if (
        set(envelope) != {"record", "digest", "signature"}
        or not isinstance(record, dict)
        or record.get("kind") != "keel.decision_refusal.v1"
        or record.get("outcome_kind") != "precondition"
        or record.get("grants_authority") is not False
        or not all(
            isinstance(record.get(field), str) and record[field]
            for field in (
                "record_id", "project_id", "request_fingerprint", "reason_code",
                "reason", "outcome_kind_classifier_version", "signed_at", "key_id",
            )
        )
    ):
        return VerifyResult(ok=False, error="Malformed decision refusal.")
    artifact = {
        "kind": "decision_refusal",
        "record_id": record["record_id"],
        "project_id": record["project_id"],
        "reason_code": record["reason_code"],
        "grants_authority": False,
    }
    if public_key is None:
        return VerifyResult(
            ok=False, error="Decision refusal requires a pinned runtime public key.",
            artifact=artifact,
        )
    signature = envelope["signature"]
    try:
        digest = "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()
        key_id = _binding_key_id_from_public_key(public_key)
    except (TypeError, ValueError):
        return VerifyResult(ok=False, error="Invalid refusal or public key.", artifact=artifact)
    if (
        digest != envelope["digest"]
        or key_id != record["key_id"]
        or not isinstance(signature, str)
        or not signature.startswith("ed25519:")
        or not _verify_ed25519(public_key, digest.encode("ascii"), signature)
    ):
        return VerifyResult(
            ok=False, error="Decision refusal signature did not verify.", artifact=artifact
        )
    return VerifyResult(
        ok=True, artifact=artifact, key_id=key_id, trust_source="pinned_public_key"
    )


def verify(
    export_path: str | Path,
    *,
    public_key: str | None = None,
    authority_keys: dict[str, Any] | None = None,
    public_key_url: str | None = None,
    self_attested: bool = False,
    check_tsa: bool = True,
) -> VerifyResult:
    """Verify a standalone artifact path.

    This preserves the historical ``python -m keel_verifier <artifact>`` and
    programmatic ``verify(path)`` surface. New signed compliance exports should
    use ``keel-verify export`` so ``--walk-events`` and ``--verify-closure`` can
    validate bundled lifecycle evidence. Voice-session attestation
    artifacts are auto-detected by their top-level ``verifier_compatibility``
    block and verified locally.
    """
    path = Path(export_path)
    try:
        raw = path.read_bytes()
        body = strict_json.loads(raw.decode("utf-8"))
    except strict_json.AmbiguousJSONError as exc:
        return VerifyResult(ok=False, error=f"invalid JSON: {exc}", artifact={"kind": "unreadable"})
    except Exception:
        body = None
    if (
        isinstance(body, dict)
        and isinstance(body.get("record"), dict)
        and body["record"].get("kind") == "keel.decision_record_pack.v1"
    ):
        from keel_verifier.decision_records import verify_decision_record_pack

        return verify_decision_record_pack(body, public_key=public_key, authority_keys=authority_keys)
    if (
        isinstance(body, dict)
        and isinstance(body.get("record"), dict)
        and body["record"].get("kind") == "keel.decision_refusal.v1"
    ):
        return verify_decision_refusal(body, public_key=public_key)
    if (
        isinstance(body, dict)
        and (body.get("version"), body.get("profile"))
        in {
            ("keel.work_chain_pack.v1", "work-chain.v1"),
            ("keel.work_chain_pack.v2", "work-chain.v2"),
        }
    ):
        from keel_verifier.work_chain import verify_work_chain_pack

        report = verify_work_chain_pack(path)
        return VerifyResult(
            ok=report.ok,
            error=report.error,
            exit_code=report.exit_code,
            artifact=report.artifact,
            checkpoint_id=(
                str(body.get("declared_cutoff", {}).get("checkpoint_id"))
                if isinstance(body.get("declared_cutoff"), dict)
                else None
            ),
            computed_at=(
                str(body.get("declared_cutoff", {}).get("recorded_through"))
                if isinstance(body.get("declared_cutoff"), dict)
                else None
            ),
            composite_hash=(
                str(body.get("declared_cutoff", {}).get("checkpoint_digest"))
                if isinstance(body.get("declared_cutoff"), dict)
                else None
            ),
            trust_source=str(report.artifact.get("trust_source") or "") or None,
            diagnostics=report.diagnostics,
            semantics=report.semantics,
            claims=report.claims,
        )
    if _is_voice_attestation_artifact(body):
        artifact = _checkpoint_artifact_dict(path, raw if "raw" in locals() else None)
        artifact["kind"] = "voice_session_attestation"
        artifact, artifact_ref_error = _attach_artifact_ref(artifact, body)
        if artifact_ref_error is not None:
            return VerifyResult(ok=False, error=artifact_ref_error, artifact=artifact)
        result = verify_attestation_artifact(
            body, public_key=public_key, public_key_url=public_key_url,
            self_attested=self_attested, check_tsa=check_tsa,
        )
        checks = result["checks"]
        failed = result["failed_checks"]
        artifact.update(
            {
                "schema": result.get("schema"),
                "session_id": result.get("session_id"),
                "checks": checks,
                "head_hash": result.get("head_hash"),
                "head_sequence": result.get("head_sequence"),
            }
        )
        return VerifyResult(
            ok=result["verdict"] == "pass",
            error=(
                "; ".join(f"{check.get('name')}: {check.get('reason')}" for check in failed)
                if failed
                else None
            ),
            exit_code=0 if result["verdict"] == "pass" else 1,
            artifact=artifact,
            checkpoint_id=result.get("session_id"),
            composite_hash=result.get("head_hash"),
            chain_heads_count=int(result.get("head_sequence") or 0),
            public_key=result["public_key"],
            key_id=result["key_id"],
            trust_source=result["trust_source"],
            self_attested=result["self_attested"],
            tsa_trust=result["tsa_trust"],
            tsa_chain_validation=result["tsa_trust"]["tsa_chain_validation"],
            tsa_present=any(check.get("name") == "rfc3161_timestamp_receipt" for check in checks),
            tsa_checked=check_tsa,
            tsa_verified=(
                _tsa_chain_is_validated(result["tsa_trust"]) if check_tsa else None
            ),
            tsa_receipts=[
                {
                    "checked": check_tsa,
                    "verified": check.get("result") == "pass" if check_tsa else None,
                    "reason": check.get("reason"),
                }
                for check in checks
                if check.get("name") == "rfc3161_timestamp_receipt"
            ],
        )
    return verify_checkpoint(
        export_path,
        expected_public_key=public_key,
        public_key_url=public_key_url,
        self_attested=self_attested,
        check_tsa=check_tsa,
    )


def verify_export_walk_events(export_data: bytes | str | Path) -> int:
    if isinstance(export_data, bytes):
        data = export_data
    elif isinstance(export_data, Path) or (
        isinstance(export_data, str) and Path(export_data).exists()
    ):
        data = Path(export_data).read_bytes()
    else:
        data = str(export_data).encode("utf-8")
    return _walk_export_events(data)


def verify_closure_record(
    export_data: bytes | str | Path,
    *,
    key_manifest: str | None = None,
    trust_root: str | None = None,
) -> int:
    if isinstance(export_data, bytes):
        data = export_data
    elif isinstance(export_data, Path) or (
        isinstance(export_data, str) and Path(export_data).exists()
    ):
        data = Path(export_data).read_bytes()
    else:
        data = str(export_data).encode("utf-8")
    args = argparse.Namespace(
        key_manifest=key_manifest,
        key_manifest_url=None,
        self_attested=False,
        trust_root=trust_root,
    )
    with _key_source_options(args):
        return _verify_export_closures(data, args)
