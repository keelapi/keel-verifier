"""Evidence bundles and the signer of the outer bundle."""

from __future__ import annotations

import argparse
import hashlib
from collections.abc import Collection, Mapping
from datetime import datetime
from dataclasses import dataclass
from typing import Any

from keel_verifier import signature_message as _signature_message
from keel_verifier.verdicts import ClaimVerdict
from keel_verifier.checks.constants import SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS
from keel_verifier.checks.documents import _content_hash, _parse_iso_or_none
from keel_verifier.checks.signatures import _digest_signature_problem, _bundle_canonical_json_bytes
from keel_verifier.checks.key_trust import _resolve_trust_key, _key_manifest_source_for_args
from keel_verifier.checks.claims import _single_subject_claim
from keel_verifier.checks.tsa import _verify_tsa_receipt


@dataclass(frozen=True)
class BundleTrustContext:
    bundle_valid: bool
    signature_valid: bool
    anchor_present: bool
    anchor_kind: str | None
    anchor_hash: str | None
    tsa_receipts_present: bool
    tsa_imprint_status: str
    artifact_ref_digest_valid: bool
    signer_trust_source: str = ""


def _bundle_signer_untrusted(claims: Collection[ClaimVerdict]) -> bool:
    return any(claim.reason_code == "BUNDLE_SIGNER_UNTRUSTED" for claim in claims)


@dataclass(frozen=True)
class BundleSignerTrust:
    """Trust inputs that authenticate a self-attesting bundle's outer signer.

    The envelope's embedded ``public_key`` is accepted only when it equals the
    key resolved from one of these sources, or when ``self_attested`` is set.
    """

    expected_public_key: str | None = None
    public_key_url: str | None = None
    key_manifest_source: str | None = None
    self_attested: bool = False


def _artifact_ref_digest_for_body(value: Any) -> str:
    return f"sha256:{hashlib.sha256(_bundle_canonical_json_bytes(value)).hexdigest()}"


def _bundle_artifact_ref_material(body: Mapping[str, Any]) -> dict[str, Any]:
    material = dict(body)
    material.pop("artifact_ref", None)
    # Bundles resolve anchors after artifact_ref issuance. The signature
    # envelope content_hash covers the final body including anchor.
    material.pop("anchor", None)
    return material


def _bundle_anchor_hash(body: Mapping[str, Any]) -> str | None:
    anchor = body.get("anchor")
    if isinstance(anchor, Mapping):
        kind = anchor.get("kind")
        if kind == "published_checkpoint":
            value = anchor.get("composite_hash")
        elif kind == "chain_head_timestamp":
            value = anchor.get("chain_head_hash")
        else:
            value = None
        return value if isinstance(value, str) and value.startswith("sha256:") else None
    composite = body.get("composite_hash")
    if isinstance(composite, str) and composite.startswith("sha256:"):
        return composite
    return None


def _parse_bundle_anchor_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _accepted_published_checkpoint_anchor(
    body: Mapping[str, Any],
) -> tuple[bool, str | None, str | None]:
    anchor = body.get("anchor")
    if not isinstance(anchor, Mapping):
        return False, None, None
    kind = anchor.get("kind")
    checkpoint_id = anchor.get("checkpoint_id")
    composite_hash = anchor.get("composite_hash")
    if (
        kind == "published_checkpoint"
        and isinstance(checkpoint_id, str)
        and bool(checkpoint_id.strip())
        and isinstance(composite_hash, str)
        and composite_hash.startswith("sha256:")
        and _parse_bundle_anchor_timestamp(anchor.get("published_at"))
    ):
        return True, kind, composite_hash
    return False, kind if isinstance(kind, str) else None, None


def _bundle_receipt_b64(receipt: Mapping[str, Any]) -> str | None:
    for field in ("receipt_b64", "tsa_response_base64"):
        value = receipt.get(field)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _bundle_receipt_label(receipt: Mapping[str, Any], index: int) -> str:
    for field in ("provider", "url", "tsa"):
        value = receipt.get(field)
        if isinstance(value, str) and value.strip():
            return value
    return f"receipt {index}"


def _self_attesting_bundle_claim(
    *,
    subject_type: str,
    subject_id: str | None,
    verdict: str,
    reason_code: str,
    message: str,
) -> ClaimVerdict:
    return _single_subject_claim(
        "evidence_bundle.self_attesting.v1",
        subject_type=subject_type,
        subject_id=subject_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=[
            "bundle.body",
            "bundle.body.artifact_ref",
            "bundle.signature_envelope",
        ],
    )


def _bundle_signer_trust_for_args(args: argparse.Namespace) -> BundleSignerTrust:
    return BundleSignerTrust(
        expected_public_key=getattr(args, "expected_public_key", None),
        key_manifest_source=_key_manifest_source_for_args(args),
        self_attested=bool(getattr(args, "self_attested", False)),
    )


def _verify_self_attesting_bundle_payload(
    bundle: Mapping[str, Any],
    *,
    signer_trust: BundleSignerTrust,
    artifact_id: str | None = None,
    check_tsa: bool = True,
) -> tuple[
    bool,
    str | None,
    dict[str, Any] | None,
    list[ClaimVerdict],
    list[str],
    BundleTrustContext | None,
]:
    diagnostics: list[str] = []
    if (
        bundle.get("schema_version")
        not in SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS
    ):
        message = "unsupported evidence bundle schema_version"
        return (
            False,
            message,
            None,
            [
                _self_attesting_bundle_claim(
                    subject_type="bundle_schema",
                    subject_id=artifact_id,
                    verdict="unverifiable_scope",
                    reason_code="BUNDLE_SCHEMA_UNSUPPORTED",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    body = bundle.get("body")
    envelope = bundle.get("signature_envelope")
    if not isinstance(body, dict) or not isinstance(envelope, dict):
        message = "bundle must contain object body and signature_envelope"
        return (
            False,
            message,
            None,
            [
                _self_attesting_bundle_claim(
                    subject_type="bundle_shape",
                    subject_id=artifact_id,
                    verdict="insufficient_evidence",
                    reason_code="BUNDLE_SHAPE_INVALID",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    artifact_ref = body.get("artifact_ref")
    if not isinstance(artifact_ref, dict) or not isinstance(artifact_ref.get("digest"), str):
        message = "body.artifact_ref.digest is missing"
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="artifact_ref",
                    subject_id=artifact_id,
                    verdict="insufficient_evidence",
                    reason_code="ARTIFACT_REF_MISSING",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )
    try:
        _bundle_canonical_json_bytes(body)
    except (ValueError, RecursionError) as exc:
        message = f"bundle body has no canonical JSON form: {exc}"
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="bundle_shape",
                    subject_id=artifact_id,
                    verdict="disproved",
                    reason_code="BUNDLE_SHAPE_INVALID",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )
    expected_artifact_digest = artifact_ref.get("digest")
    actual_artifact_digest = _artifact_ref_digest_for_body(_bundle_artifact_ref_material(body))
    if expected_artifact_digest != actual_artifact_digest:
        message = (
            "artifact_ref.digest mismatch: "
            f"expected={expected_artifact_digest} actual={actual_artifact_digest}"
        )
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="artifact_ref",
                    subject_id=str(artifact_ref.get("id") or artifact_id or ""),
                    verdict="disproved",
                    reason_code="ARTIFACT_REF_DIGEST_MISMATCH",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    expected_content_hash = envelope.get("content_hash")
    actual_content_hash = _content_hash(_bundle_canonical_json_bytes(body))
    if expected_content_hash != actual_content_hash:
        message = (
            f"content_hash mismatch: expected={expected_content_hash} actual={actual_content_hash}"
        )
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=artifact_id,
                    verdict="disproved",
                    reason_code="BUNDLE_CONTENT_HASH_MISMATCH",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    public_key = envelope.get("public_key")
    signature = envelope.get("signature")
    if not isinstance(public_key, str) or not isinstance(signature, str):
        message = "signature_envelope public_key/signature missing"
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=artifact_id,
                    verdict="insufficient_evidence",
                    reason_code="BUNDLE_SIGNATURE_MISSING",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )
    problem = _digest_signature_problem(
        envelope,
        name=_signature_message.EVIDENCE_BUNDLE,
        digest=actual_content_hash,
        public_key=public_key,
        signature=signature,
        signed_at=_parse_iso_or_none(body.get("generated_at") or body.get("computed_at")),
    )
    if problem is not None:
        message = problem.text("bundle signature verification failed")
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=str(envelope.get("public_key_id") or artifact_id or ""),
                    verdict=problem.verdict,
                    reason_code=problem.code("BUNDLE_SIGNATURE_INVALID"),
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    # A valid signature under the embedded key only says who claims to have
    # signed. Resolve the signer through the trust root (export_signing
    # signs every bundle envelope) so a re-signed or fabricated bundle
    # cannot verify.
    key_id = envelope.get("public_key_id")
    trusted_pub, trust_source, trust_error = _resolve_trust_key(
        artifact_pub=public_key if signer_trust.self_attested else None,
        artifact_key_id=key_id if isinstance(key_id, str) and key_id else None,
        purpose="export_signing",
        expected_public_key=signer_trust.expected_public_key,
        public_key_url=signer_trust.public_key_url,
        key_manifest_source=signer_trust.key_manifest_source,
        signing_time=_parse_iso_or_none(body.get("generated_at")),
    )
    if trust_error is not None or trusted_pub is None:
        message = (
            "bundle signer is not anchored to a trusted key: "
            f"{trust_error or 'could not resolve trust root'}. "
            "Pass --key-manifest or --trust-root for a non-production Keel "
            "instance, or --self-attested to check internal consistency only."
        )
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=str(key_id or artifact_id or ""),
                    verdict="insufficient_evidence",
                    reason_code="BUNDLE_SIGNER_UNTRUSTED",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )
    if public_key.removeprefix("ed25519:") != trusted_pub.removeprefix("ed25519:"):
        message = (
            "bundle signature_envelope public_key does not match the trusted key "
            f"({trust_source})"
        )
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=str(key_id or artifact_id or ""),
                    verdict="disproved",
                    reason_code="BUNDLE_SIGNER_KEY_MISMATCH",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    receipts = envelope.get("tsa_receipts")
    receipt_list = (
        [r for r in receipts if isinstance(r, dict)] if isinstance(receipts, list) else []
    )
    anchor_hash = _bundle_anchor_hash(body)
    if anchor_hash is None:
        diagnostics.append(
            "INFO: bundle has no anchor; verified as self-attesting without external chain anchoring"
        )
    if not receipt_list:
        diagnostics.append("WARNING: bundle has no TSA receipts; TSA is plan-tiered")
    elif check_tsa:
        if anchor_hash is None:
            diagnostics.append(
                "WARNING: bundle TSA receipts present but no anchor hash is available; "
                "skipping TSA imprint verification"
            )
        else:
            for index, receipt in enumerate(receipt_list, start=1):
                receipt_b64 = _bundle_receipt_b64(receipt)
                label = _bundle_receipt_label(receipt, index)
                if receipt_b64 is None:
                    message = f"TSA receipt {index} is missing receipt bytes"
                    return (
                        False,
                        message,
                        body,
                        [
                            _self_attesting_bundle_claim(
                                subject_type="tsa_receipts",
                                subject_id=label,
                                verdict="insufficient_evidence",
                                reason_code="BUNDLE_TSA_RECEIPT_MISSING",
                                message=message,
                            )
                        ],
                        diagnostics,
                        None,
                    )
                ok, reason = _verify_tsa_receipt(
                    receipt_b64,
                    anchor_hash.removeprefix("sha256:"),
                )
                if not ok:
                    message = f"TSA: {label}: {reason}"
                    return (
                        False,
                        message,
                        body,
                        [
                            _self_attesting_bundle_claim(
                                subject_type="tsa_receipts",
                                subject_id=label,
                                verdict="disproved",
                                reason_code="BUNDLE_TSA_IMPRINT_MISMATCH",
                                message=message,
                            )
                        ],
                        diagnostics,
                        None,
                    )

    anchor_present, anchor_kind, accepted_anchor_hash = _accepted_published_checkpoint_anchor(body)
    if not receipt_list:
        tsa_imprint_status = "not_present"
    elif check_tsa and anchor_hash is None:
        tsa_imprint_status = "skipped_no_anchor"
    elif check_tsa:
        tsa_imprint_status = "verified"
        diagnostics.append(
            "INFO: TSA receipts match the anchor hash; their certificate chain was not "
            "validated, so their time is not verified"
        )
    else:
        tsa_imprint_status = "not_checked"
    bundle_context = BundleTrustContext(
        bundle_valid=True,
        signature_valid=True,
        anchor_present=anchor_present,
        anchor_kind=anchor_kind,
        anchor_hash=accepted_anchor_hash,
        tsa_receipts_present=bool(receipt_list),
        tsa_imprint_status=tsa_imprint_status,
        artifact_ref_digest_valid=True,
        signer_trust_source=trust_source,
    )
    if trust_source.startswith("self-attested"):
        diagnostics.append(
            "WARNING: bundle signer checked against its own embedded public_key "
            "(--self-attested); this proves internal consistency only and does "
            "not prove Keel signed the bundle"
        )
        message = (
            "self-attesting bundle content hash, signature, artifact_ref, and "
            "available TSA receipt checks completed against the embedded "
            "public_key only (self-attested; signer not authenticated)"
        )
    else:
        message = (
            "self-attesting bundle content hash, signature, artifact_ref, "
            f"and available TSA receipt checks completed; signer: {trust_source}"
        )

    return (
        True,
        None,
        body,
        [
            _self_attesting_bundle_claim(
                subject_type="evidence_bundle",
                subject_id=str(artifact_ref.get("id") or artifact_id or ""),
                verdict="supported",
                reason_code="EVIDENCE_BUNDLE_SUPPORTED",
                message=message,
            )
        ],
        diagnostics,
        bundle_context,
    )
