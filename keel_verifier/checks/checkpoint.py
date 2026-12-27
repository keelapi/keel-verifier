"""Integrity checkpoints."""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field as dataclass_field
from pathlib import Path
from typing import Any

from keel_verifier import strict_json, signature_message as _signature_message
from keel_verifier.signed_details import SignedDetails, check_checkpoint_identity
from keel_verifier.verdicts import (
    ClaimVerdict,
    VERDICT_SCHEMA_ID,
    VerdictSubject,
    legacy_semantics,
    verdict_value,
)
from keel_verifier.semantics import ResolvedSemantics, resolve_pack_semantics
from keel_verifier.checks.constants import (
    UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE,
    UNAUTHENTICATED_KEY_LIST_WARNING,
    UNTRUSTED_BUNDLE_SIGNER_TRUST_SOURCE,
    EXIT_NOT_PROVEN,
    TSA_CHAIN_VALIDATED,
    TSA_CHAIN_NOT_VALIDATED,
    TSA_CHAIN_INVALID,
    CHECKPOINT_TSA_CHAIN_FAILED,
)
from keel_verifier.checks.documents import (
    _content_hash,
    _is_self_attesting_bundle,
    _parse_iso_or_none,
)
from keel_verifier.checks.signatures import (
    _verify_ed25519,
    _digest_signature_problem,
    _public_key_fingerprint,
)
from keel_verifier.checks.record_hash import AmbiguousChainHeadsError
from keel_verifier.checks.key_trust import (
    _signed_key_manifest_trust_root,
    _resolve_trust_key,
    _pinned_key_manifest_source,
)
from keel_verifier.checks.allowlist import PERMANENT_ALLOWLIST
from keel_verifier.checks.artifact_ref import _artifact_ref_to_dict, _artifact_ref_from_bundle
from keel_verifier.checks.claims import (
    _subject,
    _single_subject_claim,
    _semantic_failure_claims,
    _report_diagnostics,
    _enforce_required_claims,
)
from keel_verifier.checks.tsa import (
    _verify_tsa_receipt,
    _default_tsa_trust,
    _copy_tsa_trust,
    _tsa_receipt_known_public_provider,
    _checkpoint_tsa_receipts,
    _build_tsa_trust_report,
    _tsa_chain_validation_aggregate,
)
from keel_verifier.checks.bundle import (
    _bundle_signer_untrusted,
    BundleSignerTrust,
    _verify_self_attesting_bundle_payload,
)


def _checkpoint_headline_note(result: VerifyResult) -> str:
    """What a verified checkpoint does not prove, for the first line of the output."""

    if not result.details_authenticated:
        return " (chain heads only; id and times not authenticated)"
    if result.tsa_present and result.tsa_checked and not result.tsa_time_verified:
        return " (time not verified)"
    return ""


@dataclass
class VerifyResult:
    ok: bool
    error: str | None = None
    exit_code: int | None = None
    artifact: dict[str, Any] = dataclass_field(default_factory=lambda: {"kind": "checkpoint"})

    checkpoint_id: str | None = None
    computed_at: str | None = None
    composite_hash: str | None = None
    chain_heads_count: int = 0

    public_key: str | None = None
    key_id: str | None = None
    trust_source: str | None = None
    self_attested: bool = False

    tsa_present: bool = False
    tsa_checked: bool = False
    tsa_verified: bool | None = None
    # The token names this hash, and separately: its signature, certificate
    # chain and revocation status validated, so its time can be relied on.
    tsa_imprint_verified: bool | None = None
    tsa_time_verified: bool | None = None
    tsa_reason: str | None = None
    tsa_url: str | None = None
    tsa_requested_at: str | None = None
    tsa_receipts: list[dict[str, Any]] = dataclass_field(default_factory=list)
    tsa_trust: dict[str, Any] = dataclass_field(default_factory=_default_tsa_trust)
    tsa_chain_validation: str = TSA_CHAIN_NOT_VALIDATED

    diagnostics: list[str] = dataclass_field(default_factory=list)
    semantics: dict[str, Any] = dataclass_field(default_factory=legacy_semantics)
    claims: list[ClaimVerdict] = dataclass_field(default_factory=list)

    @property
    def details_authenticated(self) -> bool:
        """False when a checkpoint's id and times are not covered by any verified signature."""

        details = self.artifact.get("checkpoint_details")
        return not isinstance(details, dict) or details.get("status") == "authenticated"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": VERDICT_SCHEMA_ID,
            "ok": self.ok,
            "exit_code": (self.exit_code if self.exit_code is not None else 0 if self.ok else 1),
            "error": self.error,
            "artifact": dict(self.artifact),
            "semantics": dict(self.semantics),
            "claims": [claim.to_dict() for claim in self.claims],
            "checkpoint_id": self.checkpoint_id,
            "computed_at": self.computed_at,
            "composite_hash": self.composite_hash,
            "chain_heads_count": self.chain_heads_count,
            "public_key": self.public_key,
            "key_id": self.key_id,
            "trust_source": self.trust_source,
            "self_attested": self.self_attested,
            "tsa": {
                "present": self.tsa_present,
                "checked": self.tsa_checked,
                "verified": self.tsa_verified,
                "imprint_verified": self.tsa_imprint_verified,
                "time_verified": self.tsa_time_verified,
                "reason": self.tsa_reason,
                "url": self.tsa_url,
                "requested_at": self.tsa_requested_at,
            },
            "tsa_receipts": list(self.tsa_receipts),
            "tsa_chain_validation": self.tsa_chain_validation,
            "tsa_trust": _copy_tsa_trust(self.tsa_trust),
            "diagnostics": list(self.diagnostics),
        }


def _fetch_single_public_key(url: str) -> tuple[str | None, str | None]:
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            body = strict_json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return None, f"could not fetch trust root from {url}: {exc}"
    pub = body.get("public_key") if isinstance(body, dict) else None
    if not isinstance(pub, str) or not pub.startswith("ed25519:"):
        return None, f"unexpected response shape from {url} (missing ed25519 public_key)"
    return pub, None


def _checkpoint_artifact_dict(path: Path, data: bytes | None = None) -> dict[str, Any]:
    artifact: dict[str, Any] = {
        "kind": "checkpoint",
        "checkpoint_path": str(path),
    }
    if data is not None:
        artifact["checkpoint_hash"] = _content_hash(data)
    return artifact


def _attach_artifact_ref(
    artifact: dict[str, Any],
    bundle: Mapping[str, Any],
) -> tuple[dict[str, Any], str | None]:
    try:
        artifact_ref = _artifact_ref_from_bundle(bundle)
    except Exception as exc:
        return artifact, f"artifact_ref is invalid: {exc}"
    if artifact_ref is not None:
        artifact = dict(artifact)
        artifact["artifact_ref"] = _artifact_ref_to_dict(artifact_ref)
    return artifact, None


def _checkpoint_composite_claim(
    *,
    verdict: str,
    reason_code: str,
    message: str,
    checkpoint_id: str | None = None,
) -> ClaimVerdict:
    return _single_subject_claim(
        "checkpoint.composite_hash.v1",
        subject_type="checkpoint",
        subject_id=checkpoint_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=["checkpoint.chain_heads", "checkpoint.composite_hash"],
    )


def _checkpoint_signature_claim(
    *,
    verdict: str,
    reason_code: str,
    message: str,
    key_id: str | None = None,
) -> ClaimVerdict:
    return _single_subject_claim(
        "checkpoint.signature.v1",
        subject_type="checkpoint_signature",
        subject_id=key_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=["checkpoint.signature", "checkpoint.public_key", "checkpoint.key_id"],
    )


def _checkpoint_tsa_claim(receipts: list[dict[str, Any]]) -> ClaimVerdict:
    subjects: list[VerdictSubject] = []
    for index, receipt in enumerate(receipts, start=1):
        label = receipt.get("provider") or receipt.get("url") or f"receipt {index}"
        ok = receipt.get("verified") is True
        reason = str(receipt.get("reason") or "")
        subjects.append(
            _subject(
                subject_type="tsa_receipt",
                subject_id=str(label),
                verdict="supported" if ok else "disproved",
                reason_code=(
                    "CHECKPOINT_TSA_IMPRINT_SUPPORTED" if ok else "CHECKPOINT_TSA_IMPRINT_MISMATCH"
                ),
                message=reason
                or (
                    "TSA receipt message imprint matches composite_hash"
                    if ok
                    else "TSA receipt message imprint does not match composite_hash"
                ),
                evidence=["checkpoint.tsa", "checkpoint.tsa_receipts"],
            )
        )
    if not subjects:
        return ClaimVerdict(
            name="checkpoint.tsa_imprint.v1",
            subjects=subjects,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_TSA_IMPRINT_MISSING",
            message="checkpoint TSA imprint claim requires at least one TSA receipt",
            evidence=["checkpoint.tsa", "checkpoint.tsa_receipts"],
        )
    verdict = (
        "supported"
        if all(subject.verdict == verdict_value("supported") for subject in subjects)
        else None
    )
    return ClaimVerdict(
        name="checkpoint.tsa_imprint.v1",
        subjects=subjects,
        verdict=verdict,
        reason_code=(
            "CHECKPOINT_TSA_IMPRINT_SUPPORTED"
            if verdict == "supported"
            else "CHECKPOINT_TSA_IMPRINT_MISMATCH"
        ),
        message=(
            "TSA receipt message imprint matches composite_hash"
            if verdict == "supported"
            else "one or more TSA receipt message imprints do not match composite_hash"
        ),
        evidence=["checkpoint.tsa", "checkpoint.tsa_receipts"],
    )


def _tsa_chain_undecided(receipt: Mapping[str, Any]) -> bool:
    """True when the check could not finish, which says nothing against the token.

    A genuine timestamp newer than the revocation lists in this release is the
    usual case. A token without a readable signer names no authority to check,
    unless its receipt says it came from one that signs every token.
    """
    reason = str(receipt.get("reason_code") or "")
    if reason == "tsa_token_chain_parse_failed":
        return not _tsa_receipt_known_public_provider(dict(receipt))
    return reason.startswith("not_validated_") or reason == "tsa_chain_validation_timeout"


def _fail_on_disproved_tsa_chain(result: VerifyResult) -> None:
    """A timestamp from an authority that does not check out fails the checkpoint."""
    if not result.ok:
        return
    for claim in result.claims:
        if (
            claim.name == "checkpoint.tsa_chain.v1"
            and claim.aggregate_verdict == verdict_value("disproved")
        ):
            detail = claim.subjects[0].message if claim.subjects else claim.message
            result.ok = False
            result.exit_code = 1
            result.error = f"{CHECKPOINT_TSA_CHAIN_FAILED}: {detail}"


def _checkpoint_tsa_chain_claim(
    tsa_trust: dict[str, Any],
    *,
    required: bool = False,
) -> ClaimVerdict:
    receipts = tsa_trust.get("receipts")
    subjects: list[VerdictSubject] = []
    if isinstance(receipts, list):
        for index, receipt in enumerate(receipts, start=1):
            if not isinstance(receipt, dict):
                continue
            label = receipt.get("provider") or f"receipt {index}"
            status = receipt.get("tsa_chain_validation")
            reason_code = str(receipt.get("reason_code") or "")
            message = str(receipt.get("verification_error") or "")
            if status == TSA_CHAIN_VALIDATED:
                verdict = "supported"
                code = "CHECKPOINT_TSA_CHAIN_VALIDATED"
                default_message = "TSA chain, timestamping purpose, and release-pinned revocation snapshot validate at genTime"
            elif status == TSA_CHAIN_INVALID and not _tsa_chain_undecided(receipt):
                verdict = "disproved"
                code = reason_code.upper() if reason_code else "CHECKPOINT_TSA_CHAIN_INVALID"
                default_message = "TSA chain validation failed"
            else:
                verdict = "insufficient_evidence"
                code = reason_code.upper() if reason_code else "CHECKPOINT_TSA_CHAIN_NOT_VALIDATED"
                default_message = "TSA chain was not validated by the release-pinned trust bundle"
            subjects.append(
                _subject(
                    subject_type="tsa_receipt",
                    subject_id=str(label),
                    verdict=verdict,
                    reason_code=code,
                    message=message or default_message,
                    evidence=[
                        "checkpoint.tsa",
                        "checkpoint.tsa_receipts",
                        "keel_verifier.data.tsa_trust",
                    ],
                )
            )
    aggregate = _tsa_chain_validation_aggregate(
        [receipt for receipt in receipts if isinstance(receipt, dict)]
        if isinstance(receipts, list)
        else []
    )
    if aggregate == TSA_CHAIN_VALIDATED:
        claim_verdict = "supported"
        reason_code = "CHECKPOINT_TSA_CHAIN_VALIDATED"
        message = "all TSA chains validate against release-pinned trust and CRLs at genTime"
    elif any(subject.verdict == verdict_value("disproved") for subject in subjects):
        claim_verdict = "disproved"
        reason_code = "CHECKPOINT_TSA_CHAIN_INVALID"
        message = "one or more TSA chains failed validation"
    else:
        claim_verdict = "insufficient_evidence"
        reason_code = "CHECKPOINT_TSA_CHAIN_NOT_VALIDATED"
        message = "one or more TSA chains were not validated"
    return ClaimVerdict(
        name="checkpoint.tsa_chain.v1",
        subjects=subjects,
        required=required,
        verdict=claim_verdict,
        reason_code=reason_code,
        message=message,
        evidence=[
            "checkpoint.tsa",
            "checkpoint.tsa_receipts",
            "keel_verifier.data.tsa_trust",
        ],
        epistemic_state={"tsa_chain_validation": aggregate},
    )


def _checkpoint_base_result(
    body: dict[str, Any] | None,
    *,
    ok: bool,
    error: str | None = None,
    artifact: dict[str, Any] | None = None,
    claims: list[ClaimVerdict] | None = None,
    semantics: ResolvedSemantics | None = None,
    diagnostics: list[str] | None = None,
    composite_hash: str | None = None,
    chain_heads_count: int = 0,
    public_key: str | None = None,
    key_id: str | None = None,
    trust_source: str | None = None,
    self_attested: bool = False,
    tsa_present: bool = False,
    tsa_checked: bool = False,
    tsa_verified: bool | None = None,
    tsa_reason: str | None = None,
    tsa_url: str | None = None,
    tsa_requested_at: str | None = None,
    tsa_receipts: list[dict[str, Any]] | None = None,
    tsa_trust: dict[str, Any] | None = None,
) -> VerifyResult:
    claim_list = list(claims or [])
    content_hash_hex = (
        composite_hash.removeprefix("sha256:")
        if isinstance(composite_hash, str) and composite_hash.startswith("sha256:")
        else None
    )
    default_tsa_trust = _build_tsa_trust_report(
        _checkpoint_tsa_receipts(body) if isinstance(body, dict) else [],
        content_hash_hex,
        ca_bundle_path=None,
    )
    if isinstance(default_tsa_trust.get("receipts"), list) and default_tsa_trust["receipts"]:
        emitted = {claim.name for claim in claim_list}
        if "checkpoint.tsa_chain.v1" not in emitted:
            claim_list.append(_checkpoint_tsa_chain_claim(default_tsa_trust))
    claim_list, ok, exit_code, error = _enforce_required_claims(
        claims=claim_list,
        semantics=semantics,
        ok=ok,
        exit_code=0 if ok else 1,
        error=error,
        subject_type="claim_set_requirement",
        subject_id=artifact.get("checkpoint_path") if artifact else None,
        evidence=["checkpoint.claim_set"],
    )
    result = VerifyResult(
        ok=ok,
        error=error,
        exit_code=exit_code if exit_code is not None else 0 if ok else 1,
        artifact=artifact or {"kind": "checkpoint"},
        checkpoint_id=(
            str(body.get("checkpoint_id") or "") or None if isinstance(body, dict) else None
        ),
        computed_at=(
            str(body.get("computed_at") or "") or None if isinstance(body, dict) else None
        ),
        composite_hash=composite_hash,
        chain_heads_count=chain_heads_count,
        public_key=public_key,
        key_id=key_id,
        trust_source=trust_source,
        self_attested=self_attested,
        tsa_present=tsa_present,
        tsa_checked=tsa_checked,
        tsa_verified=tsa_verified,
        tsa_reason=tsa_reason,
        tsa_url=tsa_url,
        tsa_requested_at=tsa_requested_at,
        tsa_receipts=list(tsa_receipts or []),
        tsa_trust=tsa_trust if tsa_trust is not None else default_tsa_trust,
        tsa_chain_validation=str(
            (tsa_trust if tsa_trust is not None else default_tsa_trust).get(
                "tsa_chain_validation",
                TSA_CHAIN_NOT_VALIDATED,
            )
        ),
        diagnostics=_report_diagnostics(diagnostics, semantics),
        semantics=semantics.report_semantics() if semantics is not None else legacy_semantics(),
        claims=claim_list,
    )
    _apply_tsa_time_status(result)
    _fail_on_disproved_tsa_chain(result)
    return result


def _apply_tsa_time_status(result: VerifyResult) -> VerifyResult:
    """Record per receipt, and for the checkpoint, whether the stamped time is verified."""

    if not result.tsa_checked:
        return result
    trust = result.tsa_trust.get("receipts") if isinstance(result.tsa_trust, dict) else None
    trust = trust if isinstance(trust, list) else []
    for index, receipt in enumerate(result.tsa_receipts):
        entry = trust[index] if index < len(trust) and isinstance(trust[index], dict) else {}
        imprint = receipt.setdefault("imprint_verified", receipt.get("verified"))
        receipt["time_verified"] = (
            imprint is True and entry.get("tsa_chain_validation") == TSA_CHAIN_VALIDATED
        )
        receipt["gen_time"] = entry.get("gen_time")
        receipt["verified"] = receipt["time_verified"]
    if result.tsa_imprint_verified is None:
        result.tsa_imprint_verified = result.tsa_verified
    result.tsa_time_verified = bool(result.tsa_receipts) and all(
        receipt["time_verified"] for receipt in result.tsa_receipts
    )
    result.tsa_verified = result.tsa_time_verified
    return result


def _checkpoint_receipt_label(receipt: dict[str, Any], index: int) -> str:
    value = receipt.get("provider") or receipt.get("url")
    return value if isinstance(value, str) and value else f"receipt {index}"


def _verify_checkpoint_core(
    checkpoint_path: str | Path,
    *,
    expected_public_key: str | None = None,
    public_key_url: str | None = None,
    key_manifest_source: str | None = None,
    self_attested: bool = False,
    check_tsa: bool = True,
    require_signed_details: bool = False,
) -> VerifyResult:
    path = Path(checkpoint_path)
    artifact = _checkpoint_artifact_dict(path)

    try:
        raw = path.read_bytes()
        artifact = _checkpoint_artifact_dict(path, raw)
        body = strict_json.loads(raw, allow_nan=False)
    except FileNotFoundError:
        return VerifyResult(ok=False, error=f"file not found: {path}", artifact=artifact)
    except (json.JSONDecodeError, strict_json.AmbiguousJSONError) as exc:
        return VerifyResult(ok=False, error=f"invalid JSON: {exc}", artifact=artifact)
    except Exception as exc:
        return VerifyResult(ok=False, error=f"could not read {path}: {exc}", artifact=artifact)

    if not isinstance(body, dict):
        return VerifyResult(
            ok=False,
            error="top-level JSON must be an object",
            artifact=artifact,
        )
    bundle_claims: list[ClaimVerdict] = []
    bundle_diagnostics: list[str] = []
    if _is_self_attesting_bundle(body):
        artifact["kind"] = "checkpoint_bundle"
        (
            ok,
            error,
            bundle_body,
            claims,
            diagnostics,
            _bundle_context,
        ) = _verify_self_attesting_bundle_payload(
            body,
            # expected_public_key / public_key_url pin the inner
            # integrity_checkpoint signer; the wrapper is signed by
            # export_signing, so it resolves from the key manifest.
            signer_trust=BundleSignerTrust(
                key_manifest_source=(
                    key_manifest_source
                    or (None if self_attested else _pinned_key_manifest_source())
                ),
                self_attested=self_attested,
            ),
            artifact_id=path.name,
            check_tsa=check_tsa,
        )
        bundle_claims = claims
        bundle_diagnostics = diagnostics
        if _bundle_signer_untrusted(claims):
            artifact["trust_source"] = UNTRUSTED_BUNDLE_SIGNER_TRUST_SOURCE
        if not ok or bundle_body is None:
            return VerifyResult(
                ok=False,
                error=error,
                artifact=artifact,
                diagnostics=bundle_diagnostics,
                claims=bundle_claims,
            )
        body = bundle_body
    artifact, artifact_ref_error = _attach_artifact_ref(artifact, body)
    if artifact_ref_error is not None:
        return VerifyResult(
            ok=False,
            error=artifact_ref_error,
            artifact=artifact,
            diagnostics=bundle_diagnostics,
            claims=bundle_claims,
        )

    default_claims = ("checkpoint.composite_hash.v1", "checkpoint.signature.v1")
    semantics = resolve_pack_semantics(
        body,
        pack_root=path.parent,
        default_claim_names=default_claims,
        allowlist=PERMANENT_ALLOWLIST,
    )
    if not semantics.ok:
        failure = semantics.failure
        assert failure is not None
        return _checkpoint_base_result(
            body,
            ok=False,
            error=failure.top_level_error or failure.message,
            artifact=artifact,
            claims=[
                *bundle_claims,
                *_semantic_failure_claims(
                    semantics,
                    default_claim_names=default_claims,
                    subject_type="semantic_resolution",
                    subject_id=path.name,
                    evidence=["checkpoint.claim_set", "checkpoint.semantics_pins"],
                ),
            ],
            semantics=semantics,
            diagnostics=[
                *bundle_diagnostics,
                *([failure.diagnostic] if failure.diagnostic else []),
            ],
        )
    semantics_dispatch = semantics.dispatch()

    composite = body.get("composite_hash")
    signature = body.get("signature")
    embedded_pub = body.get("public_key")
    chain_heads_raw = body.get("chain_heads") or {}
    artifact_key_id = body.get("key_id") if isinstance(body.get("key_id"), str) else None
    checkpoint_id = str(body.get("checkpoint_id") or "") or None

    if not isinstance(composite, str) or not composite.startswith("sha256:"):
        return _checkpoint_base_result(
            body,
            ok=False,
            error="missing or malformed composite_hash",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_MISSING",
                    message="missing or malformed composite_hash",
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            diagnostics=bundle_diagnostics,
        )
    if not isinstance(chain_heads_raw, dict):
        return _checkpoint_base_result(
            body,
            ok=False,
            error="chain_heads must be an object",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_CHAIN_HEADS_INVALID",
                    message="chain_heads must be an object",
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            diagnostics=bundle_diagnostics,
        )

    for scope_key, head in chain_heads_raw.items():
        if not isinstance(head, dict):
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"chain_heads[{scope_key}] must be an object",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="insufficient_evidence",
                        reason_code="CHECKPOINT_CHAIN_HEADS_INVALID",
                        message=f"chain_heads[{scope_key}] must be an object",
                        checkpoint_id=checkpoint_id,
                    ),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                diagnostics=bundle_diagnostics,
            )
        if not isinstance(head.get("sequence_number"), int):
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"chain_heads[{scope_key}].sequence_number must be an int",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="insufficient_evidence",
                        reason_code="CHECKPOINT_CHAIN_HEADS_INVALID",
                        message=f"chain_heads[{scope_key}].sequence_number must be an int",
                        checkpoint_id=checkpoint_id,
                    ),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                diagnostics=bundle_diagnostics,
            )
        if not isinstance(head.get("last_record_hash"), str):
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"chain_heads[{scope_key}].last_record_hash must be a string",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="insufficient_evidence",
                        reason_code="CHECKPOINT_CHAIN_HEADS_INVALID",
                        message=f"chain_heads[{scope_key}].last_record_hash must be a string",
                        checkpoint_id=checkpoint_id,
                    ),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                diagnostics=bundle_diagnostics,
            )

    try:
        if semantics_dispatch.composite_hash is None:
            raise ValueError("checkpoint composite-hash implementation was not resolved")
        recomputed = semantics_dispatch.composite_hash(chain_heads_raw)
    except AmbiguousChainHeadsError as exc:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=str(exc),
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="disproved",
                    reason_code="CHECKPOINT_CHAIN_HEADS_AMBIGUOUS",
                    message=str(exc),
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )
    except Exception as exc:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=f"could not recompute composite_hash: {exc}",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_RECOMPUTE_FAILED",
                    message=f"could not recompute composite_hash: {exc}",
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )
    if recomputed != composite:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=(
                "composite_hash mismatch - chain_heads have been altered\n"
                f"  stored:     {composite}\n"
                f"  recomputed: {recomputed}"
            ),
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="disproved",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_MISMATCH",
                    message="composite_hash mismatch - chain_heads have been altered",
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    if not isinstance(signature, str):
        return _checkpoint_base_result(
            body,
            ok=False,
            error="export is unsigned (no signature field)",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_SIGNATURE_MISSING",
                    message="checkpoint is unsigned (no signature field)",
                    key_id=artifact_key_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    if expected_public_key is not None and not expected_public_key.startswith("ed25519:"):
        return _checkpoint_base_result(
            body,
            ok=False,
            error="--public-key must start with 'ed25519:'",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_PUBLIC_KEY_INVALID",
                    message="--public-key must start with 'ed25519:'",
                    key_id=artifact_key_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    signing_time = _parse_iso_or_none(body.get("computed_at"))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=embedded_pub if self_attested and isinstance(embedded_pub, str) else None,
        artifact_key_id=artifact_key_id,
        purpose="integrity_checkpoint",
        expected_public_key=expected_public_key,
        public_key_url=public_key_url,
        key_manifest_source=key_manifest_source,
        signing_time=signing_time,
    )
    if self_attested and trust_source == "embedded":
        trust_source = "self-attested (embedded public_key)"
    if err is not None or trusted_pub is None:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=err or "could not resolve trust root",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict="insufficient_evidence",
                    reason_code="TRUST_ROOT_UNRESOLVABLE",
                    message=err or "could not resolve trust root",
                    key_id=artifact_key_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    if isinstance(embedded_pub, str) and embedded_pub != trusted_pub:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=(
                "embedded public_key does not match resolved trust root\n"
                f"  trust root: {trusted_pub}\n"
                f"  embedded:   {embedded_pub}"
            ),
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict="disproved",
                    reason_code="CHECKPOINT_PUBLIC_KEY_MISMATCH",
                    message="embedded public_key does not match resolved trust root",
                    key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    problem = _digest_signature_problem(
        body,
        name=_signature_message.INTEGRITY_CHECKPOINT,
        digest=composite,
        public_key=trusted_pub,
        signature=signature,
        signed_at=signing_time,
    )
    if problem is not None:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=problem.message,
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict=problem.verdict,
                    reason_code=problem.reason_code,
                    message=problem.message,
                    key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            public_key=trusted_pub,
            key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
            trust_source=trust_source,
            self_attested=trust_source.startswith("self-attested"),
            diagnostics=bundle_diagnostics,
        )

    details = check_checkpoint_identity(body, public_key=trusted_pub, verify=_verify_ed25519)
    if details.status == "unauthenticated" and artifact["kind"] == "checkpoint_bundle":
        details = SignedDetails(
            "authenticated", "the bundle signature covers the checkpoint's id and times", "bundle_signature"
        )
    artifact["checkpoint_details"] = details.to_dict()
    if details.failed or (details.status == "unauthenticated" and require_signed_details):
        return _checkpoint_base_result(
            body,
            ok=False,
            error=details.message,
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict=details.verdict,
                    reason_code=details.reason_code,
                    message=details.message,
                    key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            public_key=trusted_pub,
            key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
            trust_source=trust_source,
            self_attested=trust_source.startswith("self-attested"),
            diagnostics=bundle_diagnostics,
        )
    if details.status == "unauthenticated":
        bundle_diagnostics = [*bundle_diagnostics, details.message]

    tsa_inputs = _checkpoint_tsa_receipts(body)
    tsa_receipts: list[dict[str, Any]] = []
    hex_hash = composite.removeprefix("sha256:")
    for index, receipt in enumerate(tsa_inputs, start=1):
        label = _checkpoint_receipt_label(receipt, index)
        receipt_result = {
            "provider": receipt.get("provider")
            if isinstance(receipt.get("provider"), str)
            else None,
            "url": receipt.get("url") if isinstance(receipt.get("url"), str) else None,
            "requested_at": receipt.get("requested_at")
            if isinstance(receipt.get("requested_at"), str)
            else None,
            "checked": check_tsa,
            "verified": None,
            "reason": None,
        }
        if not check_tsa:
            receipt_result["reason"] = "skipped"
            tsa_receipts.append(receipt_result)
            continue
        if not isinstance(receipt.get("receipt_b64"), str):
            reason = receipt.get("_invalid") or "receipt_b64 missing"
            receipt_result["verified"] = False
            receipt_result["reason"] = f"{label}: {reason}"
            tsa_receipts.append(receipt_result)
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"TSA: {receipt_result['reason']}",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="supported",
                        reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                        message="checkpoint composite_hash matches chain_heads",
                        checkpoint_id=checkpoint_id,
                    ),
                    _checkpoint_signature_claim(
                        verdict="supported",
                        reason_code="CHECKPOINT_SIGNATURE_SUPPORTED",
                        message="checkpoint signature verified",
                        key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                    ),
                    _checkpoint_tsa_claim(tsa_receipts),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                public_key=trusted_pub,
                key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                trust_source=trust_source,
                self_attested=trust_source.startswith("self-attested"),
                tsa_present=True,
                tsa_checked=True,
                tsa_verified=False,
                tsa_reason=receipt_result["reason"],
                tsa_url=receipt_result["url"],
                tsa_requested_at=receipt_result["requested_at"],
                tsa_receipts=tsa_receipts,
                diagnostics=bundle_diagnostics,
            )
        ok, reason = _verify_tsa_receipt(receipt["receipt_b64"], hex_hash)
        receipt_result["verified"] = ok
        receipt_result["reason"] = reason
        tsa_receipts.append(receipt_result)
        if not ok:
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"TSA: {label}: {reason}",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="supported",
                        reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                        message="checkpoint composite_hash matches chain_heads",
                        checkpoint_id=checkpoint_id,
                    ),
                    _checkpoint_signature_claim(
                        verdict="supported",
                        reason_code="CHECKPOINT_SIGNATURE_SUPPORTED",
                        message="checkpoint signature verified",
                        key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                    ),
                    _checkpoint_tsa_claim(tsa_receipts),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                public_key=trusted_pub,
                key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                trust_source=trust_source,
                self_attested=trust_source.startswith("self-attested"),
                tsa_present=True,
                tsa_checked=True,
                tsa_verified=False,
                tsa_reason=reason,
                tsa_url=receipt_result["url"],
                tsa_requested_at=receipt_result["requested_at"],
                tsa_receipts=tsa_receipts,
                diagnostics=bundle_diagnostics,
            )

    first_receipt = tsa_receipts[0] if tsa_receipts else None
    tsa_present = bool(tsa_receipts)
    tsa_checked = tsa_present and check_tsa
    tsa_verified = (
        all(receipt.get("verified") is True for receipt in tsa_receipts) if tsa_checked else None
    )
    tsa_reason = None
    if tsa_checked:
        tsa_reason = (
            f"{len(tsa_receipts)} TSA receipt(s) match composite_hash"
            if len(tsa_receipts) != 1
            else str(first_receipt.get("reason"))
        )

    success_claims = [
        *bundle_claims,
        _checkpoint_composite_claim(
            verdict="supported",
            reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
            message="checkpoint composite_hash matches chain_heads",
            checkpoint_id=checkpoint_id,
        ),
        _checkpoint_signature_claim(
            verdict="supported",
            reason_code="CHECKPOINT_SIGNATURE_SUPPORTED",
            message="checkpoint signature verified",
            key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
        ),
    ]
    if tsa_checked:
        success_claims.append(_checkpoint_tsa_claim(tsa_receipts))

    return _checkpoint_base_result(
        body,
        ok=True,
        artifact=artifact,
        claims=success_claims,
        semantics=semantics,
        composite_hash=composite,
        chain_heads_count=len(chain_heads_raw),
        public_key=trusted_pub,
        key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
        trust_source=trust_source,
        self_attested=trust_source.startswith("self-attested"),
        tsa_present=tsa_present,
        tsa_checked=tsa_checked,
        tsa_verified=tsa_verified,
        tsa_reason=tsa_reason,
        tsa_url=(
            first_receipt.get("url")
            if isinstance(first_receipt, dict) and isinstance(first_receipt.get("url"), str)
            else None
        ),
        tsa_requested_at=(
            first_receipt.get("requested_at")
            if isinstance(first_receipt, dict)
            and isinstance(first_receipt.get("requested_at"), str)
            else None
        ),
        tsa_receipts=tsa_receipts,
        diagnostics=bundle_diagnostics,
    )


def verify_checkpoint(
    checkpoint_path: str | Path,
    *,
    expected_public_key: str | None = None,
    public_key_url: str | None = None,
    key_manifest: str | None = None,
    self_attested: bool = False,
    check_tsa: bool = True,
    require_signed_details: bool = False,
    trust_root: str | Path | None = None,
) -> VerifyResult:
    """Verify a checkpoint file.

    ``trust_root`` replaces the bundled trust root, like ``--trust-root``.
    """
    with _signed_key_manifest_trust_root(trust_root):
        return _settle_checkpoint_result(
            _resolve_and_verify_checkpoint(
                checkpoint_path,
                expected_public_key=expected_public_key,
                public_key_url=public_key_url,
                key_manifest=key_manifest,
                self_attested=self_attested,
                check_tsa=check_tsa,
                require_signed_details=require_signed_details,
            )
        )


def _settle_checkpoint_result(result: VerifyResult) -> VerifyResult:
    """A result that rests on a key list nobody vouches for is never a success."""

    if result.ok and str(result.trust_source or "").startswith(UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE):
        result.ok, result.exit_code = False, EXIT_NOT_PROVEN
        result.error = f"KEY_LIST_UNAUTHENTICATED: {UNAUTHENTICATED_KEY_LIST_WARNING}"
        result.diagnostics = [*result.diagnostics, result.error]
    return result


def _resolve_and_verify_checkpoint(
    checkpoint_path: str | Path,
    *,
    expected_public_key: str | None,
    public_key_url: str | None,
    key_manifest: str | None,
    self_attested: bool,
    check_tsa: bool,
    require_signed_details: bool,
) -> VerifyResult:
    key_manifest_source = key_manifest
    if (
        key_manifest_source is None
        and not self_attested
        and expected_public_key is None
        and public_key_url is None
    ):
        key_manifest_source = _pinned_key_manifest_source()
    result = _verify_checkpoint_core(
        checkpoint_path,
        expected_public_key=expected_public_key,
        public_key_url=public_key_url,
        key_manifest_source=key_manifest_source,
        self_attested=self_attested,
        check_tsa=check_tsa,
        require_signed_details=require_signed_details,
    )
    if not check_tsa and str(result.error or "").startswith(CHECKPOINT_TSA_CHAIN_FAILED):
        # The caller asked for the timestamp not to be judged (``--no-tsa``).
        # Only a result that was otherwise good gets this error, so the rest
        # of the checkpoint stands.
        result.ok, result.error, result.exit_code = True, None, 0
    return result
