"""Building the report for an export."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from datetime import datetime, timezone
from dataclasses import replace
from pathlib import Path
from typing import Any

from keel_verifier.canonical.permit_binding import FIXED_FIELD_BINDING_VERSIONS
from keel_verifier import (
    standing_approval as _standing_approval,
    classification_basis as _classification_basis,
)
from keel_verifier.signed_details import SignedDetails, check_export_envelope
from keel_verifier.verdicts import (
    ClaimVerdict,
    VerificationReport,
    legacy_semantics,
    verdict_value,
)
from keel_verifier.semantics import ResolvedSemantics
from keel_verifier.schemas.artifact_ref import ArtifactRef
from keel_verifier.checks.constants import (
    _UNAUTHENTICATED_KEY_LIST,
    UNAUTHENTICATED_KEY_LIST_WARNING,
    WALK_UNKNOWN_CHAIN_FORMAT,
    WALK_CLOSURE_SIGNATURE_INVALID,
    WALK_CLOSURE_DIGEST_MISMATCH,
    WALK_CLOSURE_DIGEST_MISSING,
    WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH,
    WALK_CHECKPOINT_INVALID,
    WALK_END_NOT_CONFIRMED,
    WALK_LIMIT_PAYLOADS,
    WALK_LIMIT_END,
    WORKFLOW_EVIDENCE_SCHEMA_INVALID,
    WORKFLOW_SIGNATURE_INVALID,
    WORKFLOW_AMENDMENT_ORDER_INVALID,
    WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH,
    INCIDENT_MANIFEST_SCHEMA_INVALID,
    INCIDENT_UNKNOWN_MANIFEST_VERSION,
    PERMIT_DECISION_CLAIM_NAME,
    EXIT_NOT_PROVEN,
)
from keel_verifier.checks.documents import (
    _content_hash,
    _parse_iso_or_none,
    _export_json_ambiguity,
    _load_export_json_document,
    _json_or_none,
)
from keel_verifier.checks.signatures import _verify_ed25519
from keel_verifier.checks.artifact_ref import _artifact_ref_to_dict
from keel_verifier.checks.claims import (
    _subject,
    _single_subject_claim,
    _report_diagnostics,
    _enforce_required_claims,
)
from keel_verifier.checks.permit_decision import _find_permit_decision_evidence


WALK_NO_CHAIN_ENTRIES = "WALK_NO_CHAIN_ENTRIES"
CLOSURE_NO_CHAIN_ENTRIES = "CLOSURE_NO_CHAIN_ENTRIES"
_NO_CHAIN_ENTRIES_MARKER = "bundle has no chain entries"


def _failure_from_output(stdout: str, stderr: str) -> tuple[str, str]:
    text = f"{stderr}\n{stdout}"
    match = re.search(r"FAILED:\s+([A-Z][A-Z0-9_]+):\s*(.*)", text)
    if match:
        return match.group(1), match.group(2).strip()
    lowered = text.lower()
    if "content hash mismatch" in lowered:
        return "CONTENT_HASH_MISMATCH", "content hash mismatch"
    if "signature verification failed" in lowered:
        return "SIGNATURE_VERIFICATION_FAILED", "signature verification failed"
    if "export manifest is unsigned" in lowered:
        return "MANIFEST_SIGNATURE_MISSING", "export manifest is unsigned"
    if "export is not json" in lowered:
        return "EXPORT_STRUCTURE_INVALID", "export is not JSON"
    match = re.search(r"FAILED:\s*(.*)", text)
    return "VERIFICATION_FAILED", (match.group(1).strip() if match else text.strip())


def _export_artifact_dict(
    *,
    export_path: Path,
    manifest_path: Path,
    export_data: bytes | None = None,
    manifest_data: bytes | None = None,
    artifact_ref: ArtifactRef | None = None,
) -> dict[str, Any]:
    artifact: dict[str, Any] = {
        "kind": "export",
        "manifest_path": str(manifest_path),
        "payload_path": str(export_path),
    }
    if manifest_data is not None:
        artifact["manifest_hash"] = _content_hash(manifest_data)
    if export_data is not None:
        artifact["payload_hash"] = _content_hash(export_data)
    if artifact_ref is not None:
        artifact["artifact_ref"] = _artifact_ref_to_dict(artifact_ref)
    return artifact


_PERMIT_VIEW_CANONICAL_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("permit_id", ("permit_id",)),
    ("decision", ("decision",)),
    ("issued_at", ("issued_at",)),
    ("expires_at", ("expires_at",)),
    ("authorized_action", ("action_name", "operation")),
    ("provider", ("provider",)),
    ("model", ("model",)),
    ("scope", ("project_id",)),
    ("policy", ("policy_id", "reason")),
    ("subject", ("subject_id",)),
    ("account", ("account_id",)),
    # The signed reason code on its own, even when ``policy`` holds the
    # policy id: the human view tells a throttle or a Keel-side failure from
    # a policy denial by it. ``authorization_outcome`` is read when signed.
    ("reason", ("reason",)),
    ("authorization_outcome", ("authorization_outcome",)),
)

_PERMIT_VIEW_V2_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("permit_id", ("id", "permit_id")),
    ("decision", ("decision",)),
    ("issued_at", ("created_at", "issued_at")),
    ("expires_at", ("expires_at",)),
    ("authorized_action", ("action_name", "operation")),
    ("provider", ("resource_provider", "provider")),
    ("model", ("resource_model", "model")),
    ("scope", ("project_id",)),
    ("policy", ("policy_id", "reason")),
    ("subject", ("subject_id",)),
    ("account", ("account_id",)),
    # The signed reason code on its own, even when ``policy`` holds the
    # policy id: the human view tells a throttle or a Keel-side failure from
    # a policy denial by it. ``authorization_outcome`` is read when signed.
    ("reason", ("reason",)),
    ("authorization_outcome", ("authorization_outcome",)),
)

_PERMIT_V2_SLOT_CLAIMS: tuple[str, ...] = (
    "permit.operator_approval.v1",
    "permit.operator_approval.v2",
    "permit.operator_approved.v1",
    "permit.counter_signature.v1",
    "permit.counter_signature.v2",
    "permit.counter_signed.v1",
    "permit.audit_attestation.v1",
    "permit.audit_attestation.v2",
    "permit.audit_attested.v1",
)


def _permit_view_fields(
    source: dict[str, Any],
    mapping: tuple[tuple[str, tuple[str, ...]], ...],
) -> dict[str, Any]:
    view: dict[str, Any] = {}
    for key, names in mapping:
        for name in names:
            value = source.get(name)
            if isinstance(value, bool):
                continue
            if isinstance(value, str) and value:
                view[key] = value
                break
            if isinstance(value, (int, float)):
                view[key] = value
                break
    return view


def _standing_approval_permit_view(document: Any) -> dict[str, Any] | None:
    """Coverage view for a permit whose signed reason is standing-approval coverage.

    Call only after ``permit.decision.v1`` is ``supported`` for ``document``:
    that claim already validated the receipt block against the signed binding,
    so a failure here means the inputs changed and nothing is projected.
    """

    if not isinstance(document, dict):
        return None
    evidence, _ = _find_permit_decision_evidence(document)
    canonical = evidence.get("canonical_payload") if isinstance(evidence, dict) else None
    if not isinstance(canonical, dict) or not _standing_approval.is_covered_reason(
        canonical.get("reason")
    ):
        return None
    try:
        receipt = _standing_approval.check_against_signed(canonical, document)
    except _standing_approval.StandingApprovalError:
        return None
    return _standing_approval.coverage_view(canonical, receipt)


def _permit_decision_context_view(canonical: Mapping[str, Any]) -> dict[str, Any]:
    """The signed decision context of a verified binding, or the statement that none was recorded.

    v10 (and v11, unless it signs null) signs a permit-decision-context-v2 block at the top level. An older binding may carry a v1
    block in its constraints (validated when the binding was checked). A valid binding with neither
    is legacy: its context was not recorded, and nothing is inferred or added.
    """

    from keel_verifier.decision_context import NOT_RECORDED, present_context, present_context_v2, valid_context_v2

    context = canonical.get("decision_context")
    if canonical.get("binding_version") in FIXED_FIELD_BINDING_VERSIONS and valid_context_v2(context, mode="online"):
        return {"status": "recorded", "version": "keel.permit_decision_context.v2", "mode": "online",
                "statement": present_context_v2(context)}
    constraints = canonical.get("constraints")
    legacy = constraints.get("decision_context") if isinstance(constraints, dict) else None
    if isinstance(legacy, dict):
        return {"status": "recorded", "version": "keel.permit_decision_context.v1", "mode": legacy.get("mode"),
                "statement": [present_context(legacy)]}
    return {"status": "not_recorded", "statement": [NOT_RECORDED]}


def _attach_permit_view(
    artifact: dict[str, Any],
    claims: list[ClaimVerdict],
    export_document: Any,
) -> None:
    """Surface a permit's VERIFIED signed fields into ``artifact["permit"]``.

    Populated only when the signature over those fields verified (the relevant
    claim is ``supported``), so the human report never shows permit identity or
    action fields the verifier did not actually authenticate. Purely additive to
    the artifact dict; it does not affect any verdict, exit code, or claim.
    """
    if not isinstance(export_document, dict):
        return
    verdicts = {claim.name: claim.aggregate_verdict for claim in claims}

    if verdicts.get(PERMIT_DECISION_CLAIM_NAME) == "supported":
        evidence, _ = _find_permit_decision_evidence(export_document)
        canonical = evidence.get("canonical_payload") if isinstance(evidence, dict) else None
        if isinstance(canonical, dict):
            view = _permit_view_fields(canonical, _PERMIT_VIEW_CANONICAL_FIELDS)
            if view:
                coverage = _standing_approval_permit_view(export_document)
                if coverage is not None:
                    view["standing_approval"] = coverage
                view["decision_context"] = _permit_decision_context_view(canonical)
                basis_block = _classification_basis.block_from_constraints(
                    canonical.get("constraints")
                )
                if basis_block is not None:
                    try:
                        view["classification_basis"] = _classification_basis.adjudicate(
                            basis_block
                        ).as_dict()
                    except _classification_basis.ClassificationBasisError:
                        pass
                artifact["permit"] = view
                return

    if any(verdicts.get(name) == "supported" for name in _PERMIT_V2_SLOT_CLAIMS):
        view = _permit_view_fields(export_document, _PERMIT_VIEW_V2_FIELDS)
        if view:
            artifact["permit"] = view


def _export_report(
    *,
    ok: bool,
    exit_code: int,
    artifact: dict[str, Any],
    claims: list[ClaimVerdict],
    semantics: ResolvedSemantics | None = None,
    error: str | None = None,
    diagnostics: list[str] | None = None,
    requested_claims: Collection[str] = (),
) -> VerificationReport:
    claims, ok, enforced_exit_code, error = _enforce_required_claims(
        claims=claims,
        semantics=semantics,
        ok=ok,
        exit_code=exit_code,
        error=error,
        subject_type="claim_set_requirement",
        subject_id=artifact.get("manifest_path"),
        evidence=["manifest.claim_set"],
    )
    if enforced_exit_code is not None:
        exit_code = enforced_exit_code
    # A claim the caller explicitly asked for (for example with --walk-events
    # or --verify-closure) is part of what "ok" asserts: if it is required and
    # not supported, the verification as a whole did not succeed.
    unsupported_requested = sorted(
        {
            claim.name
            for claim in claims
            if claim.name in requested_claims
            and claim.required
            and claim.aggregate_verdict != verdict_value("supported")
        }
    )
    # A disproved claim fails the run even when nobody asked for it: the
    # evidence contradicts itself, whatever else about it checks out.
    disproved = [
        claim for claim in claims if claim.aggregate_verdict == verdict_value("disproved")
    ]
    if disproved:
        ok = False
        if exit_code == 0:
            exit_code = 1
        if error is None:
            first = disproved[0]
            error = f"{first.reason_code or first.name}: {first.message or 'claim disproved'}"
    if unsupported_requested:
        ok = False
        if exit_code == 0:
            exit_code = 1
        if error is None:
            error = "requested claims not supported: " + ", ".join(unsupported_requested)
    return VerificationReport(
        ok=ok,
        exit_code=exit_code,
        artifact=artifact,
        claims=claims,
        error=error,
        diagnostics=_report_diagnostics(diagnostics, semantics),
        semantics=semantics.report_semantics() if semantics is not None else legacy_semantics(),
    )


MANIFEST_COMMITMENT_VERSION = "keel.export_manifest_commitment.v1"


def _export_signed_details(
    export_data: bytes, manifest: Mapping[str, Any], *, trusted_pub: str
) -> SignedDetails:
    """Whether Keel signed the manifest's own fields, and whether they describe this export.

    ``manifest.signature`` covers ``content_hash`` only. ``claim_set`` decides
    which checks run, and the project, dates and labels say what the export is
    about, so they need a signature of their own.
    """

    ambiguity = _export_json_ambiguity(export_data)
    if ambiguity is not None:
        return SignedDetails("unsupported", ambiguity, reason_code="EXPORT_JSON_AMBIGUOUS")
    details = check_export_envelope(manifest, public_key=trusted_pub, verify=_verify_ed25519)
    if details.status == "disproved":
        return details
    if details.status == "unauthenticated" and _export_must_have_envelope(
        _json_or_none(export_data)
    ):
        return SignedDetails(
            "disproved",
            "the manifest has no envelope_signature, but Keel signs one for every compliance "
            "export of this date: it was removed, so the manifest's fields cannot be trusted",
            reason_code="MANIFEST_ENVELOPE_SIGNATURE_REMOVED",
        )
    return _manifest_commitment_problem(export_data, manifest) or details


def _manifest_commitment_problem(
    export_data: bytes, manifest: Mapping[str, Any], *, unsigned: bool = False
) -> SignedDetails | None:
    """Why a manifest is not the one its signed export says it must have, or None.

    An export can state, in its own signed bytes, that its manifest is signed
    too, in which format, and which export it describes. An export that states
    nothing is an older one, or in a format with no place for the statement.
    ``unsigned`` says that no signature of this manifest was checked.
    """

    try:
        document = _load_export_json_document(export_data)
    except Exception:
        return None
    if not isinstance(document, dict) or "manifest_commitment" not in document:
        return None
    commitment = document["manifest_commitment"]
    version = commitment.get("version") if isinstance(commitment, dict) else None
    if isinstance(version, str) and version != MANIFEST_COMMITMENT_VERSION:
        return SignedDetails(
            "unsupported",
            f"this verifier does not read manifest commitment format {version!r}, so the "
            "manifest was not checked against the export; use a newer keel-verifier",
            reason_code="MANIFEST_COMMITMENT_VERSION_UNSUPPORTED",
        )
    identity = commitment.get("manifest_identity") if isinstance(commitment, dict) else None
    if (
        version is None
        or commitment.get("envelope_required") is not True
        or not isinstance(commitment.get("envelope_version"), str)
        or not isinstance(identity, dict)
    ):
        problem = "the signed export's manifest_commitment is malformed"
    elif unsigned or not manifest.get("envelope_signature"):
        problem = "the export says its manifest is signed, but this manifest is not"
    elif manifest.get("envelope_version") != commitment["envelope_version"]:
        problem = "the manifest's envelope_version is not the one the signed export names"
    else:
        # A member that the manifest lacks must be null in the commitment.
        different = sorted(k for k, value in identity.items() if manifest.get(k) != value)
        if not different:
            return None
        problem = f"the manifest does not describe this export: {', '.join(different)} differ"
    return SignedDetails("disproved", problem, reason_code="MANIFEST_COMMITMENT_MISMATCH")


def _export_integrity_claim(
    *,
    export_path: Path,
    manifest_path: Path,
    content_verdict: str,
    signature_verdict: str,
    reason_code: str,
    message: str,
    signature_message: str | None = None,
) -> ClaimVerdict:
    return ClaimVerdict(
        name="export.integrity.v1",
        subjects=[
            _subject(
                subject_type="payload_content_hash",
                subject_id=export_path.name,
                verdict=content_verdict,
                reason_code=(
                    "CONTENT_HASH_MATCH" if content_verdict == "supported" else reason_code
                ),
                message=(
                    "export bytes match manifest content_hash"
                    if content_verdict == "supported"
                    else message
                ),
                evidence=["manifest.content_hash", str(export_path)],
            ),
            _subject(
                subject_type="manifest_signature",
                subject_id=manifest_path.name,
                verdict=signature_verdict,
                reason_code=reason_code,
                message=signature_message or message,
                evidence=["manifest.signature", "manifest.public_key", "manifest.key_id"],
            ),
        ],
        reason_code=reason_code,
        message=message,
        evidence=["manifest.content_hash", "manifest.signature", str(export_path)],
    )


UNSIGNED_MANIFEST_MESSAGE = (
    "MANIFEST_SIGNATURE_MISSING: the manifest is unsigned. The export matches the hash "
    "in the manifest, but nothing shows that Keel produced either file"
)


def _hold_back_unproven_success(report: VerificationReport) -> VerificationReport:
    """Turn a success that rests on nothing Keel signed into exit code 2.

    That is an unsigned manifest, or a key list nothing vouches for. Every
    caller of ``verify_export_structured`` gets this, whatever it prints.
    """

    if not report.ok:
        return report
    mismatch = next(
        (
            claim
            for claim in report.claims
            if claim.name == "export.scope_identity.v1"
            and claim.aggregate_verdict == verdict_value("disproved")
        ),
        None,
    )
    if mismatch is not None:
        return replace(report, ok=False, exit_code=1, error=mismatch.message)
    reasons: list[str] = []
    if _UNAUTHENTICATED_KEY_LIST.get():
        reasons.append(f"KEY_LIST_UNAUTHENTICATED: {UNAUTHENTICATED_KEY_LIST_WARNING}")
    if report.artifact.get("manifest_signature") == "missing":
        reasons.append(UNSIGNED_MANIFEST_MESSAGE)
    if not reasons:
        return report
    artifact = dict(report.artifact)
    if artifact.get("evidence_verdict") == "VERIFIED":
        artifact["evidence_verdict"] = "INCOMPLETE"
        artifact["reason_code"] = reasons[0].partition(":")[0]
    return replace(
        report,
        ok=False,
        exit_code=EXIT_NOT_PROVEN,
        artifact=artifact,
        error=". ".join(reasons),
        diagnostics=[*report.diagnostics, *reasons],
    )


def _payload_record_count(export_data: bytes) -> int | None:
    try:
        document = _load_export_json_document(export_data)
    except Exception:
        return None
    if not isinstance(document, dict):
        return None
    records = document.get("records")
    if isinstance(records, list):
        return len(records)
    return None


def _evaluate_export_scope_identity(
    *,
    manifest: dict[str, Any],
    export_data: bytes,
    metadata_signed: bool = False,
) -> ClaimVerdict | None:
    identity_fields = (
        "export_id",
        "project_id",
        "export_type",
        "format",
        "compressed",
        "record_count",
    )
    if not any(field in manifest for field in identity_fields):
        return None
    missing = [field for field in identity_fields if field not in manifest]
    if missing:
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_IDENTITY_INCOMPLETE",
            message=f"manifest identity fields missing: {', '.join(missing)}",
            evidence=["manifest"],
            required=False,
        )

    record_count = _payload_record_count(export_data)
    if record_count is None:
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="unverifiable_scope",
            reason_code="EXPORT_SCOPE_IDENTITY_UNVERIFIABLE",
            message="export payload shape does not expose a verifiable record_count",
            evidence=["manifest", "export.records"],
            required=False,
        )
    if record_count != manifest.get("record_count"):
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="disproved",
            reason_code="EXPORT_SCOPE_RECORD_COUNT_MISMATCH",
            message=(
                f"manifest record_count={manifest.get('record_count')} "
                f"does not match payload records={record_count}"
            ),
            evidence=["manifest.record_count", "export.records"],
        )

    try:
        document = _load_export_json_document(export_data)
    except Exception:
        document = None
    project_id = document.get("project_id") if isinstance(document, dict) else None
    if (
        isinstance(manifest.get("project_id"), str)
        and isinstance(project_id, str)
        and manifest["project_id"] != project_id
    ):
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="disproved",
            reason_code="EXPORT_SCOPE_PROJECT_ID_MISMATCH",
            message="manifest project_id does not match payload project_id",
            evidence=["manifest.project_id", "export.project_id"],
        )
    if not metadata_signed and not isinstance(project_id, str):
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_PROJECT_ID_UNCONFIRMED",
            message=(
                "the manifest names a project but nothing signed confirms it: the "
                "export payload has no project_id and the manifest fields are not signed"
            ),
            evidence=["manifest.project_id", "export.project_id"],
            required=False,
        )

    return _single_subject_claim(
        "export.scope_identity.v1",
        subject_type="manifest_identity",
        subject_id=str(manifest.get("export_id") or "<unknown>"),
        verdict="supported",
        reason_code="EXPORT_SCOPE_IDENTITY_SUPPORTED",
        # The claim compares the manifest with the payload. Whether Keel signed
        # these fields is artifact.manifest_details.
        message="manifest identity fields match the export payload shape"
        + ("" if metadata_signed else "; Keel did not sign them"),
        evidence=["manifest", "export.records"],
        required=False,
    )


# From here on every compliance export Keel issues has an envelope signature.
# Keel's service has signed them since 2026-11-06, and the release that was
# deployed on 2026-12-24 does.
EXPORT_ENVELOPE_REQUIRED_FROM = datetime(2026, 12, 25, tzinfo=timezone.utc)


def _export_signed_date(export_data: bytes, manifest: Mapping[str, Any]) -> datetime | None:
    """When the export says it was made; its own signed bytes come first."""

    document = _json_or_none(export_data)
    generated_at = document.get("generated_at") if isinstance(document, dict) else None
    return _parse_iso_or_none(generated_at) or _parse_iso_or_none(manifest.get("signed_at"))


def _export_must_have_envelope(document: Any) -> bool:
    """Whether the signed export bytes themselves say an envelope was issued.

    Reads the export document, which ``manifest.signature`` covers, and never
    the manifest: whoever removed the envelope can edit that too.
    """

    if not isinstance(document, dict):
        return False
    artifact_ref = document.get("artifact_ref")
    generated_at = _parse_iso_or_none(document.get("generated_at"))
    return (
        isinstance(artifact_ref, dict)
        and artifact_ref.get("type") == "compliance_export"
        and generated_at is not None
        and generated_at >= EXPORT_ENVELOPE_REQUIRED_FROM
    )


def _count_from_output(stdout: str, label: str) -> int | None:
    match = re.search(rf"{re.escape(label)}:\s+(\d+)", stdout)
    if not match:
        return None
    return int(match.group(1))


def _workflow_claims_from_output(
    *,
    manifest: dict[str, Any],
    stdout: str,
    stderr: str,
    result: int | None,
) -> list[ClaimVerdict]:
    claims: list[ClaimVerdict] = []
    sibling_artifacts = manifest.get("sibling_artifacts")
    sibling_present = isinstance(sibling_artifacts, dict) and isinstance(
        sibling_artifacts.get("workflow_evidence"), dict
    )
    if sibling_present and "WORKFLOW-EVIDENCE: VERIFIED" in stdout:
        claims.append(
            _single_subject_claim(
                "workflow_evidence.sibling_integrity.v1",
                subject_type="workflow_evidence_sibling",
                subject_id="workflow_evidence",
                verdict="supported",
                reason_code="WORKFLOW_SIBLING_INTEGRITY_SUPPORTED",
                message="workflow evidence sibling content hash and signature are valid",
                evidence=["manifest.sibling_artifacts.workflow_evidence"],
            )
        )

    declarations = _count_from_output(stdout, "declarations_verified")
    amendments = _count_from_output(stdout, "amendments_verified")
    if declarations is not None and declarations > 0:
        claims.extend(
            [
                _single_subject_claim(
                    "workflow.declaration_signature.v1",
                    subject_type="workflow_declarations",
                    subject_id="declarations",
                    verdict="supported",
                    reason_code="WORKFLOW_DECLARATION_SIGNATURE_SUPPORTED",
                    message=f"{declarations} workflow declaration signature(s) verified",
                    evidence=["workflow_evidence.declarations"],
                ),
                _single_subject_claim(
                    "workflow.effective_intent_hash.v1",
                    subject_type="workflow_declarations",
                    subject_id="declarations",
                    verdict="supported",
                    reason_code="WORKFLOW_EFFECTIVE_INTENT_HASH_SUPPORTED",
                    message="workflow effective intent hash checks verified",
                    evidence=["workflow_evidence.declarations", "workflow_evidence.amendments"],
                ),
            ]
        )
    if amendments is not None and amendments > 0:
        claims.append(
            _single_subject_claim(
                "workflow.amendment_signature.v1",
                subject_type="workflow_amendments",
                subject_id="amendments",
                verdict="supported",
                reason_code="WORKFLOW_AMENDMENT_SIGNATURE_SUPPORTED",
                message=f"{amendments} workflow amendment signature(s) verified",
                evidence=["workflow_evidence.amendments"],
            )
        )
    snapshot_checks = _count_from_output(stdout, "workflow_state_json checks")
    if snapshot_checks is not None and snapshot_checks > 0:
        claims.append(
            _single_subject_claim(
                "workflow.permit_snapshot.v1",
                subject_type="permit_workflow_snapshot",
                subject_id="workflow_state_json",
                verdict="supported",
                reason_code="WORKFLOW_PERMIT_SNAPSHOT_SUPPORTED",
                message=f"{snapshot_checks} permit workflow snapshot(s) verified",
                evidence=["export.records.workflow_state_json"],
            )
        )
    if "INCIDENT-BUNDLE: VERIFIED" in stdout:
        claims.append(
            _single_subject_claim(
                "incident.bundle_manifest.v1",
                subject_type="incident_bundle",
                subject_id="incident.zip",
                verdict="supported",
                reason_code="INCIDENT_BUNDLE_MANIFEST_SUPPORTED",
                message="incident bundle manifest v2 file set and schemas verified",
                evidence=["incident.zip", "manifest"],
            )
        )

    if result is None:
        return claims
    if result == 0:
        return claims

    reason_code, message = _failure_from_output(stdout, stderr)
    lowered = message.lower()
    if reason_code == WORKFLOW_EVIDENCE_SCHEMA_INVALID:
        if "workflow_evidence content_hash mismatch" in lowered:
            claim_name = "workflow_evidence.sibling_integrity.v1"
            verdict = "disproved"
        elif "declaration_signed_at" in lowered or "declarations[" in lowered:
            claim_name = "workflow.declaration_signature.v1"
            verdict = "insufficient_evidence"
        else:
            claim_name = "workflow.effective_intent_hash.v1"
            verdict = "insufficient_evidence"
    elif reason_code == WORKFLOW_SIGNATURE_INVALID:
        if "amendment" in lowered:
            claim_name = "workflow.amendment_signature.v1"
        elif "workflow_evidence" in lowered:
            claim_name = "workflow_evidence.sibling_integrity.v1"
        else:
            claim_name = "workflow.declaration_signature.v1"
        verdict = "disproved"
    elif reason_code == WORKFLOW_AMENDMENT_ORDER_INVALID:
        claim_name = "workflow.effective_intent_hash.v1"
        verdict = "disproved"
    elif reason_code == WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH:
        claim_name = (
            "workflow.permit_snapshot.v1"
            if "permit_records[" in lowered
            else "workflow.effective_intent_hash.v1"
        )
        verdict = "disproved"
    elif reason_code in {INCIDENT_MANIFEST_SCHEMA_INVALID, INCIDENT_UNKNOWN_MANIFEST_VERSION}:
        claim_name = "incident.bundle_manifest.v1"
        verdict = "disproved"
    else:
        claim_name = "workflow.effective_intent_hash.v1"
        verdict = "unverifiable_scope"
    claims.append(
        _single_subject_claim(
            claim_name,
            subject_type="workflow_or_incident",
            subject_id=None,
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=["export", "manifest"],
        )
    )
    return claims


def _walk_claim_from_output(
    *,
    stdout: str,
    stderr: str,
    result: int,
) -> ClaimVerdict:
    if result == 0 and "WALK-EVENTS: VERIFIED" in stdout:
        # Counts are read from the summary the walk prints last. Earlier lines
        # echo export-supplied values such as chain_scope, which must not be
        # able to stand in for a count.
        summary = stdout.rsplit("WALK-EVENTS: VERIFIED", 1)[-1]
        entries = _count_from_output(summary, "entries_walked")
        bridges = _count_from_output(summary, "proof_bridge_entries") or 0
        evidence = ["export.chain_entries", "export.records.chain_entries"]
        # Proof-bridge entries prove the links between disclosed records; they
        # are not subjects in their own right, so a walk of bridges alone has
        # nothing to adjudicate.
        if entries is not None and entries - bridges <= 0:
            verdict = "insufficient_evidence"
            reason_code = "WALK_NO_EVALUABLE_SUBJECTS"
            message = "walk-events found zero evaluable chain entries"
        elif bridges:
            disclosed = (entries or 0) - bridges
            verdict = "supported"
            reason_code = "WALK_EVENTS_SUPPORTED"
            message = (
                "governance chain local continuity verified across "
                f"{disclosed} disclosed {'record' if disclosed == 1 else 'records'} "
                f"and {bridges} proof-bridge {'entry' if bridges == 1 else 'entries'} "
                "carrying selector metadata only"
            )
            evidence.append(
                "export.scope_faithfulness.segments.chain_evidence.proof_bridge_records"
            )
        else:
            verdict = "supported"
            reason_code = "WALK_EVENTS_SUPPORTED"
            message = "governance chain local continuity verified"
        partial = re.search(r"^  contents_not_checked: (\d+)", stdout, re.MULTILINE)
        if partial is not None and int(partial.group(1)):
            message += (
                f"; the contents of {partial.group(1)} "
                f"{'entry' if partial.group(1) == '1' else 'entries'} were not checked "
                "(payload partly shown or erased)"
            )
        claim = _single_subject_claim(
            "governance_chain.local_continuity.v1",
            subject_type="governance_chain",
            subject_id="chain_entries",
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=evidence,
        )
        limits = [
            limit
            for limit in (WALK_LIMIT_PAYLOADS, WALK_LIMIT_END)
            if f"  NOT CHECKED: {limit}" in summary
        ]
        return replace(claim, does_not_establish=limits)

    if result == 0 and _NO_CHAIN_ENTRIES_MARKER in stdout:
        # Nothing was walked: the evidence scope carries no chain entries. That
        # is not a disproof, and it is not support either.
        return _single_subject_claim(
            "governance_chain.local_continuity.v1",
            subject_type="governance_chain",
            subject_id="chain_entries",
            verdict="unverifiable_scope",
            reason_code=WALK_NO_CHAIN_ENTRIES,
            message=stdout.strip(),
            evidence=["export.chain_entries", "export.records.chain_entries"],
        )
    reason_code, message = _failure_from_output(stdout, stderr)
    if reason_code in {WALK_END_NOT_CONFIRMED, WALK_CHECKPOINT_INVALID}:
        verdict = "insufficient_evidence"
    elif reason_code in {"EXPORT_STRUCTURE_INVALID", WALK_UNKNOWN_CHAIN_FORMAT}:
        verdict = "unverifiable_scope"
    else:
        verdict = "disproved"
    return _single_subject_claim(
        "governance_chain.local_continuity.v1",
        subject_type="governance_chain",
        subject_id="chain_entries",
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=["export.chain_entries", "export.records.chain_entries"],
    )


def _closure_claims_from_output(
    *,
    stdout: str,
    stderr: str,
    result: int,
) -> list[ClaimVerdict]:
    claims: list[ClaimVerdict] = []
    if result == 0 and "VERIFY-CLOSURE: VERIFIED" in stdout:
        closures = _count_from_output(stdout, "closures_verified") or 0
        digest_checks = _count_from_output(stdout, "digest_checks") or 0
        if closures > 0:
            claims.append(
                _single_subject_claim(
                    "closure.signature.v1",
                    subject_type="closure",
                    subject_id="permit.closed",
                    verdict="supported",
                    reason_code="CLOSURE_SIGNATURE_SUPPORTED",
                    message=f"{closures} closure signature(s) verified",
                    evidence=["export.chain_entries[permit.closed]"],
                )
            )
        else:
            claims.append(
                _single_subject_claim(
                    "closure.signature.v1",
                    subject_type="closure",
                    subject_id="permit.closed",
                    verdict="insufficient_evidence",
                    reason_code="CLOSURE_NO_EVALUABLE_SUBJECTS",
                    message="verify-closure found zero evaluable closure subjects",
                    evidence=["export.chain_entries[permit.closed]"],
                )
            )
        if digest_checks > 0:
            claims.append(
                _single_subject_claim(
                    "closure.digest_consistency.v1",
                    subject_type="closure_digest",
                    subject_id="provider_client_response",
                    verdict="supported",
                    reason_code="CLOSURE_DIGEST_CONSISTENCY_SUPPORTED",
                    message=f"{digest_checks} closure digest reference(s) verified",
                    evidence=["export.chain_entries[permit.closed]"],
                )
            )
        if "dispatch_digest_check: PASS" in stdout:
            claims.append(
                _single_subject_claim(
                    "closure.dispatch_binding.v1",
                    subject_type="closure_dispatch_digest",
                    subject_id="dispatch_request_digest_v1",
                    verdict="supported",
                    reason_code="CLOSURE_DISPATCH_BINDING_SUPPORTED",
                    message="closure dispatch request digest matches permit binding hash",
                    evidence=[
                        "export.records.permit.binding_request_hash",
                        "export.chain_entries[permit.closed]",
                    ],
                )
            )
        return claims

    reason_code, message = _failure_from_output(stdout, stderr)
    if result == 0 and _NO_CHAIN_ENTRIES_MARKER in stdout:
        reason_code, message = CLOSURE_NO_CHAIN_ENTRIES, stdout.strip()
    if reason_code == WALK_CLOSURE_SIGNATURE_INVALID:
        claim_name = "closure.signature.v1"
        verdict = "disproved"
    elif reason_code == WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH:
        claims.append(
            _single_subject_claim(
                "closure.signature.v1",
                subject_type="closure",
                subject_id="permit.closed",
                verdict="supported",
                reason_code="CLOSURE_SIGNATURE_SUPPORTED",
                message="closure signature checks passed before dispatch binding failure",
                evidence=["export.chain_entries[permit.closed]"],
            )
        )
        claim_name = "closure.dispatch_binding.v1"
        verdict = "disproved"
    elif reason_code == WALK_CLOSURE_DIGEST_MISSING:
        claims.append(
            _single_subject_claim(
                "closure.signature.v1",
                subject_type="closure",
                subject_id="permit.closed",
                verdict="supported",
                reason_code="CLOSURE_SIGNATURE_SUPPORTED",
                message="closure signature checks passed before digest evidence failure",
                evidence=["export.chain_entries[permit.closed]"],
            )
        )
        claim_name = (
            "closure.dispatch_binding.v1"
            if "dispatch_request_digest_v1" in message
            else "closure.digest_consistency.v1"
        )
        verdict = "insufficient_evidence"
    elif reason_code == WALK_CLOSURE_DIGEST_MISMATCH:
        claims.append(
            _single_subject_claim(
                "closure.signature.v1",
                subject_type="closure",
                subject_id="permit.closed",
                verdict="supported",
                reason_code="CLOSURE_SIGNATURE_SUPPORTED",
                message="closure signature checks passed before digest consistency failure",
                evidence=["export.chain_entries[permit.closed]"],
            )
        )
        claim_name = "closure.digest_consistency.v1"
        verdict = "disproved"
    else:
        claim_name = "closure.signature.v1"
        verdict = "unverifiable_scope"
    claims.append(
        _single_subject_claim(
            claim_name,
            subject_type="closure",
            subject_id="permit.closed",
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=["export.chain_entries[permit.closed]"],
        )
    )
    return claims
