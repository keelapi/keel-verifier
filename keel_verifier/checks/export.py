"""Checking a compliance export from start to finish."""

from __future__ import annotations

import argparse
import contextlib
import io
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from keel_verifier import strict_json, signature_message as _signature_message
from keel_verifier.signed_details import (
    EXPORT_UNAUTHENTICATED,
    SignedDetails,
    signed_manifest_view,
)
from keel_verifier.verdicts import ClaimVerdict, VerificationReport, verdict_value
from keel_verifier.semantics import SemanticsDispatch, resolve_pack_semantics
from keel_verifier.native_action import check_native_action_pack, is_native_action_pack_document
from keel_verifier.schemas.artifact_ref import ArtifactRef
from keel_verifier.permit_co_signature import CO_SIGNATURE_EVIDENCE_MISSING
from keel_verifier.checks.constants import (
    SELF_ATTESTING_BUNDLE_SCHEMA_VERSION_V2,
    SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS,
    BUDGET_PARTITION_LEDGER_V2_CLAIM_NAME,
    UNTRUSTED_BUNDLE_SIGNER_TRUST_SOURCE,
    PERMIT_DECISION_CLAIM_NAME,
    PERMIT_REVOKED_CLAIM_NAME,
    PERMIT_DISPATCH_ABSENCE_CLAIM_NAME,
    PERMIT_AUTHORITY_CHAIN_CLAIM_NAME,
    AUTHORITY_REVOCATION_TEMPORAL_CLAIM_NAME,
    AUTHORITY_ROOT_STATUS_TEMPORAL_CLAIM_NAME,
    AUTHORITY_ROOT_STATUS_TEMPORAL_V2_CLAIM_NAME,
    AUTHORITY_EDGE_REVOCATION_CLAIM_NAME,
    RAIL_SETTLEMENT_RECONCILED_CLAIM_NAME,
    PERMIT_OPERATOR_APPROVAL_CLAIM_NAME,
    PERMIT_COUNTER_SIGNATURE_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTATION_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
    SUPPORTED_CO_SIGNATURE_PROFILES,
    PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME,
    PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME,
    PERMIT_OPERATOR_APPROVED_CLAIM_NAME,
    PERMIT_COUNTER_SIGNED_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTED_CLAIM_NAME,
    KEY_STATUS_COMPLETENESS_CLAIM_NAME,
    PERMIT_DECISION_ARTIFACT_TYPE,
    DISPATCH_EGRESS_BOUND_EVENT_TYPE,
)
from keel_verifier.checks.documents import (
    _content_hash,
    _is_self_attesting_bundle,
    _parse_iso_or_none,
    _entry_id,
    _load_export_json_document,
    _entry_payload,
    _json_or_none,
)
from keel_verifier.checks.signatures import _digest_signature_problem, _bundle_canonical_json_bytes
from keel_verifier.checks.key_trust import (
    _key_source_options,
    _resolve_trust_key,
    _key_manifest_source_for_args,
)
from keel_verifier.checks.allowlist import PERMANENT_ALLOWLIST
from keel_verifier.checks.artifact_ref import (
    _artifact_ref_from_export_data,
    _captured_check,
    _warn_legacy_split_export,
)
from keel_verifier.checks.claims import (
    _single_subject_claim,
    _semantic_failure_claims,
    _missing_required_claim,
    _permit_claim,
)
from keel_verifier.checks.authority_chain import (
    _authority_chain_claim,
    _authority_revocation_temporal_claim,
    _authority_root_status_temporal_claim,
    _authority_root_status_temporal_v2_claim,
    _authority_edge_revocation_claim,
    _adjudicate_permit_authority_chain_v1,
    _adjudicate_authority_revocation_temporal_v1,
)
from keel_verifier.checks.authority_status import (
    _adjudicate_authority_root_status_temporal_v1,
    _adjudicate_authority_root_status_temporal_v2,
    _adjudicate_authority_edge_revocation_v1,
)
from keel_verifier.checks.bundle import (
    _bundle_signer_untrusted,
    _bundle_signer_trust_for_args,
    _verify_self_attesting_bundle_payload,
)
from keel_verifier.checks.budget_ledger import (
    _adjudicate_quota_reservation_linkage_v1,
    _adjudicate_budget_partition_ledger_v1,
    _adjudicate_budget_partition_ledger_v2,
)
from keel_verifier.checks.scope import (
    _scope_export_declaration_present,
    _adjudicate_export_scope_faithfulness_v1,
)
from keel_verifier.checks.chain_walk import (
    _export_signed_as_other_type,
    _record_permit_id,
    _flatten_chain_entries,
    _walk_requested_events,
)
from keel_verifier.checks.permit_decision import (
    _find_permit_decision_evidence,
    _adjudicate_permit_decision_v1,
    _adjudicate_permit_review_transition_v1,
)
from keel_verifier.checks.co_signature import (
    _co_signature_evidence_entries,
    _co_signature_claim_from_document,
    _adjudicate_permit_co_signature_quorum_v1,
    _co_signature_pack_integrity_claims,
    _adjudicate_permit_co_signature_bundle_v1,
)
from keel_verifier.checks.export_report import (
    _failure_from_output,
    _export_artifact_dict,
    _standing_approval_permit_view,
    _permit_decision_context_view,
    _attach_permit_view,
    _export_report,
    _export_signed_details,
    _manifest_commitment_problem,
    _export_integrity_claim,
    _hold_back_unproven_success,
    _evaluate_export_scope_identity,
    _export_signed_date,
    _workflow_claims_from_output,
    _walk_claim_from_output,
    _closure_claims_from_output,
)
from keel_verifier.checks.export_closures import _verify_export_closures
from keel_verifier.checks.revocation import (
    _find_revocation_evidence,
    _adjudicate_permit_revoked_v1,
    _absence_claim,
    _pinned_claim_requested,
    _adjudicate_permit_dispatch_absence_after_revocation_v1,
    _recorded_dispatch_violation,
)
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
    _permit_v2_slot_claim,
    _permit_v2_auto_required_claims,
    _adjudicate_permit_v2_auto_key_status_completeness_claims,
    _synthesize_missing_bundled_required_claims,
    _permit_v2_required_claim_priority,
    _adjudicate_permit_operator_approval_v1,
    _adjudicate_permit_counter_signature_v1,
    _adjudicate_permit_audit_attestation_v1,
    _adjudicate_permit_operator_approval_v2,
    _adjudicate_permit_counter_signature_v2,
    _adjudicate_permit_audit_attestation_v2,
    _adjudicate_operator_approved_v1,
    _adjudicate_pre_dispatch_counter_signed_v1,
    _adjudicate_audit_attested_v1,
)
from keel_verifier.checks.permit_report import (
    _evidence_trust_label,
    _evidence_failure,
    _apply_approval_evidence,
    _core_permit_report,
)
from keel_verifier.checks.exact_and_review import (
    _adjudicate_permit_exact_action_v1,
    _adjudicate_permit_exact_v2,
    _adjudicate_mcp_review_journey_v1,
)
from keel_verifier.checks.rail_settlement import (
    _rail_settlement_reconciled_claim,
    _adjudicate_rail_settlement_reconciled_v1,
)
from keel_verifier.checks.workflow import _verify_export_workflow_extensions


def _chain_checks_requested(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "walk_events", False) or getattr(args, "verify_closure", False))


@dataclass
class _ChainChecks:
    """What ``--walk-events`` and ``--verify-closure`` found in one document."""

    claims: list[ClaimVerdict]
    requested: set[str]
    output: str
    error: str | None = None


def _run_requested_chain_checks(
    document: Any, args: argparse.Namespace, artifact: dict[str, Any] | None = None
) -> _ChainChecks:
    """Run the chain checks the caller asked for on an already checked document.

    ``document`` is the parsed export, or the signed body of a single-file
    bundle. A check that does not apply to it is an error, never a silent pass.
    """
    checks = _ChainChecks(claims=[], requested=set(), output="")
    fields = document if isinstance(document, dict) else {}
    is_audit = fields.get("bundle_type") == "audit_export_bundle"
    is_events = fields.get("schema") == "keel.governance_events/v1"
    data = _bundle_canonical_json_bytes(document)
    closure_claims = (
        "closure.signature.v1",
        "closure.digest_consistency.v1",
        "closure.dispatch_binding.v1",
    )
    plan = []
    if getattr(args, "walk_events", False):
        plan.append(
            ("--walk-events", ("governance_chain.local_continuity.v1",), is_audit or is_events)
        )
    if getattr(args, "verify_closure", False):
        plan.append(("--verify-closure", closure_claims, is_audit))
    for flag, names, applies in plan:
        checks.requested.update(names)
        if not applies:
            kind = fields.get("schema") or fields.get("bundle_type") or fields.get("profile")
            message = (
                f"{flag} does not apply to this file ({kind or 'unknown content'}): it has no "
                "audit chain entries to check. Run the command without the option, or use an "
                "audit export that includes chain entries"
            )
            checks.claims.append(
                _single_subject_claim(
                    names[0],
                    subject_type="requested_check",
                    subject_id=flag,
                    verdict="unverifiable_scope",
                    reason_code="REQUESTED_CHECK_NOT_APPLICABLE",
                    message=message,
                )
            )
            checks.error = checks.error or f"REQUESTED_CHECK_NOT_APPLICABLE: {message}"
            continue
        if flag == "--walk-events":
            result, stdout, stderr = _captured_check(_walk_requested_events, data, args)
            assert result is not None
            claims = [_walk_claim_from_output(stdout=stdout, stderr=stderr, result=result)]
        else:
            result, stdout, stderr = _captured_check(_verify_export_closures, data, args)
            assert result is not None
            claims = _closure_claims_from_output(stdout=stdout, stderr=stderr, result=result)
            outcomes = _execution_outcomes(document) if result == 0 else None
            if outcomes is not None and artifact is not None:
                artifact["execution_outcomes"] = outcomes
        checks.claims.extend(claims)
        checks.output += stdout + stderr
        if checks.error is None:
            if result != 0:
                code, message = _failure_from_output(stdout, stderr)
                checks.error = message if code == "VERIFICATION_FAILED" else f"{code}: {message}"
            else:
                checks.error = next(
                    (
                        f"{claim.reason_code}: {claim.message}"
                        for claim in claims
                        if claim.required and claim.aggregate_verdict != verdict_value("supported")
                    ),
                    None,
                )
    return checks


def _ledger_requested(args: argparse.Namespace) -> bool:
    return (getattr(args, "ledger_freshness_challenge", None) is not None
            or getattr(args, "ledger_minimum_last_sequence", None) is not None)


def verify_export_structured(args: argparse.Namespace) -> VerificationReport:
    try:
        with _key_source_options(args):
            return _hold_back_unproven_success(_verify_export_structured(args))
    except (OSError, RecursionError) as exc:
        # A directory, an unreadable file or JSON nested past what this process
        # can walk is a result to report, not a crash.
        message = (
            "input is nested too deeply to check"
            if isinstance(exc, RecursionError)
            else f"input could not be read: {exc}"
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact={
                "kind": "export" if getattr(args, "manifest", None) else "evidence_bundle",
                "payload_path": str(args.export_file),
            },
            claims=[],
            error=message,
        )


def _execution_outcomes(export_document: Any) -> dict[str, Any] | None:
    """What the signed export records about how each execution ended.

    A supported closure check says a closure is genuine and names the permitted
    request. These are the facts it does not speak to.
    """
    if not isinstance(export_document, dict):
        return None
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        contexts, failure = _flatten_chain_entries(export_document)
    if failure is not None or contexts is None:
        return None
    statuses: dict[str, int] = {}
    closures: dict[tuple[str, str], set[str]] = {}
    closed: set[str] = set()
    ran: set[str] = set()
    failed_events: set[str] = set()
    for context in contexts:
        entry = context["entry"]
        payload = _entry_payload(entry)
        permit_id = str(
            payload.get("permit_id") or context.get("record_permit_id") or entry.get("resource_id")
        )
        event_type = str(entry.get("event_type") or "")
        if event_type == "permit.closed":
            status = str(payload.get("closure_status") or "unknown").strip().lower()
            if status == "authority_ended":
                continue
            statuses[status] = statuses.get(status, 0) + 1
            key = (permit_id, str(payload.get("execution_id") or ""))
            closures.setdefault(key, set()).add(
                str(payload.get("closure_canonical_hash") or _entry_id(entry))
            )
            closed.add(permit_id)
        elif event_type.startswith("provider.") or event_type in {
            DISPATCH_EGRESS_BOUND_EVENT_TYPE,
            "execution.completed",
        }:
            ran.add(permit_id)
            words = {
                str(value).strip().lower()
                for value in (entry.get("outcome"), payload.get("outcome"), payload.get("status"))
                if isinstance(value, str)
            }
            if words & {"error", "failed", "failure"} or event_type.endswith((".failed", ".error")):
                failed_events.add(permit_id)
    denied = {
        str(_record_permit_id(record))
        for record in export_document.get("records") or []
        if isinstance(record, dict)
        and str(
            (record.get("permit") or record).get("decision")
            if isinstance(record.get("permit") or record, dict)
            else ""
        ).lower()
        == "deny"
    }
    return {
        "closure_statuses": dict(sorted(statuses.items())),
        "denied_permits_with_execution": sorted(denied & (ran | closed)),
        "executions_without_closure": sorted(ran - closed),
        "conflicting_closures": sorted(
            permit_id for (permit_id, _), hashes in closures.items() if len(hashes) > 1
        ),
        "failed_provider_events": sorted(failed_events),
    }


_ASSURANCE_FLAGS = (
    ("customer_profile", "--require-profile"),
    ("okta_records", "--idp-records"),
    ("openings", "--openings"),
)


def _requested_check_not_run(args: argparse.Namespace, *names: str) -> str | None:
    """Name a check the caller asked for that this input gives no way to run."""
    flags = [flag for name, flag in _ASSURANCE_FLAGS if getattr(args, name, None) not in (None, "")]
    flags += [flag for name, flag in (("walk_events", "--walk-events"),
                                      ("verify_closure", "--verify-closure"))
              if name in names and getattr(args, name, False)]
    if not flags:
        return None
    return f"REQUESTED_CHECK_NOT_APPLICABLE: {', '.join(flags)} does not apply to this input"


def _verify_export_structured(args: argparse.Namespace) -> VerificationReport:
    export_path = Path(args.export_file)
    manifest_arg = getattr(args, "manifest", None)
    manifest_path = Path(manifest_arg) if manifest_arg else None
    if manifest_path is None:
        artifact = {
            "kind": "evidence_bundle",
            "payload_path": str(export_path),
        }
        if not export_path.exists():
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=[],
                error=f"Export file not found: {export_path}",
            )
        export_data = export_path.read_bytes()
        artifact["payload_hash"] = _content_hash(export_data)
        try:
            bundle = strict_json.loads(export_data, allow_nan=False)
        except Exception as exc:
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=[],
                error=(
                    f"evidence bundle is ambiguous: {exc}"
                    if isinstance(exc, strict_json.AmbiguousJSONError)
                    else "manifest is required for legacy split-file export input; "
                    f"single-file bundle JSON parse failed: {exc}"
                ),
            )
        candidate = bundle.get("body", {}) if isinstance(bundle, dict) else {}
        profile = candidate.get("profile") if isinstance(candidate, dict) else None
        is_exact = isinstance(profile, str) and profile.startswith("keel.permit_exact/")
        if getattr(args, "core_only", False):
            not_run = _requested_check_not_run(
                argparse.Namespace(
                    walk_events=getattr(args, "walk_events", False),
                    verify_closure=getattr(args, "verify_closure", False),
                ),
                "walk_events",
                "verify_closure",
            )
            if not_run is not None:
                return _export_report(
                    ok=False, exit_code=1, artifact=artifact, claims=[], error=not_run
                )
            return _core_permit_report(args, bundle, artifact)
        if (
            (
                getattr(args, "customer_profile", None) is not None
                or getattr(args, "okta_records", None) is not None
            )
            and not is_exact
            and profile not in (SUPPORTED_CO_SIGNATURE_PROFILES | {"keel.mcp_review_journey/v1"})
        ):
            artifact.update(
                evidence_verdict="UNSUPPORTED", reason_code="ASSURANCE_PROFILE_UNSUPPORTED"
            )
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=[],
                error="Customer assurance checks require a supported AI Permit.",
            )
        if getattr(args, "openings", None) and not is_exact:
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=[],
                error="External openings require a supported exact Permit.",
            )
        if not _is_self_attesting_bundle(bundle):
            message = (
                "manifest is required for legacy split-file export input; "
                "input is not keel.evidence_bundle/v1"
            )
            if is_exact:
                unsupported = (
                    bundle.get("schema_version")
                    not in SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS
                )
                artifact["evidence_verdict"] = "UNSUPPORTED" if unsupported else "TAMPERED"
                if not unsupported:
                    message = "The exact Permit export is missing its required signature envelope."
                artifact["reason_code"] = (
                    "BUNDLE_SCHEMA_UNSUPPORTED" if unsupported else "BUNDLE_SIGNATURE_MISSING"
                )
                artifact["evidence_trust"] = _evidence_trust_label(args)
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=_co_signature_pack_integrity_claims(
                    export_data,
                    message=message,
                ),
                error=message,
            )
        (
            ok,
            error,
            body,
            claims,
            diagnostics,
            bundle_context,
        ) = _verify_self_attesting_bundle_payload(
            bundle,
            signer_trust=_bundle_signer_trust_for_args(args),
            artifact_id=export_path.name,
            check_tsa=True,
        )
        if bundle_context is not None and bundle_context.signer_trust_source:
            artifact["trust_source"] = bundle_context.signer_trust_source
        elif _bundle_signer_untrusted(claims):
            artifact["trust_source"] = UNTRUSTED_BUNDLE_SIGNER_TRUST_SOURCE
        if body is not None:
            artifact["body_schema"] = body.get("schema")
            artifact["artifact_ref"] = body.get("artifact_ref")
        exact_profile = (
            str(body.get("profile"))
            if isinstance(body, dict) and isinstance(body.get("profile"), str)
            else None
        )
        supported_exact_profiles = {
            "keel.permit_exact/v1",
            "keel.permit_exact/v2",
            "keel.permit_exact/v3",
            "keel.permit_exact/v4",
        }
        if ok and exact_profile == "keel.mcp_review_journey/v1" and isinstance(body, dict):
            journey_claims, journey_summary, journey_error = _adjudicate_mcp_review_journey_v1(
                body=body, args=args
            )
            claims.extend(journey_claims)
            if journey_error is not None:
                ok = False
                error = journey_error
                diagnostics.append(journey_error)
            artifact.update(
                {
                    "kind": "mcp_review_journey",
                    "profile": exact_profile,
                    "journey": journey_summary,
                }
            )
        if (
            ok
            and exact_profile is not None
            and exact_profile.startswith("keel.permit_exact/")
            and exact_profile not in supported_exact_profiles
        ):
            ok = False
            error = (
                "PERMIT_EXACT_PROFILE_UNSUPPORTED: "
                f"this verifier does not adjudicate {exact_profile}"
            )
            diagnostics.append(error)
            artifact.update(
                {
                    "kind": "permit_exact",
                    "profile": exact_profile,
                    "unsupported_profile": True,
                }
            )
        if (
            ok
            and isinstance(body, dict)
            and exact_profile in supported_exact_profiles
        ):
            decision_claim = _adjudicate_permit_decision_v1(
                export_document=body,
                key_manifest_source=_key_manifest_source_for_args(args),
            )
            claims.append(decision_claim)
            profile = str(body.get("profile"))
            if profile in {
                "keel.permit_exact/v2",
                "keel.permit_exact/v3",
                "keel.permit_exact/v4",
            }:
                exact_claims, exact_summary = _adjudicate_permit_exact_v2(
                    body=body,
                    decision_claim=decision_claim,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            else:
                exact_claim, exact_summary = _adjudicate_permit_exact_action_v1(
                    body=body,
                    decision_claim=decision_claim,
                )
                exact_claims = [exact_claim]
            claims.extend(exact_claims)
            failed_exact_claim = next(
                (
                    claim
                    for claim in exact_claims
                    if claim.required
                    and claim.aggregate_verdict != verdict_value("supported")
                ),
                None,
            )
            if failed_exact_claim is not None:
                ok = False
                error = (
                    failed_exact_claim.message
                    or failed_exact_claim.reason_code
                    or "Exact Permit verification did not complete."
                )
                diagnostics.append(error)
            else:
                if (
                    isinstance(exact_summary, dict)
                    and decision_claim.aggregate_verdict
                    == verdict_value("supported")
                ):
                    coverage = _standing_approval_permit_view(body)
                    if coverage is not None:
                        exact_summary["standing_approval"] = coverage
                    evidence, _ = _find_permit_decision_evidence(body)
                    canonical = evidence.get("canonical_payload") if isinstance(evidence, dict) else None
                    if isinstance(canonical, dict):
                        exact_summary["decision_context"] = _permit_decision_context_view(canonical)
                artifact.update(
                    {
                        "kind": "permit_exact",
                        "profile": profile,
                        "permit": exact_summary,
                    }
                )
            transition = body.get("review_transition")
            if (
                isinstance(transition, dict)
                and transition.get("status") == "present"
            ):
                transition_claim = _adjudicate_permit_review_transition_v1(
                    export_document=body,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
                claims.append(transition_claim)
                if transition_claim.aggregate_verdict != verdict_value(
                    "supported"
                ):
                    ok = False
                    error = (
                        transition_claim.message
                        or transition_claim.reason_code
                        or "Human-review transition verification did not complete."
                    )
        if (
            ok
            and isinstance(body, dict)
            and exact_profile is not None
            and exact_profile.startswith("keel.permit_co_signature/")
            and exact_profile not in SUPPORTED_CO_SIGNATURE_PROFILES
        ):
            ok = False
            error = (
                "PERMIT_CO_SIGNATURE_PROFILE_UNSUPPORTED: "
                f"this verifier does not adjudicate {exact_profile}"
            )
            diagnostics.append(error)
            artifact.update(
                {
                    "kind": "permit_co_signature",
                    "profile": exact_profile,
                    "unsupported_profile": True,
                }
            )
        elif (
            ok
            and isinstance(body, dict)
            and exact_profile in SUPPORTED_CO_SIGNATURE_PROFILES
        ):
            (
                co_signature_claims,
                co_signature_ok,
                co_signature_error,
                co_signature_summary,
            ) = _adjudicate_permit_co_signature_bundle_v1(
                body=body,
                key_manifest_source=_key_manifest_source_for_args(args),
            )
            claims.extend(co_signature_claims)
            if not co_signature_ok:
                ok = False
                error = co_signature_error
                diagnostics.append(
                    co_signature_error
                    or "Permit co-signature verification did not complete."
                )
            else:
                artifact.update(
                    {
                        "kind": "permit_co_signature",
                        "profile": exact_profile,
                        "permit": co_signature_summary,
                    }
                )
        elif (
            ok
            and isinstance(body, dict)
            and _co_signature_evidence_entries(body)
        ):
            # Co-signature evidence rode along inside a bundle body that
            # declares no profile this verifier adjudicates. Reporting the
            # envelope as verified would present an unexamined ceremony as a
            # checked one, so refuse instead of narrowing silently.
            ok = False
            error = (
                "CO_SIGNATURE_PROFILE_UNDECLARED: bundle body carries "
                "co-signature evidence but declares no adjudicable "
                "co-signature profile"
            )
            diagnostics.append(error)
            artifact.update(
                {
                    "kind": "permit_co_signature",
                    "profile": exact_profile,
                    "unsupported_profile": True,
                }
            )
        if (
            ok
            and bundle.get("schema_version")
            == SELF_ATTESTING_BUNDLE_SCHEMA_VERSION_V2
            and exact_profile
            not in (
                SUPPORTED_CO_SIGNATURE_PROFILES
                | supported_exact_profiles
                | {"keel.mcp_review_journey/v1"}
            )
        ):
            # v2 exists precisely so that a body profile cannot be ignored.
            # Reaching here means the profile was never adjudicated, so the
            # envelope claim alone must not be reported as a verification.
            ok = False
            error = (
                "EVIDENCE_BUNDLE_V2_PROFILE_UNADJUDICATED: "
                f"this verifier does not adjudicate body profile {exact_profile!r}"
            )
            diagnostics.append(error)
            artifact["unsupported_profile"] = True
        elif (
            ok
            and isinstance(body, dict)
            and body.get("profile") is not None
            and exact_profile
            not in (
                SUPPORTED_CO_SIGNATURE_PROFILES
                | supported_exact_profiles
                | {"keel.mcp_review_journey/v1"}
            )
        ):
            # A v1 container keeps verifying, as every issued one must, but the
            # report says that only the signature was checked.
            artifact["profile_not_adjudicated"] = str(body.get("profile"))
            diagnostics.append(
                "EVIDENCE_BUNDLE_PROFILE_NOT_ADJUDICATED: the signature was checked, but this "
                f"verifier does not check the contents of body profile {body.get('profile')!r}"
            )
        if bundle_context is not None:
            claims = [
                *claims,
                *_adjudicate_quota_reservation_linkage_v1(
                    body,
                    bundle_context=bundle_context,
                ),
                *_adjudicate_budget_partition_ledger_v1(body),
                *_adjudicate_budget_partition_ledger_v2(
                    body,
                    require_bundle_project=True,
                    key_manifest_source=_key_manifest_source_for_args(args),
                    expected_freshness_challenge=getattr(
                        args, "ledger_freshness_challenge", None
                    ),
                    minimum_last_sequence=getattr(
                        args, "ledger_minimum_last_sequence", None
                    ),
                ),
            ]
        if exact_profile == "keel.mcp_review_journey/v1":
            artifact["evidence_trust"] = _evidence_trust_label(args)
            if ok:
                reviewed_evidence = {}
                nonce_digests = set()
                for slot in ("reviewed_permit_bundle", "execution_permit_bundle"):
                    nested = body.get(slot)
                    if not isinstance(nested, dict):
                        continue
                    inner = nested["body"]
                    checked = _adjudicate_permit_decision_v1(
                        export_document=inner,
                        key_manifest_source=_key_manifest_source_for_args(args),
                    )
                    child_claims = [checked]
                    permit = inner["permit_decision"]
                    attrs = permit.get("resource_attributes_json") or {}
                    transition = inner.get("review_transition") or {}
                    approved = (transition.get("signed_event") or {}).get("to_decision") == "allow"
                    if slot == "execution_permit_bundle":
                        approved = True
                    child = {
                        "permit": {
                            "authorization_facts": attrs.get("permit_authorization_facts_v1", {}),
                            "semantic_binding": attrs.get("permit_semantic_binding_v2"),
                        }
                    }
                    issue = _apply_approval_evidence(
                        inner,
                        args,
                        child,
                        child_claims,
                        approval_needed=approved,
                        parent_verified=True,
                        check_idp=slot == "reviewed_permit_bundle",
                        nonce_digests=nonce_digests,
                        # The execution Permit's citation authenticates the
                        # reviewed votes' frozen requirement and review hashes.
                        reviewed_evidence=reviewed_evidence or None,
                    )
                    claims.extend(child_claims[1:])
                    if issue:
                        error, ok = issue, False
                        artifact.update(
                            evidence_verdict=child["evidence_verdict"],
                            reason_code=child.get("reason_code"),
                        )
                        break
                    if slot == "reviewed_permit_bundle":
                        reviewed_evidence = child["permit_evidence"]
                    elif reviewed_evidence.get("quorum"):
                        child["permit_evidence"]["reviewed_approval"] = reviewed_evidence
                    artifact.update(child)
                if ok and getattr(args, "customer_profile", None) is not None:
                    from keel_verifier.permit_assurance import compare_profile
                    from keel_verifier.approval_evidence import EvidenceError

                    final = artifact["permit_evidence"]
                    # Review authority is bound to the reviewed Permit. The child
                    # carries its own execution timing and policy snapshot.
                    if final is not reviewed_evidence and reviewed_evidence:
                        for name in (
                            "quorum",
                            "phishing_resistant",
                            "hardware_key",
                            "identity_corroborated",
                        ):
                            if name in reviewed_evidence["verified_assurance"]:
                                final["verified_assurance"][name] = reviewed_evidence[
                                    "verified_assurance"
                                ][name]
                        if "credential_approval" in reviewed_evidence:
                            final["credential_approval"] = reviewed_evidence["credential_approval"]
                    try:
                        compare_profile(args.customer_profile, final)
                    except EvidenceError as exc:
                        ok, error = False, str(exc)
                        artifact.update(evidence_verdict=exc.verdict, reason_code=exc.code)
            else:
                artifact["evidence_verdict"], artifact["reason_code"] = _evidence_failure(
                    claims, artifact
                )
        if is_exact or exact_profile in SUPPORTED_CO_SIGNATURE_PROFILES:
            artifact["evidence_trust"] = _evidence_trust_label(args)
            if ok:
                artifact["export_key_id"]=bundle["signature_envelope"].get("public_key_id")
                contract_error = _apply_approval_evidence(body, args, artifact, claims)
                if contract_error:
                    error, ok = contract_error, False
            else:
                artifact["evidence_verdict"], artifact["reason_code"] = _evidence_failure(
                    claims, artifact
                )
        if ok and exact_profile is None and isinstance(body, dict):
            recorded, violation = _recorded_dispatch_violation(
                document=body,
                manifest={},
                key_manifest_source=_key_manifest_source_for_args(args),
                claims=claims,
                diagnostics=diagnostics,
            )
            claims.extend(recorded)
            if violation is not None:
                ok, error = False, violation
        requested = set()
        if _ledger_requested(args):
            requested.add(BUDGET_PARTITION_LEDGER_V2_CLAIM_NAME)
            ledger = next((c for c in claims if c.name in requested), None)
            if ledger is None:
                ledger = _adjudicate_budget_partition_ledger_v2(
                    {}, key_manifest_source=None,
                    expected_freshness_challenge=getattr(args, "ledger_freshness_challenge", None),
                    minimum_last_sequence=getattr(args, "ledger_minimum_last_sequence", None),
                )[0]
                claims.append(ledger)
            if ledger.aggregate_verdict != "supported" and not error:
                error = f"{ledger.subjects[0].reason_code}: {ledger.subjects[0].message}"
        if ok and _chain_checks_requested(args):
            chain = _run_requested_chain_checks(body, args, artifact)
            claims.extend(chain.claims)
            requested |= chain.requested
            if chain.error is not None:
                ok, error = False, error or chain.error
                if "evidence_verdict" in artifact:
                    artifact["evidence_verdict"], artifact["reason_code"] = _evidence_failure(
                        chain.claims, artifact
                    )
        return _export_report(
            requested_claims=requested,
            ok=ok,
            exit_code=0 if ok else 1,
            artifact=artifact,
            claims=claims,
            error=error,
            diagnostics=diagnostics,
        )
    artifact = _export_artifact_dict(
        export_path=export_path,
        manifest_path=manifest_path,
    )

    if not export_path.exists():
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[],
            error=f"Export file not found: {export_path}",
        )
    if not manifest_path.exists():
        export_data = export_path.read_bytes()
        message = f"Manifest file not found: {manifest_path}"
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=_co_signature_pack_integrity_claims(
                export_data,
                message=message,
            ),
            error=message,
        )
    _warn_legacy_split_export()

    manifest_data = manifest_path.read_bytes()
    export_data = export_path.read_bytes()
    artifact_ref: ArtifactRef | None = None
    try:
        artifact_ref = _artifact_ref_from_export_data(export_data)
    except Exception as exc:
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _single_subject_claim(
                    "export.integrity.v1",
                    subject_type="artifact_ref",
                    subject_id=export_path.name,
                    verdict="insufficient_evidence",
                    reason_code="ARTIFACT_REF_INVALID",
                    message=f"artifact_ref is invalid: {exc}",
                    evidence=["export.artifact_ref"],
                )
            ],
            error=f"artifact_ref is invalid: {exc}",
        )
    artifact = _export_artifact_dict(
        export_path=export_path,
        manifest_path=manifest_path,
        export_data=export_data,
        manifest_data=manifest_data,
        artifact_ref=artifact_ref,
    )
    try:
        manifest = strict_json.loads(manifest_data, allow_nan=False)
    except Exception as exc:
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _single_subject_claim(
                    "export.integrity.v1",
                    subject_type="manifest",
                    subject_id=manifest_path.name,
                    verdict="insufficient_evidence",
                    reason_code="MANIFEST_JSON_INVALID",
                    message=f"manifest is not valid JSON: {exc}",
                    evidence=[str(manifest_path)],
                )
            ],
            error=f"manifest is not valid JSON: {exc}",
        )
    if not isinstance(manifest, dict):
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _single_subject_claim(
                    "export.integrity.v1",
                    subject_type="manifest",
                    subject_id=manifest_path.name,
                    verdict="insufficient_evidence",
                    reason_code="MANIFEST_JSON_INVALID",
                    message="manifest top-level JSON must be an object",
                    evidence=[str(manifest_path)],
                )
            ],
            error="manifest top-level JSON must be an object",
        )

    semantics = resolve_pack_semantics(
        manifest,
        pack_root=manifest_path.parent,
        default_claim_names=("export.integrity.v1",),
        allowlist=PERMANENT_ALLOWLIST,
    )
    if not semantics.ok:
        failure = semantics.failure
        assert failure is not None
        claims = _semantic_failure_claims(
            semantics,
            default_claim_names=("export.integrity.v1",),
            subject_type="semantic_resolution",
            subject_id=manifest_path.name,
            evidence=["manifest.claim_set", "manifest.semantics_pins"],
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=failure.top_level_error or failure.message,
            diagnostics=[failure.diagnostic] if failure.diagnostic else None,
        )
    semantics_dispatch = semantics.dispatch()

    claims: list[ClaimVerdict] = []
    diagnostics: list[str] = []
    expected = manifest.get("content_hash")
    actual = _content_hash(export_data)
    if expected != actual:
        message = f"content hash mismatch: expected={expected} actual={actual}"
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _export_integrity_claim(
                    export_path=export_path,
                    manifest_path=manifest_path,
                    content_verdict="disproved",
                    signature_verdict="insufficient_evidence",
                    reason_code="CONTENT_HASH_MISMATCH",
                    message=message,
                    signature_message="signature was not evaluated after content hash mismatch",
                ),
                *_co_signature_pack_integrity_claims(
                    export_data,
                    message=message,
                ),
            ],
            semantics=semantics,
            error=message,
        )

    other_type = _export_signed_as_other_type(export_data)
    if other_type is not None:
        message = f"these bytes are {other_type}, not an export; verify that file itself"
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _export_integrity_claim(
                    export_path=export_path,
                    manifest_path=manifest_path,
                    content_verdict="supported",
                    signature_verdict="disproved",
                    reason_code="EXPORT_SIGNED_AS_OTHER_TYPE",
                    message=message,
                )
            ],
            semantics=semantics,
            error=message,
        )

    sig = manifest.get("signature")
    embedded_pub = manifest.get("public_key")
    artifact_key_id = manifest.get("key_id") if isinstance(manifest.get("key_id"), str) else None

    if not sig:
        artifact["manifest_details"] = SignedDetails(
            "unauthenticated", EXPORT_UNAUTHENTICATED, reason_code="MANIFEST_ENVELOPE_SIGNATURE_MISSING"
        ).to_dict()
        message = "Export manifest is unsigned (no signature in manifest)."
        signature_verdict = "insufficient_evidence"
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict=signature_verdict,
                reason_code="MANIFEST_SIGNATURE_MISSING",
                message=message,
                signature_message=(
                    "--allow-unsigned compatibility: manifest has no signature; "
                    "content hash verified but signature evidence is missing"
                    if getattr(args, "allow_unsigned", False)
                    else message
                ),
            )
        )
        claims.extend(
            _co_signature_pack_integrity_claims(
                export_data,
                message=message,
            )
        )
        if getattr(args, "allow_unsigned", False):
            artifact["manifest_signature"] = "missing"
            diagnostics.append(
                "--allow-unsigned compatibility mode: content hash verified, "
                "but export.integrity.v1 remains insufficient_evidence because "
                "the manifest signature is missing"
            )
            requested_names: set[str] = set()
            check_error = None
            if _chain_checks_requested(args):
                chain = _run_requested_chain_checks(_json_or_none(export_data), args, artifact)
                claims.extend(chain.claims)
                requested_names, check_error = chain.requested, chain.error
            check_error = check_error or _requested_check_not_run(args)
            commitment_problem = _manifest_commitment_problem(
                export_data, manifest, unsigned=True
            )
            if commitment_problem is not None:
                check_error = f"{commitment_problem.reason_code}: {commitment_problem.message}"
            if check_error is None and _ledger_requested(args):
                check_error = (
                    "BUDGET_PARTITION_LEDGER_V2_HEAD_MISSING: "
                    "ledger checks require an evidence bundle"
                )
            return _export_report(
                ok=check_error is None,
                exit_code=0 if check_error is None else 1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=check_error,
                diagnostics=diagnostics,
                requested_claims=requested_names,
            )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=message,
            diagnostics=diagnostics,
        )

    signing_time = _parse_iso_or_none(manifest.get("signed_at"))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=embedded_pub if isinstance(embedded_pub, str) else None,
        artifact_key_id=artifact_key_id,
        purpose="export_signing",
        expected_public_key=args.expected_public_key,
        public_key_url=None,
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=signing_time,
    )
    if trust_source:
        artifact["trust_source"] = trust_source
    if err is not None or trusted_pub is None:
        message = str(err or "could not resolve trust root")
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict="insufficient_evidence",
                reason_code="TRUST_ROOT_UNRESOLVABLE",
                message=message,
            )
        )
        claims.extend(
            _co_signature_pack_integrity_claims(
                export_data,
                message=message,
            )
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=message,
        )

    if isinstance(embedded_pub, str) and embedded_pub != trusted_pub:
        message = "Manifest public_key does not match trusted key."
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict="disproved",
                reason_code="MANIFEST_PUBLIC_KEY_MISMATCH",
                message=message,
            )
        )
        claims.extend(
            _co_signature_pack_integrity_claims(
                export_data,
                message=message,
            )
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=message,
        )

    problem = _digest_signature_problem(
        manifest,
        name=_signature_message.COMPLIANCE_EXPORT,
        digest=expected,
        public_key=trusted_pub,
        signature=sig,
        signed_at=_export_signed_date(export_data, manifest),
    )
    if problem is not None:
        message = problem.text("Signature verification failed.")
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict=problem.verdict,
                reason_code=problem.code("SIGNATURE_VERIFICATION_FAILED"),
                message=message,
            )
        )
        claims.extend(
            _co_signature_pack_integrity_claims(
                export_data,
                message=message,
            )
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=message,
        )

    details = _export_signed_details(export_data, manifest, trusted_pub=trusted_pub)
    artifact["manifest_details"] = details.to_dict()
    metadata_signed = details.status == "authenticated"
    if metadata_signed:
        manifest = signed_manifest_view(manifest)
    else:
        diagnostics.append(f"{details.reason_code}: {details.message}")
    if details.failed or (
        not metadata_signed and getattr(args, "require_signed_details", False)
    ):
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict=details.verdict,
                reason_code=details.reason_code,
                message=details.message,
            )
        )
        claims.extend(_co_signature_pack_integrity_claims(export_data, message=details.message))
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=f"{details.reason_code}: {details.message}",
            diagnostics=diagnostics,
        )
    claims.append(
        _export_integrity_claim(
            export_path=export_path,
            manifest_path=manifest_path,
            content_verdict="supported",
            signature_verdict="supported",
            reason_code="EXPORT_INTEGRITY_SUPPORTED",
            message="export content hash and manifest signature verified",
        )
    )
    scope_claim = _evaluate_export_scope_identity(
        manifest=manifest,
        export_data=export_data,
        metadata_signed=metadata_signed,
    )
    if scope_claim is not None:
        claims.append(scope_claim)

    requested = semantics.requested_names()
    permit_co_signature_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_CO_SIGNATURE_CLAIM_NAME,
    )
    permit_co_signature_v2_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    )
    permit_co_signature_quorum_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
    )
    permit_decision_requested = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_DECISION_CLAIM_NAME,
    )
    permit_revoked_requested = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_REVOKED_CLAIM_NAME,
    )
    permit_absence_requested = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_DISPATCH_ABSENCE_CLAIM_NAME,
    )
    permit_authority_chain_requested = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_AUTHORITY_CHAIN_CLAIM_NAME,
    )
    authority_revocation_temporal_requested = _pinned_claim_requested(
        semantics,
        requested,
        AUTHORITY_REVOCATION_TEMPORAL_CLAIM_NAME,
    )
    authority_root_status_temporal_requested = _pinned_claim_requested(
        semantics,
        requested,
        AUTHORITY_ROOT_STATUS_TEMPORAL_CLAIM_NAME,
    )
    authority_root_status_temporal_v2_requested = _pinned_claim_requested(
        semantics,
        requested,
        AUTHORITY_ROOT_STATUS_TEMPORAL_V2_CLAIM_NAME,
    )
    authority_edge_revocation_requested = _pinned_claim_requested(
        semantics,
        requested,
        AUTHORITY_EDGE_REVOCATION_CLAIM_NAME,
    )
    rail_settlement_reconciled_requested = _pinned_claim_requested(
        semantics,
        requested,
        RAIL_SETTLEMENT_RECONCILED_CLAIM_NAME,
    )
    operator_approval_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_OPERATOR_APPROVAL_CLAIM_NAME,
    )
    counter_signature_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_COUNTER_SIGNATURE_CLAIM_NAME,
    )
    audit_attestation_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_AUDIT_ATTESTATION_CLAIM_NAME,
    )
    operator_approval_v2_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME,
    )
    counter_signature_v2_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME,
    )
    audit_attestation_v2_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME,
    )
    legacy_operator_approved_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_OPERATOR_APPROVED_CLAIM_NAME,
    )
    legacy_counter_signed_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_COUNTER_SIGNED_CLAIM_NAME,
    )
    legacy_audit_attested_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_AUDIT_ATTESTED_CLAIM_NAME,
    )
    permit_revocation_dependency_requested = permit_revoked_requested or permit_absence_requested
    export_document_for_claims: dict[str, Any] | None = None
    permit_v2_pinned_requested = (
        operator_approval_pinned
        or counter_signature_pinned
        or audit_attestation_pinned
        or operator_approval_v2_pinned
        or counter_signature_v2_pinned
        or audit_attestation_v2_pinned
        or legacy_operator_approved_pinned
        or legacy_counter_signed_pinned
        or legacy_audit_attested_pinned
    )
    should_try_auto_permit_v2 = export_data.lstrip().startswith(b"{")
    if (
        permit_decision_requested
        or permit_co_signature_v2_pinned
        or permit_co_signature_quorum_pinned
        or permit_revoked_requested
        or permit_absence_requested
        or permit_authority_chain_requested
        or authority_revocation_temporal_requested
        or authority_root_status_temporal_requested
        or authority_root_status_temporal_v2_requested
        or permit_v2_pinned_requested
        or should_try_auto_permit_v2
    ):
        try:
            loaded_export_document = _load_export_json_document(export_data)
        except Exception as exc:
            loaded_export_document = None
            if (
                permit_decision_requested
                or permit_co_signature_v2_pinned
                or permit_co_signature_quorum_pinned
                or permit_revoked_requested
                or permit_absence_requested
                or permit_authority_chain_requested
                or authority_revocation_temporal_requested
                or authority_root_status_temporal_requested
                or authority_root_status_temporal_v2_requested
                or permit_v2_pinned_requested
            ):
                diagnostics.append(f"permit claim evidence is not JSON: {exc}")
        if isinstance(loaded_export_document, dict):
            export_document_for_claims = loaded_export_document
    permit_v2_auto_required = _permit_v2_auto_required_claims(export_document_for_claims)
    co_signature_entries = _co_signature_evidence_entries(export_document_for_claims)
    co_signature_payload_types = {
        str(entry.get("claim", {}).get("payload_type"))
        for entry in co_signature_entries
        if isinstance(entry.get("claim"), Mapping)
    }
    permit_co_signature_auto_required = (
        PERMIT_CO_SIGNATURE_CLAIM_NAME in co_signature_payload_types
    )
    permit_co_signature_v2_auto_required = (
        PERMIT_CO_SIGNATURE_V2_CLAIM_NAME in co_signature_payload_types
    )
    permit_co_signature_quorum_auto_required = bool(
        isinstance(export_document_for_claims, Mapping)
        and isinstance(
            export_document_for_claims.get("co_signature_quorum_evidence"),
            Mapping,
        )
    )
    permit_co_signature_quorum_requested = (
        permit_co_signature_quorum_pinned
        or permit_co_signature_quorum_auto_required
    )
    permit_co_signature_requested = permit_co_signature_pinned or permit_co_signature_auto_required
    permit_co_signature_v2_requested = (
        permit_co_signature_v2_pinned
        or permit_co_signature_v2_auto_required
        or permit_co_signature_quorum_requested
    )
    operator_approval_requested = (
        operator_approval_pinned or PERMIT_OPERATOR_APPROVAL_CLAIM_NAME in permit_v2_auto_required
    )
    counter_signature_requested = (
        counter_signature_pinned or PERMIT_COUNTER_SIGNATURE_CLAIM_NAME in permit_v2_auto_required
    )
    audit_attestation_requested = (
        audit_attestation_pinned or PERMIT_AUDIT_ATTESTATION_CLAIM_NAME in permit_v2_auto_required
    )
    operator_approval_v2_requested = (
        operator_approval_v2_pinned
        or PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME in permit_v2_auto_required
    )
    counter_signature_v2_requested = (
        counter_signature_v2_pinned
        or PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME in permit_v2_auto_required
    )
    audit_attestation_v2_requested = (
        audit_attestation_v2_pinned
        or PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME in permit_v2_auto_required
    )
    key_status_completeness_auto_required = (
        KEY_STATUS_COMPLETENESS_CLAIM_NAME in permit_v2_auto_required
    )

    should_verify_scope_faithfulness = _scope_export_declaration_present(export_data) or (
        semantics.mode == "pinned"
        and bool(
            requested
            & {
                "checkpoint.scope_state.v1",
                "export.scope_faithfulness.v1",
            }
        )
    ) or permit_absence_requested
    scope_claims: list[ClaimVerdict] = []
    if should_verify_scope_faithfulness:
        scope_claims = _adjudicate_export_scope_faithfulness_v1(
            export_data=export_data,
            manifest=manifest,
            manifest_path=manifest_path,
            key_manifest_source=_key_manifest_source_for_args(args),
            semantics_dispatch=semantics_dispatch,
            explicit_sidecar=getattr(args, "sidecar", None),
            explicit_checkpoint=getattr(args, "checkpoint", None),
        )
        claims.extend(scope_claims)
        unsupported_scope = [
            claim for claim in scope_claims if claim.aggregate_verdict != verdict_value("supported")
        ]
        if unsupported_scope and not permit_absence_requested:
            first = unsupported_scope[0]
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=first.message or first.reason_code,
                diagnostics=diagnostics,
            )

    permit_claims: list[ClaimVerdict] = []
    revocation_claim: ClaimVerdict | None = None
    co_signature_v2_decision_claim: ClaimVerdict | None = None
    co_signature_v2_member_claim: ClaimVerdict | None = None
    if permit_co_signature_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_claim(
                    PERMIT_CO_SIGNATURE_CLAIM_NAME,
                    subject_type="permit_co_signature",
                    subject_id=None,
                    verdict="insufficient_evidence",
                    reason_code=CO_SIGNATURE_EVIDENCE_MISSING,
                    message="permit co-signature claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _co_signature_claim_from_document(
                    export_document=export_document_for_claims,
                    pack_integrity_verified=True,
                    pinned_key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if permit_co_signature_v2_requested:
        if export_document_for_claims is None:
            co_signature_v2_decision_claim = _permit_claim(
                PERMIT_DECISION_CLAIM_NAME,
                subject_type="permit_decision",
                subject_id=None,
                verdict="insufficient_evidence",
                reason_code="PERMIT_DECISION_EVIDENCE_MISSING",
                message="target-bound co-signature requires a JSON Permit decision",
                evidence=["export"],
            )
            co_signature_v2_member_claim = _permit_claim(
                PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
                subject_type="permit_co_signature",
                subject_id=None,
                verdict="insufficient_evidence",
                reason_code="CO_SIGNATURE_TARGET_DECISION_UNSUPPORTED",
                message=(
                    "target-bound co-signature requires a separately "
                    "supported signed Permit decision"
                ),
                evidence=["export", "claim.permit.decision.v1"],
            )
            permit_claims.extend(
                [
                    co_signature_v2_decision_claim,
                    co_signature_v2_member_claim,
                ]
            )
        else:
            co_signature_v2_decision_claim = _adjudicate_permit_decision_v1(
                export_document=export_document_for_claims,
                key_manifest_source=_key_manifest_source_for_args(args),
            )
            co_signature_v2_member_claim = _co_signature_claim_from_document(
                export_document=export_document_for_claims,
                pack_integrity_verified=True,
                pinned_key_manifest_source=_key_manifest_source_for_args(args),
                claim_name=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
                decision_claim=co_signature_v2_decision_claim,
            )
            permit_claims.extend(
                [
                    co_signature_v2_decision_claim,
                    co_signature_v2_member_claim,
                ]
            )
    if permit_co_signature_quorum_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_claim(
                    PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
                    subject_type="permit_co_signature_quorum",
                    subject_id=None,
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_QUORUM_EVIDENCE_MISSING",
                    message="co-signature quorum requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_co_signature_quorum_v1(
                    export_document=export_document_for_claims,
                    decision_claim=co_signature_v2_decision_claim,
                    member_claim=co_signature_v2_member_claim,
                )
            )
    if permit_decision_requested and not permit_co_signature_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_claim(
                    PERMIT_DECISION_CLAIM_NAME,
                    subject_type="permit_decision",
                    subject_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_DECISION_EVIDENCE_MISSING",
                    message="permit decision claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_decision_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if permit_revocation_dependency_requested:
        if export_document_for_claims is None:
            revocation_claim = _permit_claim(
                PERMIT_REVOKED_CLAIM_NAME,
                subject_type="permit_revocation",
                subject_id=None,
                verdict="insufficient_evidence",
                reason_code="PERMIT_REVOKED_EVIDENCE_MISSING",
                message="permit revocation claim requires a JSON export payload",
                evidence=["export"],
            )
        else:
            revocation_claim = _adjudicate_permit_revoked_v1(
                export_document=export_document_for_claims,
                manifest=manifest,
                key_manifest_source=_key_manifest_source_for_args(args),
            )
        permit_claims.append(revocation_claim)
    if permit_absence_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _absence_claim(
                    segment_id=None,
                    verdict="insufficient_evidence",
                    reason_code="EXPORT_SCOPE_DECLARATION_MISSING",
                    message="absence claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_dispatch_absence_after_revocation_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    manifest_path=manifest_path,
                    key_manifest_source=_key_manifest_source_for_args(args),
                    semantics_dispatch=semantics_dispatch,
                    explicit_sidecar=getattr(args, "sidecar", None),
                    explicit_checkpoint=getattr(args, "checkpoint", None),
                    scope_claims=scope_claims,
                    revocation_claim=revocation_claim,
                )
            )
    if (
        not metadata_signed
        and not permit_absence_requested
        and export_document_for_claims is not None
        and _find_revocation_evidence(export_document_for_claims)[0] is not None
    ):
        # The list of claims to check is not signed, so its silence proves
        # nothing. The signed export carries a revocation: check it, and what
        # was dispatched after it, and keep any contradiction found.
        found_revocation = revocation_claim or _adjudicate_permit_revoked_v1(
            export_document=export_document_for_claims,
            manifest=manifest,
            key_manifest_source=_key_manifest_source_for_args(args),
        )
        found_absence = _adjudicate_permit_dispatch_absence_after_revocation_v1(
            export_document=export_document_for_claims,
            manifest=manifest,
            manifest_path=manifest_path,
            key_manifest_source=_key_manifest_source_for_args(args),
            semantics_dispatch=semantics_dispatch,
            explicit_sidecar=getattr(args, "sidecar", None),
            explicit_checkpoint=getattr(args, "checkpoint", None),
            scope_claims=scope_claims or None,
            revocation_claim=found_revocation,
        )
        for found in (found_revocation, found_absence):
            if found is revocation_claim:
                continue
            if found.aggregate_verdict == verdict_value("disproved"):
                permit_claims.append(found)
            else:
                if found.aggregate_verdict != verdict_value("supported"):
                    artifact.setdefault("unlisted_claims", []).append(found.name)
                diagnostics.append(
                    f"UNLISTED_CLAIM: the signed export carries evidence for {found.name}, "
                    "which the unsigned manifest does not list; "
                    f"result: {found.aggregate_verdict} ({found.reason_code})"
                )
    if permit_authority_chain_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_chain_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_chain.evidence_incomplete",
                    message="authority-chain claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_authority_chain_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if authority_revocation_temporal_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_revocation_temporal_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_chain.evidence_incomplete",
                    message="authority revocation-temporal claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_authority_revocation_temporal_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if authority_root_status_temporal_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_root_status_temporal_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_root_status.status_evidence_missing",
                    message="authority root-status temporal claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_authority_root_status_temporal_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if authority_root_status_temporal_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_root_status_temporal_v2_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_root_status.status_evidence_missing",
                    message="authority root-status temporal v2 claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_authority_root_status_temporal_v2(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if authority_edge_revocation_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_edge_revocation_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_edge_revocation.status_evidence_missing",
                    message="authority edge-revocation claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_authority_edge_revocation_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if rail_settlement_reconciled_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _rail_settlement_reconciled_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="rail_settlement_reconciled.settlement_evidence_missing",
                    message="rail settlement-reconciled claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_rail_settlement_reconciled_v1(
                    export_document=export_document_for_claims,
                )
            )
    if operator_approval_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_OPERATOR_APPROVAL_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_OPERATOR_APPROVAL_INVALID",
                    message="operator_approval claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_operator_approval_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if key_status_completeness_auto_required:
        if export_document_for_claims is None:
            permit_claims.append(
                _missing_required_claim(
                    KEY_STATUS_COMPLETENESS_CLAIM_NAME,
                    semantics=semantics,
                    subject_type="permit_v2_auto_required_claim",
                    subject_id=manifest_path.name,
                    evidence=["permit_v2.slot_presence"],
                )
            )
        else:
            permit_claims.extend(
                _adjudicate_permit_v2_auto_key_status_completeness_claims(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                )
            )
    if operator_approval_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_OPERATOR_APPROVAL_INVALID",
                    message="operator_approval v2 claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_operator_approval_v2(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if legacy_operator_approved_pinned:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_LEGACY_OPERATOR_APPROVED_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_OPERATOR_APPROVAL_INVALID",
                    message="operator_approved claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_operator_approved_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if counter_signature_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_COUNTER_SIGNATURE_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_COUNTER_SIGNATURE_INVALID",
                    message="counter_signature claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_counter_signature_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if counter_signature_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_COUNTER_SIGNATURE_V2_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_COUNTER_SIGNATURE_INVALID",
                    message="counter_signature v2 claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_counter_signature_v2(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if legacy_counter_signed_pinned:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_LEGACY_COUNTER_SIGNED_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_COUNTER_SIGNATURE_INVALID",
                    message="counter_signed claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_pre_dispatch_counter_signed_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if audit_attestation_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_AUDIT_ATTESTATION_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_AUDIT_ATTESTATION_INVALID",
                    message="audit_attestation claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_audit_attestation_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if audit_attestation_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_AUDIT_ATTESTATION_V2_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_AUDIT_ATTESTATION_INVALID",
                    message="audit_attestation v2 claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_audit_attestation_v2(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if legacy_audit_attested_pinned:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_LEGACY_AUDIT_ATTESTED_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_AUDIT_ATTESTATION_INVALID",
                    message="audit_attested claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_audit_attested_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    claims.extend(permit_claims)
    _attach_permit_view(artifact, claims, export_document_for_claims)
    required_permit_claim_names = requested | permit_v2_auto_required
    if permit_co_signature_auto_required:
        required_permit_claim_names.add(PERMIT_CO_SIGNATURE_CLAIM_NAME)
    emitted_permit_claim_names = {claim.name for claim in permit_claims}
    claims = _synthesize_missing_bundled_required_claims(
        claims=claims,
        required_names=permit_v2_auto_required,
        semantics=semantics,
        subject_id=manifest_path.name,
    )
    unsupported_permit_claims = [
        claim
        for _priority, _index, claim in sorted(
            (
                (_permit_v2_required_claim_priority(claim.name), index, claim)
                for index, claim in enumerate(claims)
                if claim.name in required_permit_claim_names
                and (
                    claim.name in emitted_permit_claim_names
                    or claim.name in permit_v2_auto_required
                )
                and claim.aggregate_verdict != verdict_value("supported")
            ),
            key=lambda item: (item[0], item[1]),
        )
    ]
    if unsupported_permit_claims:
        first = unsupported_permit_claims[0]
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=first.message or first.reason_code,
            diagnostics=diagnostics,
        )

    if permit_absence_requested:
        unsupported_scope = [
            claim
            for claim in scope_claims
            if claim.name in requested and claim.aggregate_verdict != verdict_value("supported")
        ]
        if unsupported_scope:
            first = unsupported_scope[0]
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=first.message or first.reason_code,
                diagnostics=diagnostics,
            )

    if not permit_absence_requested and isinstance(export_document_for_claims, dict):
        # The claim list may be unsigned, shortened, or simply not name this check.
        recorded, violation = _recorded_dispatch_violation(
            document=export_document_for_claims,
            manifest=manifest,
            key_manifest_source=_key_manifest_source_for_args(args),
            claims=claims,
            diagnostics=diagnostics,
        )
        claims.extend(recorded)
        if violation is not None:
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=violation,
                diagnostics=diagnostics,
            )

    workflow_result, workflow_stdout, workflow_stderr = _captured_check(
        _verify_export_workflow_extensions,
        export_data=export_data,
        export_path=export_path,
        manifest_path=manifest_path,
        manifest=manifest,
        args=args,
    )
    claims.extend(
        _workflow_claims_from_output(
            manifest=manifest,
            stdout=workflow_stdout,
            stderr=workflow_stderr,
            result=workflow_result,
        )
    )
    if workflow_result is not None:
        return _export_report(
            ok=False,
            exit_code=workflow_result,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=_failure_from_output(workflow_stdout, workflow_stderr)[1],
        )

    should_walk_events = args.walk_events or (
        semantics.mode == "pinned" and "governance_chain.local_continuity.v1" in requested
    )
    should_verify_closure = args.verify_closure or (
        semantics.mode == "pinned"
        and bool(
            requested
            & {
                "closure.signature.v1",
                "closure.digest_consistency.v1",
                "closure.dispatch_binding.v1",
            }
        )
    )

    if should_walk_events:
        walk_result, walk_stdout, walk_stderr = _captured_check(
            _walk_requested_events,
            export_data,
            args,
            semantics_dispatch,
        )
        assert walk_result is not None
        claims.append(
            _walk_claim_from_output(
                stdout=walk_stdout,
                stderr=walk_stderr,
                result=walk_result,
            )
        )
        if walk_result != 0:
            return _export_report(
                ok=False,
                exit_code=walk_result,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=_failure_from_output(walk_stdout, walk_stderr)[1],
            )
    if should_verify_closure:
        closure_dispatch: SemanticsDispatch | None = semantics_dispatch
        if not semantics_dispatch.closure_verifiers and not any(
            name.startswith("closure.") for name in requested
        ):
            # The pack claims nothing about closures, so it pins no closure format.
            # The check was asked for by option: read each closure by the format it
            # states. A pack that claims closures must pin the format itself.
            closure_dispatch = None
        closure_result, closure_stdout, closure_stderr = _captured_check(
            _verify_export_closures,
            export_data,
            args,
            closure_dispatch,
        )
        assert closure_result is not None
        claims.extend(
            _closure_claims_from_output(
                stdout=closure_stdout,
                stderr=closure_stderr,
                result=closure_result,
            )
        )
        if closure_result != 0:
            return _export_report(
                ok=False,
                exit_code=closure_result,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=_failure_from_output(closure_stdout, closure_stderr)[1],
            )
        outcomes = _execution_outcomes(export_document_for_claims)
        if outcomes is not None:
            artifact["execution_outcomes"] = outcomes

    explicitly_requested_claims: set[str] = set()
    assurance_applied = False
    if _ledger_requested(args):
        return _export_report(
            ok=False, exit_code=1, artifact=artifact, claims=claims,
            error="BUDGET_PARTITION_LEDGER_V2_HEAD_MISSING: ledger checks require an evidence bundle",
        )
    if should_walk_events:
        explicitly_requested_claims.add("governance_chain.local_continuity.v1")
    if should_verify_closure:
        explicitly_requested_claims.update(
            {
                "closure.signature.v1",
                "closure.digest_consistency.v1",
                "closure.dispatch_binding.v1",
            }
        )
    native_failure = _adjudicate_native_action_pack_export(
        export_document=export_document_for_claims,
        artifact=artifact,
        claims=claims,
        diagnostics=diagnostics,
        args=args,
    )
    if native_failure is not None:
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=native_failure,
            diagnostics=diagnostics,
            requested_claims=explicitly_requested_claims,
        )
    if (
        isinstance(export_document_for_claims, dict)
        and sig
        and (
            export_document_for_claims.get("artifact_type") == PERMIT_DECISION_ARTIFACT_TYPE
            or isinstance(export_document_for_claims.get("permit_decision"), dict)
        )
        and any(
            c.name == PERMIT_DECISION_CLAIM_NAME and c.aggregate_verdict == "supported"
            for c in claims
        )
    ):
        decision, _ = _find_permit_decision_evidence(export_document_for_claims)
        permit_body = dict(export_document_for_claims, permit_decision=decision)
        artifact["evidence_trust"] = _evidence_trust_label(args)
        issue = _apply_approval_evidence(permit_body, args, artifact, claims)
        assurance_applied = True
        if issue:
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=issue,
                diagnostics=diagnostics,
                requested_claims=explicitly_requested_claims,
            )
    not_run = None if assurance_applied else _requested_check_not_run(args)
    return _export_report(
        ok=not_run is None,
        exit_code=0 if not_run is None else 1,
        artifact=artifact,
        claims=claims,
        semantics=semantics,
        error=not_run,
        diagnostics=diagnostics,
        requested_claims=explicitly_requested_claims,
    )


def _adjudicate_native_action_pack_export(
    *,
    export_document: dict[str, Any] | None,
    artifact: dict[str, Any],
    claims: list[ClaimVerdict],
    diagnostics: list[str],
    args: argparse.Namespace,
) -> str | None:
    """NAE M1 native action pack checks (``nae-m1-interface`` §7.2).

    Runs only when the integrity-verified ``export.json`` declares
    ``keel.native_action_pack.v1``; every other export is left untouched.
    Adds ``permit.decision.v1`` for the wrapped Permit decision and records
    the native verdict under ``artifact["native_action"]``. Returns the
    failure message, or ``None`` when the pack is supported.
    """

    if not is_native_action_pack_document(export_document):
        return None
    assert export_document is not None
    bundle = export_document.get("permit_audit_bundle")
    decision_claim = _adjudicate_permit_decision_v1(
        export_document=bundle if isinstance(bundle, dict) else {},
        key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(decision_claim)
    result = check_native_action_pack(
        export_document,
        requested_levels=getattr(args, "native_requested_levels", None) or (),
    )
    artifact["kind"] = "native_action_pack"
    artifact["native_action"] = result.to_dict()
    if not result.supported:
        message = (
            f"NATIVE_ACTION_PACK_{result.verdict.upper()}: {result.reason_code}: "
            f"{result.message}"
        )
        diagnostics.append(message)
        return message
    if decision_claim.aggregate_verdict != verdict_value("supported"):
        message = (
            "NATIVE_ACTION_PACK_DECISION_UNVERIFIED: the wrapped Permit decision "
            "is not supported: "
            f"{decision_claim.reason_code or decision_claim.aggregate_verdict}"
        )
        diagnostics.append(message)
        return message
    return None
