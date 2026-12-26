"""Human-readable permit verification report.

A *pure* rendering layer over the existing ``VerificationReport`` model
(``keel_verifier.verdicts``). ``render_human`` takes the report's ``to_dict``
shape plus the presentation registry (``data/report_presentation_v0.json``) and
returns a string. It derives no verification conclusions of its own; it only
relabels, groups, and reduces verdicts that the engine already computed.

Design contract: ``_internal-local/design/verification-report.md``.

Purity: ``render_human`` is a deterministic function of its arguments. Values
that are not in the model (wall-clock ``verified_at``, input digest, trust-root
digest) are supplied via the optional ``session`` mapping, never read from the
environment here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources
from typing import Any

from keel_verifier.action_mapping_evidence import (
    DISPATCH_CLAIM_ACQUIRED_STATEMENT,
)
from keel_verifier.human_artifact import (
    derive_human_artifact,
    outcome_class,
    outcome_labels,
)
from keel_verifier.standing_approval import (
    STANDING_APPROVAL_NOT_HUMAN_REVIEWED,
    coverage_subject,
)
from keel_verifier.permit_presentation import resolve_permit_presentation

__all__ = [
    "ReportLine",
    "load_presentation_registry",
    "build_human_artifact",
    "build_report_lines",
    "render_human",
]

_VERDICT_MARKERS = {
    "supported": "✓",  # check
    "disproved": "✗",  # cross
    "insufficient_evidence": "—",  # em dash
    "unverifiable_scope": "?",
}

_CHECKPOINT_KINDS = {"checkpoint", "checkpoint_bundle"}

# Permit identity block (signed fields). Each row: label -> candidate keys,
# looked up in the merged {artifact, artifact["permit"]} source.
_IDENTITY_LINES = (
    ("Permit", ("permit_id", "id")),
    ("Decision", ("decision",)),
    ("Issued", ("issued_at", "binding_issued_at", "created_at", "issued")),
    ("Expires", ("expires_at", "not_after", "expires")),
    ("Subject", ("subject", "subject_id")),
    ("Account", ("account", "account_id")),
)

# "Authorized action" block (signed fields).
_ACTION_LINES = (
    ("Action", ("authorized_action", "action_name", "tool", "action", "operation")),
    ("Provider", ("provider", "resource_provider")),
    ("Model", ("model", "resource_model")),
    ("Scope", ("scope", "scope_key", "project_id")),
    ("Policy", ("policy", "policy_id", "reason")),
)

# Evidence coverage (explicit negative space): evidence type -> claim name(s).
_COVERAGE = (
    ("Permit decision signature", ("permit.decision.v1",)),
    ("Human review transition", ("permit.review_transition.v1",)),
    (
        "Operator approval",
        (
            "permit.operator_approval.v1",
            "permit.operator_approval.v2",
            "permit.operator_approved.v1",
        ),
    ),
    (
        "Counter-signature",
        (
            "permit.counter_signature.v1",
            "permit.counter_signature.v2",
            "permit.counter_signed.v1",
        ),
    ),
    (
        # Not "Human co-signature". What this claim adjudicates is a WebAuthn
        # assertion produced by a registered co-signer key and bound to a signed
        # Permit decision. Whether a human held that key is not established by
        # any check in the chain: enrolment for this path accepts credentials
        # with no verified authenticator attestation, so the label must not
        # render as "Human co-signature: verified".
        "Co-signer key assertion",
        ("permit.co_signature.v1", "permit.co_signature.v2"),
    ),
    ("Co-signature quorum", ("permit.co_signature.quorum.v1",)),
    (
        # Not "Mapping approved". What this claim adjudicates is that the
        # signed Permit *binds* a mapping revision and an activation-record
        # reference. Binding a reference to an activation record is not
        # verifying the WebAuthn ceremony that produced it, and the row must
        # not read as though it were.
        "Managed MCP mapping binding",
        ("permit.mcp_action_mapping_binding.v1",),
    ),
    (
        "Governance interpretation",
        ("permit.mcp_governance_interpretation.v1",),
    ),
    (
        "Structural hold evidence",
        ("permit.mcp_structural_hold_evidence.v1",),
    ),
    (
        "Dispatch eligibility",
        ("permit.mcp_dispatch_eligibility.v1",),
    ),
    ("Dispatch", ("closure.dispatch_binding.v1",)),
    ("Closure", ("closure.signature.v1",)),
    ("Revocation", ("permit.revoked.v1",)),
    ("Timestamp", ("checkpoint.tsa_chain.v1",)),
)

#: Coverage rows whose label alone would overstate what the claim adjudicates.
#: Rendered directly beneath the row, and only when the claim is actually in
#: scope, so a reader cannot take "verified" for a finding about a person. This
#: narrows what is displayed; it changes no verdict and no check.
_COVERAGE_CAVEATS = {
    "Co-signer key assertion": (
        "does not establish verified human custody of the key, "
        "hardware backing, or legal identity"
    ),
    "Managed MCP mapping binding": (
        "binds the mapping and activation reference only; it does not "
        "independently verify the WebAuthn activation assertion"
    ),
    "Governance interpretation": (
        "an interpretation, not a certification: an arbitrary human mapping "
        "binds no certified_action_contract_id"
    ),
    "Structural hold evidence": (
        "a non-approvable record; it carries no resume or dispatch semantics"
    ),
    "Dispatch eligibility": (
        "eligibility is not dispatch, and dispatch is not effect"
    ),
}

#: Action Mapping claims whose adjudicated message and evidence ceiling are
#: rendered verbatim. The renderer never composes a mapping sentence of its
#: own: the bounded statement a reader sees is the one adjudication produced.
_ACTION_MAPPING_CLAIMS = (
    "permit.mcp_action_mapping_binding.v1",
    "permit.mcp_governance_interpretation.v1",
    "permit.mcp_structural_hold_evidence.v1",
    "permit.mcp_dispatch_eligibility.v1",
)

#: Where a report carries the bounded projection, it is rendered verbatim and
#: in full. The projection is the producer-and-verifier-agreed contract for what
#: an artifact supports; re-deriving it here would create a second answer.
_PROJECTION_KEY = "action_mapping_bounded_projection"

_DISPATCH_CLAIM_FREEZE_CEILING = (
    "whether a freeze affected an upstream request; the acquired dispatch claim "
    "does not establish that one was sent"
)

_COVERAGE_STATUS = {
    "supported": "verified",
    "disproved": "present (failed)",
    "insufficient_evidence": "not provided",
    "unverifiable_scope": "out of scope",
}

_PERMIT_BINDING_TRUST_ROOT_REASON_CODES = {
    "PERMIT_DECISION_UNTRUSTED_KEY",
    "PERMIT_DECISION_TRUST_ROOT_UNRESOLVABLE",
    "PERMIT_REVIEW_TRANSITION_TRUST_ROOT_UNRESOLVABLE",
}


@dataclass(frozen=True)
class ReportLine:
    """One rendered line.

    ``structural`` lines (headers, blanks, rules) carry no provenance. Every
    non-structural line is a displayed assertion and MUST carry a provenance
    class from the registry's ``provenance_classes``.
    """

    text: str
    provenance: str | None = None
    structural: bool = False


def load_presentation_registry() -> dict[str, Any]:
    bundled = resources.files("keel_verifier").joinpath(
        "data/report_presentation_v0.json"
    )
    return json.loads(bundled.read_text(encoding="utf-8"))


def _trust_mode(
    report: dict[str, Any],
    session: dict[str, Any] | None,
    presentation: dict[str, Any],
) -> dict[str, Any] | None:
    modes = {m["id"]: m for m in presentation["trust_modes"]}
    if session and session.get("trust_mode") in modes:
        return modes[session["trust_mode"]]
    trust_source = report.get("trust_source")
    if not isinstance(trust_source, str):
        trust_source = (report.get("artifact") or {}).get("trust_source")
    if isinstance(trust_source, str):
        # Match by prefix, not substring: the self-attested source string
        # ("self-attested (embedded public_key)") contains "embedded", which
        # would otherwise be misread as the keel_root trust mode.
        for mode in presentation["trust_modes"]:
            for needle in mode.get("trust_source_strings", []):
                if needle and trust_source.startswith(needle):
                    return mode
    return None


def _verdicts_by_claim(report: dict[str, Any]) -> dict[str, str]:
    return {
        claim["name"]: claim.get("verdict")
        for claim in report.get("claims", [])
        if isinstance(claim.get("name"), str)
    }


def _evidence_state(
    report: dict[str, Any],
    presentation: dict[str, Any],
    trust_mode: dict[str, Any] | None,
) -> tuple[str, str | None]:
    """Reduce claims[] + trust mode to (evidence_state, qualifier).

    Mirrors ``header_reduction.evidence_line`` precedence. A disproved violation
    claim is authentic evidence of a real-world violation, so it is neither
    TAMPERED nor VERIFIED; the Finding line says what happened.
    Whether a disproved claim reads as TAMPERED (forged/altered) vs INVALID is
    driven by ``integrity_claims``, independent of the display dimension.
    """
    violation_claims = {
        entry["claim"]
        for entry in presentation["assertions"]
        if entry.get("violation_on_disproved")
    }
    integrity_claims = set(presentation.get("integrity_claims", []))
    claims = report.get("claims", [])

    disproved = [c for c in claims if c.get("verdict") == "disproved"]
    contradicted = [c for c in disproved if c.get("name") not in violation_claims]
    if any(c.get("required") and c.get("name") in integrity_claims for c in contradicted):
        return "TAMPERED", None
    if contradicted:
        return "INVALID", None
    if trust_mode and trust_mode.get("id") == "untrusted_signer":
        return "UNTRUSTED SIGNER", None
    if disproved:
        return "VIOLATION FOUND", None
    partial = any(c.get("verdict") == "unverifiable_scope" for c in claims)
    if report.get("error") or report.get("ok") is False:
        return "INCOMPLETE", "partial coverage" if partial else None
    if any(
        c.get("required") and c.get("verdict") == "insufficient_evidence"
        for c in claims
    ):
        return "INCOMPLETE", None
    if partial:
        return "VERIFIED", "partial coverage"
    if _details_unauthenticated(report, "manifest_details"):
        return "VERIFIED", "contents only; manifest details not authenticated"
    if _details_unauthenticated(report, "checkpoint_details"):
        return "VERIFIED", "chain heads only; id and times not authenticated"
    if any(
        c.get("name") == "checkpoint.tsa_chain.v1" and c.get("verdict") != "supported"
        for c in claims
    ):
        return "VERIFIED", "time not verified"
    return "VERIFIED", None


def _details_unauthenticated(report: dict[str, Any], name: str) -> bool:
    details = (report.get("artifact") or {}).get(name)
    return isinstance(details, dict) and details.get("status") == "unauthenticated"


def _finding(
    report: dict[str, Any],
    presentation: dict[str, Any],
    verdicts: dict[str, str],
) -> str:
    if report.get("error") and not report.get("claims"):
        return "Verification did not complete."

    violation_claims = {
        entry["claim"]
        for entry in presentation["assertions"]
        if entry.get("violation_on_disproved")
    }
    artifact = report.get("artifact") or {}
    permit = artifact.get("permit") if isinstance(artifact.get("permit"), dict) else {}
    decision = str(permit.get("decision") or artifact.get("decision") or "").upper()
    executed = (
        verdicts.get("closure.dispatch_binding.v1") == "supported"
        or verdicts.get("closure.signature.v1") == "supported"
    )

    violated = [name for name in violation_claims if verdicts.get(name) == "disproved"]
    deny_but_executed = decision == "DENY" and executed
    if violated or deny_but_executed:
        if "permit.dispatch_absence_after_revocation.v1" in violated:
            reason = "dispatch occurred after the permit was revoked"
        elif "closure.dispatch_binding.v1" in violated:
            reason = "the recorded dispatch did not match the permit"
        else:
            reason = "an action executed under a denied permit"
        return f"⚠ VIOLATION — {reason}"

    # The violation test above stays keyed on the signed DENY alone: a
    # throttle or Keel-side failure is a signed deny too, so it is a violation
    # only if an action executed under it, never by being a throttle.
    parts: list[str] = []
    kind = outcome_class({**permit, "decision": decision.lower() or None})
    findings = outcome_labels()["findings"]
    if kind in ("allow", "deny"):
        parts.append(f"Permit decision {decision}.")
    elif kind in ("throttle", "keel_incomplete", "review"):
        parts.append(str(findings[kind]))
    elif kind == "other":
        parts.append(str(findings["other"]).format(decision=decision))
    if verdicts.get("closure.dispatch_binding.v1") == "supported":
        parts.append("The closure names the same request as the permit.")
    parts.extend(_outcome_sentences(artifact))
    if verdicts.get("permit.revoked.v1") == "supported":
        if verdicts.get("permit.dispatch_absence_after_revocation.v1") == "supported":
            parts.append("Revoked; no dispatch after revocation.")
        else:
            parts.append("Revoked.")
    if not parts:
        parts.append("See checks below.")
    return " ".join(parts)


def _outcome_sentences(artifact: dict[str, Any]) -> list[str]:
    """How the recorded executions ended, when that is not simply "closed"."""
    outcomes = artifact.get("execution_outcomes")
    if not isinstance(outcomes, dict):
        return []
    sentences: list[str] = []
    statuses = outcomes.get("closure_statuses") or {}
    if any(status != "closed" for status in statuses):
        listed = ", ".join(f"{status} ({count})" for status, count in statuses.items())
        sentences.append(f"Closure outcomes: {listed}.")
    for key, text in (
        ("denied_permits_with_execution", "⚠ Execution recorded under a denied permit"),
        ("executions_without_closure", "⚠ Execution recorded without a closure"),
        ("conflicting_closures", "⚠ More than one closure for the same execution"),
        ("failed_provider_events", "⚠ The provider recorded a failure"),
    ):
        permits = outcomes.get(key) or []
        if permits:
            shown = ", ".join(str(item) for item in permits[:5])
            more = f" and {len(permits) - 5} more" if len(permits) > 5 else ""
            sentences.append(f"{text}: {shown}{more}.")
    return sentences


def _next_step(
    evidence_state: str,
    qualifier: str | None,
    trust_mode: dict[str, Any] | None,
    verdicts: dict[str, str],
    report: dict[str, Any],
    session: dict[str, Any] | None,
) -> str | None:
    if trust_mode and trust_mode.get("id") == "self_attested":
        return "Re-run without --self-attested to verify against the Keel trust root."
    if verdicts.get("checkpoint.tsa_imprint.v1") == "insufficient_evidence":
        return "Provide the timestamp receipt to enable timestamp verification."
    if (
        evidence_state == "INCOMPLETE"
        and session
        and session.get("trust_root_source_kind") == "cached"
        and any(
            claim.get("verdict") == "insufficient_evidence"
            and claim.get("reason_code") in _PERMIT_BINDING_TRUST_ROOT_REASON_CODES
            and "permit_binding_signing" in str(claim.get("message") or "")
            for claim in report.get("claims", [])
        )
    ):
        cache = str(session.get("trust_root_source") or "").strip()
        location = f" at {cache}" if cache else ""
        return (
            f"Refresh the cached trust root{location}, then retry: "
            "keel-verify refresh-keys --source api"
        )
    if evidence_state == "INCOMPLETE" and qualifier is None:
        return "Provide the missing evidence listed under the incomplete checks."
    if qualifier == "partial coverage":
        return (
            "Upgrade keel-verifier; one or more claims are newer than this build "
            "understands."
        )
    return None


def _claim_family(name: str) -> str | None:
    """Group the permit-v2 slot claim versions so they render as one line.

    operator_approval v1/v2/approved, counter_signature v1/v2/signed, and
    audit_attestation v1/v2/attested are the same assurance at different
    strengths; showing all of them at once reads as contradictory.
    """
    if name.startswith("permit.operator_approv"):
        return "operator_approval"
    if name.startswith("permit.counter_sign"):
        return "counter_signature"
    if name.startswith("permit.audit_attest"):
        return "audit_attestation"
    return None


def _collapse_verdict(verdicts: list[str]) -> str:
    """Pick the representative verdict for a collapsed family / coverage row.

    A failure dominates (show it), then success, then the can't-tell states.
    """
    for verdict in ("disproved", "supported", "insufficient_evidence", "unverifiable_scope"):
        if verdict in verdicts:
            return verdict
    return verdicts[0] if verdicts else "insufficient_evidence"


def _lookup(source: dict[str, Any], names: tuple[str, ...]) -> Any:
    for name in names:
        value = source.get(name)
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)) or (isinstance(value, str) and value):
            return value
    return None


def _artifact_identity_lines(
    report: dict[str, Any], presentation: dict[str, Any]
) -> list[ReportLine]:
    artifact = report.get("artifact") or {}

    # Checkpoint identity reads from artifact or the top-level live shape.
    if artifact.get("kind") in _CHECKPOINT_KINDS:
        lines: list[ReportLine] = []
        for key, label in (
            ("checkpoint_id", "Checkpoint"),
            ("computed_at", "Computed at"),
            ("composite_hash", "Composite"),
        ):
            value = artifact.get(key)
            if value in (None, ""):
                value = report.get(key)
            if value not in (None, ""):
                signed = key == "composite_hash" or not _details_unauthenticated(
                    report, "checkpoint_details"
                )
                lines.append(
                    ReportLine(
                        f"  {label}: {value}" + ("" if signed else " (not signed)"),
                        provenance="SIGNED_FIELD" if signed else "SESSION_VALUE",
                    )
                )
        return lines

    # Permit identity + authorized action. Signed fields are lifted into
    # artifact["permit"] at verification time (only when the signature over
    # them verified); fall back to top-level artifact for older shapes.
    permit = artifact.get("permit")
    source = {**artifact, **(permit if isinstance(permit, dict) else {})}

    lines = []
    for label, names in _IDENTITY_LINES:
        value = _lookup(source, names)
        if value is not None:
            lines.append(ReportLine(f"  {label}: {value}", provenance="SIGNED_FIELD"))

    action_lines = [
        ReportLine(f"  {label}: {value}", provenance="SIGNED_FIELD")
        for label, names in _ACTION_LINES
        if (value := _lookup(source, names)) is not None
    ]
    coverage_lines = _standing_approval_lines(source) + _classification_basis_lines(source)
    if action_lines or coverage_lines:
        lines.append(ReportLine("", structural=True))
        lines.append(ReportLine("Authorized action", structural=True))
        lines.extend(action_lines)
        lines.extend(coverage_lines)
    if artifact.get("kind") == "permit_exact":
        amount_minor = source.get("amount_minor")
        currency = source.get("currency")
        if isinstance(amount_minor, int) and isinstance(currency, str):
            amount = f"{amount_minor / 100:,.2f}"
            lines.append(
                ReportLine(
                    f"  Amount: {amount} {currency}",
                    provenance="SIGNED_FIELD",
                )
            )
        for key, label in (
            ("recipient", "Recipient"),
            ("payment_rail", "Payment rail"),
            ("request_digest", "Request digest"),
            ("recipient_opening_status", "Recipient disclosure"),
        ):
            value = source.get(key)
            if value not in (None, ""):
                lines.append(
                    ReportLine(
                        f"  {label}: {value}",
                        provenance="SIGNED_FIELD",
                    )
                )
    return lines


def _classification_basis_lines(source: dict[str, Any]) -> list[ReportLine]:
    """Managed MCP tool classification lines (keel.mcp_classification_basis.v1).

    Present only when the signed decision verified and its signed basis was
    adjudicated. Never says Keel verified what the tool does.
    """

    view = source.get("classification_basis")
    if not isinstance(view, dict):
        return []
    lines = [
        ReportLine(f"  {statement}", provenance="SIGNED_FIELD")
        for statement in view.get("statements") or []
    ]
    for item in view.get("does_not_establish") or []:
        lines.append(
            ReportLine(
                f"    — does not establish: {item}",
                provenance="DERIVED_VERIFICATION_RESULT",
            )
        )
    return lines


def _standing_approval_lines(source: dict[str, Any]) -> list[ReportLine]:
    """Admin-review line for a permit covered by a standing approval.

    The projection exists only when the signed decision verified and its
    signed reason is standing-approval coverage. It is never worded as a
    human review of the action.
    """

    view = source.get("standing_approval")
    if not isinstance(view, dict) or view.get("per_action_review") is not False:
        return []
    if str(source.get("decision") or "").lower() != "allow":
        return []
    return [
        ReportLine(
            "  Admin review: satisfied by "
            f"{coverage_subject(view)} (pre-approval); no per-action review",
            provenance="DERIVED_VERIFICATION_RESULT",
        ),
        ReportLine(
            f"    — does not establish: {STANDING_APPROVAL_NOT_HUMAN_REVIEWED}",
            provenance="DERIVED_VERIFICATION_RESULT",
        ),
    ]


def _permit_report_title(artifact: dict[str, Any]) -> str:
    permit = artifact.get("permit")
    permit = permit if isinstance(permit, dict) else {}
    decision = str(permit.get("decision") or "").lower()
    kind = outcome_class(permit)
    if kind in {"throttle", "keel_incomplete"}:
        return f"{outcome_labels()['titles'][kind]} — Verification Report"
    if decision == "deny":
        return "AI Action Denied — Verification Report"
    if decision in {"challenge", "review"}:
        return "AI Action Awaiting Approval — Verification Report"
    binding = permit.get("semantic_binding")
    profile = resolve_permit_presentation(
        binding if isinstance(binding, dict) else None
    )
    customer_title = str(profile.get("customer_title") or "AI Permit")
    return f"{customer_title} — Verification Report"


def build_human_artifact(
    report: dict[str, Any],
    *,
    presentation: dict[str, Any] | None = None,
    session: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Return the schema-shaped human projection of a verified report."""

    presentation = presentation or load_presentation_registry()
    trust_mode = _trust_mode(report, session, presentation)
    evidence_state, _qualifier = _evidence_state(report, presentation, trust_mode)
    return derive_human_artifact(
        report,
        evidence_state=evidence_state,
        trust_mode=trust_mode,
        session=session,
    )


def _incomplete_check_lines(report: dict[str, Any]) -> list[ReportLine]:
    lines: list[ReportLine] = []
    seen: set[str] = set()
    for claim in report.get("claims", []):
        if claim.get("required") and claim.get("verdict") == "insufficient_evidence":
            reason = str(claim.get("reason_code") or claim.get("name") or "").strip()
            message = str(claim.get("message") or "").strip()
            text = f"{reason}: {message}" if message else reason
            if text and text not in seen:
                seen.add(text)
                lines.append(
                    ReportLine(
                        f"  — {text}",
                        provenance="DERIVED_VERIFICATION_RESULT",
                    )
                )
    error = str(report.get("error") or "").strip()
    if error and error not in seen:
        lines.append(
            ReportLine(
                f"  — {error}",
                provenance="DERIVED_VERIFICATION_RESULT",
            )
        )
    return lines


def _coverage_lines(verdicts: dict[str, str]) -> list[ReportLine]:
    """Explicit negative space: which evidence types were present vs absent.

    Returns [] when nothing was present, so trivially-failed reports stay terse.
    """
    lines: list[ReportLine] = []
    any_present = False
    for label, names in _COVERAGE:
        present = [verdicts[name] for name in names if name in verdicts]
        if present:
            status = _COVERAGE_STATUS.get(_collapse_verdict(present), "not provided")
            if status != "not provided":
                any_present = True
        else:
            status = "not provided"
        lines.append(
            ReportLine(f"  {label}: {status}", provenance="DERIVED_VERIFICATION_RESULT")
        )
        caveat = _COVERAGE_CAVEATS.get(label)
        if caveat is not None and status != "not provided":
            lines.append(
                ReportLine(
                    f"    — {caveat}",
                    provenance="DERIVED_VERIFICATION_RESULT",
                )
            )
    return lines if any_present else []


def _action_mapping_lines(report: dict[str, Any]) -> list[ReportLine]:
    """Render the bounded Action Mapping statements and their ceiling.

    Only ``supported`` mapping claims contribute a positive statement, and the
    text is copied from the claim, never composed here. Every such claim also
    renders its full ``does_not_establish`` list, so the disclaimers §8 requires
    (handler semantics, certified action facts, the deployed source revision,
    bypass absence, downstream completion) travel with the statement rather
    than sitting in a separate paragraph a reader can skip.
    """

    projection = report.get(_PROJECTION_KEY)
    if isinstance(projection, dict) and projection.get("statements"):
        return _projection_lines(projection)

    lines: list[ReportLine] = []
    for claim in report.get("claims", []):
        if not isinstance(claim, dict):
            continue
        if claim.get("name") not in _ACTION_MAPPING_CLAIMS:
            continue
        if claim.get("verdict") != "supported":
            continue
        message = str(claim.get("message") or "").strip()
        if not message:
            continue
        lines.append(
            ReportLine(f"  {message}", provenance="DERIVED_VERIFICATION_RESULT")
        )
        for value in claim.get("does_not_establish") or []:
            if isinstance(value, str) and value:
                if "already dispatched upstream" in value.casefold():
                    value = _DISPATCH_CLAIM_FREEZE_CEILING
                lines.append(
                    ReportLine(
                        f"    — does not establish: {value}",
                        provenance="DERIVED_VERIFICATION_RESULT",
                    )
                )
    return lines


def _projection_lines(projection: dict[str, Any]) -> list[ReportLine]:
    """Render the bounded projection exactly as adjudication produced it."""

    lines: list[ReportLine] = []
    for statement in projection.get("statements") or []:
        if isinstance(statement, str) and statement:
            lines.append(
                ReportLine(f"  {statement}", provenance="DERIVED_VERIFICATION_RESULT")
            )
    # Older producer vectors called an acquired relational claim a point of no
    # return and described the request as already dispatched upstream. The claim
    # itself establishes neither fact, so never repeat producer-supplied wording
    # from this presentation-only field.
    if projection.get("in_flight_statement"):
        lines.append(
            ReportLine(
                f"  {DISPATCH_CLAIM_ACQUIRED_STATEMENT}",
                provenance="DERIVED_VERIFICATION_RESULT",
            )
        )
    for key in (
        "certified_action_contract_statement",
        "approval_set_statement",
    ):
        value = projection.get(key)
        if isinstance(value, str) and value:
            lines.append(
                ReportLine(f"  {value}", provenance="DERIVED_VERIFICATION_RESULT")
            )
    for value in projection.get("does_not_establish") or []:
        if isinstance(value, str) and value:
            lines.append(
                ReportLine(
                    f"    — does not establish: {value}",
                    provenance="DERIVED_VERIFICATION_RESULT",
                )
            )
    return lines


def build_report_lines(
    report: dict[str, Any],
    *,
    presentation: dict[str, Any] | None = None,
    session: dict[str, Any] | None = None,
) -> list[ReportLine]:
    """Render the report as structured lines (text + provenance).

    Every non-structural line carries a provenance class; this is what the
    provenance-coverage test asserts.
    """
    presentation = presentation or load_presentation_registry()
    verdicts = _verdicts_by_claim(report)
    artifact = report.get("artifact") or {}
    trust_mode = _trust_mode(report, session, presentation)

    evidence_state, qualifier = _evidence_state(report, presentation, trust_mode)
    finding = _finding(report, presentation, verdicts)

    is_checkpoint = artifact.get("kind") in _CHECKPOINT_KINDS
    if is_checkpoint:
        title = "AUDIT CHECKPOINT"
    elif artifact.get("kind") == "permit_exact":
        title = _permit_report_title(artifact)
    else:
        title = "AI PERMIT — Verification Report"

    lines: list[ReportLine] = [ReportLine(title, structural=True)]

    # Header: Evidence + Finding.
    evidence_text = f"Evidence:  {evidence_state}"
    if qualifier:
        evidence_text += f" — {qualifier} ⚠"
    if trust_mode:
        evidence_text += f" ({trust_mode['label']})"
    lines.append(ReportLine(evidence_text, provenance="DERIVED_VERIFICATION_RESULT"))
    if not is_checkpoint:
        lines.append(
            ReportLine(
                f"Finding:   {finding}", provenance="DERIVED_VERIFICATION_RESULT"
            )
        )
    if evidence_state not in {"VERIFIED", "INCOMPLETE"} and report.get("error"):
        reason = " ".join(str(report["error"]).split())
        reason = "".join(char if char.isprintable() else "?" for char in reason)
        lines.append(
            ReportLine(f"Reason:    {reason}", provenance="DERIVED_VERIFICATION_RESULT")
        )
    if trust_mode and not trust_mode.get("trusted") and trust_mode.get("warning"):
        lines.append(
            ReportLine(
                f"  ⚠ {trust_mode['warning']}", provenance="SESSION_VALUE"
            )
        )

    for name in ("manifest_details", "checkpoint_details"):
        if _details_unauthenticated(report, name):
            lines.append(
                ReportLine(
                    f"  ⚠ {artifact[name]['message']}", provenance="DERIVED_VERIFICATION_RESULT"
                )
            )
    if artifact.get("unlisted_claims"):
        lines.append(
            ReportLine(
                "  ⚠ The signed export carries evidence the manifest does not list, and it "
                f"could not be checked: {', '.join(artifact['unlisted_claims'])}.",
                provenance="DERIVED_VERIFICATION_RESULT",
            )
        )
    if artifact.get("profile_not_adjudicated"):
        lines.append(
            ReportLine(
                "  ⚠ Only the signature was checked. This verifier does not check the "
                f"contents of profile {artifact['profile_not_adjudicated']}.",
                provenance="DERIVED_VERIFICATION_RESULT",
            )
        )

    # Artifact identity.
    identity = _artifact_identity_lines(report, presentation)
    if identity:
        lines.append(ReportLine("", structural=True))
        lines.extend(identity)

    # Per-dimension checks (operator/counter/audit slot families collapse to one).
    for dimension in presentation["dimensions"]:
        dim_id = dimension["id"]
        present = [
            entry
            for entry in presentation["assertions"]
            if entry["dimension"] == dim_id and entry["claim"] in verdicts
        ]
        dim_lines: list[ReportLine] = []
        handled_families: set[str] = set()
        for entry in present:
            family = _claim_family(entry["claim"])
            if family:
                if family in handled_families:
                    continue
                handled_families.add(family)
                members = [e for e in present if _claim_family(e["claim"]) == family]
                chosen = _collapse_verdict([verdicts[e["claim"]] for e in members])
                entry = next(e for e in members if verdicts[e["claim"]] == chosen)
            else:
                chosen = verdicts[entry["claim"]]
            marker = _VERDICT_MARKERS.get(chosen, "?")
            label = entry["labels"].get(chosen, entry["claim"])
            dim_lines.append(
                ReportLine(f"  {marker} {label}", provenance=entry["provenance"])
            )
        if dim_lines:
            lines.append(ReportLine("", structural=True))
            lines.append(ReportLine(dimension["title"], structural=True))
            lines.extend(dim_lines)

    # Action Mapping: the bounded statement plus its full evidence ceiling.
    mapping_lines = _action_mapping_lines(report)
    if mapping_lines:
        lines.append(ReportLine("", structural=True))
        lines.append(ReportLine("Action Mapping", structural=True))
        lines.extend(mapping_lines)

    # Evidence coverage (explicit negative space) -- permit reports only.
    if not is_checkpoint:
        coverage = _coverage_lines(verdicts)
        if coverage:
            lines.append(ReportLine("", structural=True))
            lines.append(ReportLine("Evidence coverage", structural=True))
            lines.extend(coverage)

    # What a supported event walk leaves open, so that "unbroken" is not read as more.
    walk_limits = [
        limit
        for claim in report.get("claims", [])
        if claim.get("name") == "governance_chain.local_continuity.v1"
        and claim.get("verdict") == "supported"
        for limit in claim.get("does_not_establish") or []
    ]
    if walk_limits:
        lines.append(ReportLine("", structural=True))
        lines.append(ReportLine("Not checked by the event walk", structural=True))
        lines.extend(
            ReportLine(f"  — {limit}", provenance="DERIVED_VERIFICATION_RESULT")
            for limit in walk_limits
        )

    if evidence_state == "INCOMPLETE":
        incomplete = _incomplete_check_lines(report)
        if incomplete:
            lines.append(ReportLine("", structural=True))
            lines.append(ReportLine("Incomplete checks", structural=True))
            lines.extend(incomplete)

    # Next step (mechanical; evidence/session deficiencies only).
    next_step = _next_step(
        evidence_state,
        qualifier,
        trust_mode,
        verdicts,
        report,
        session,
    )
    if next_step:
        lines.append(ReportLine("", structural=True))
        lines.append(ReportLine("Next step", structural=True))
        lines.append(
            ReportLine(f"  {next_step}", provenance="DERIVED_VERIFICATION_RESULT")
        )

    human_artifact = derive_human_artifact(
        report,
        evidence_state=evidence_state,
        trust_mode=trust_mode,
        session=session,
    )
    if human_artifact is not None:
        lines.append(ReportLine("", structural=True))
        lines.append(ReportLine("Human artifact", structural=True))
        lines.append(
            ReportLine(
                f"  Status: {human_artifact['state_label']}",
                provenance="DERIVED_VERIFICATION_RESULT",
            )
        )
        lines.append(
            ReportLine(
                "  Presentation: "
                f"{human_artifact['source']['presentation_profile_id']} "
                f"({human_artifact['source']['presentation_registry_version']})",
                provenance="DERIVED_VERIFICATION_RESULT",
            )
        )
        lines.append(ReportLine("", structural=True))
        lines.append(ReportLine("Summary", structural=True))
        lines.append(
            ReportLine(
                f"  {human_artifact['summary']['text']}",
                provenance="DERIVED_VERIFICATION_RESULT",
            )
        )

    # Session / provenance footer.
    lines.append(ReportLine("", structural=True))
    footer = _footer_lines(report, session, trust_mode)
    lines.extend(footer)

    return lines


def _footer_lines(
    report: dict[str, Any],
    session: dict[str, Any] | None,
    trust_mode: dict[str, Any] | None,
) -> list[ReportLine]:
    session = session or {}
    version = session.get("verifier_version")
    if not version:
        for claim in report.get("claims", []):
            if claim.get("verifier_version"):
                version = claim["verifier_version"]
                break
    lines: list[ReportLine] = []
    lines.append(
        ReportLine(
            f"Verifier {version or '(unknown)'}", provenance="SESSION_VALUE"
        )
    )
    lines.append(
        ReportLine(
            f"Trust mode: {trust_mode['label'] if trust_mode else '(not determined)'}",
            provenance="SESSION_VALUE",
        )
    )
    semantics = report.get("semantics") or {}
    if semantics.get("profile_id"):
        lines.append(
            ReportLine(
                f"Semantics profile: {semantics['profile_id']}",
                provenance="SESSION_VALUE",
            )
        )
    for key, label in (
        ("verified_at", "Verified at"),
        ("input_digest", "Input"),
        ("trust_root_digest", "Trust root"),
    ):
        if session.get(key):
            lines.append(
                ReportLine(f"{label}: {session[key]}", provenance="SESSION_VALUE")
            )
    return lines


def render_human(
    report: dict[str, Any],
    *,
    presentation: dict[str, Any] | None = None,
    session: dict[str, Any] | None = None,
    details: bool = False,
) -> str:
    """Render the verification report as a human-readable string."""
    if report.get("artifact", {}).get("evidence_verdict"):
        from keel_verifier.permit_presentation import render_evidence_contract

        return render_evidence_contract(report, session or {}, details=details)
    return "\n".join(
        line.text
        for line in build_report_lines(
            report, presentation=presentation, session=session
        )
    )
