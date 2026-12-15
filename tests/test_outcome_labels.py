"""Human outcome labels keep throttle, Keel-side failure, review, deny and
provider failure apart, and never claim more than the signed record says."""

from __future__ import annotations

import hashlib
import json
from importlib import resources

import jsonschema
import pytest

from keel_verifier.human_artifact import derive_human_summary, outcome_class
from keel_verifier.report_render import build_human_artifact, render_human


SESSION = {"verified_at": "2026-12-12T12:01:00Z", "input_digest": "sha256:" + "1" * 64}


def _report(permit: dict, claims: list[dict] | None = None) -> dict:
    claims = claims if claims is not None else [
        {"name": "permit.decision.v1", "verdict": "supported", "required": True}
    ]
    return {
        "schema": "keel.verifier.verdicts/v0",
        "ok": all(c["verdict"] == "supported" for c in claims),
        "exit_code": 0,
        "artifact": {
            "kind": "permit_exact",
            "trust_source": "key manifest",
            "permit": permit,
        },
        "semantics": {"mode": "legacy_unpinned", "profile_id": "keel.pre_pinning_default.v0"},
        "claims": claims,
        "diagnostics": [],
    }


def _permit(**extra: object) -> dict:
    return {
        "permit_id": "permit-1",
        "project_id": "project-1",
        "agent": "voice-agent-7",
        "authorized_action": "chat.completions",
        "target": "openai/gpt-4o",
        "issued_at": "2026-12-12T12:00:00Z",
        "expires_at": "2026-12-12T12:05:00Z",
        "policy": "project_rate_limit",
        **extra,
    }


def _schema_valid(human: dict) -> None:
    schema = json.loads(
        resources.files("keel_verifier")
        .joinpath("data/permit_to_x/schemas/permit-human-artifact-v1.schema.json")
        .read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    ).validate(human)


@pytest.mark.parametrize(
    ("permit", "expected"),
    (
        ({"decision": "allow"}, "allow"),
        ({"decision": "allow", "authorization_outcome": "Error"}, "allow"),
        ({"decision": "challenge"}, "review"),
        ({"decision": "deny", "reason": "policy.blocked"}, "deny"),
        ({"decision": "deny"}, "deny"),
        ({"decision": "deny", "reason": "budget.rate_limit_throttled"}, "throttle"),
        ({"decision": "deny", "reason": "budget_guardrail_rate_throttled"}, "throttle"),
        ({"decision": "deny", "reason": "rate_limited"}, "throttle"),
        ({"decision": "deny", "authorization_outcome": "Throttle"}, "throttle"),
        ({"decision": "deny", "reason": "permit.timestamp_unavailable"}, "keel_incomplete"),
        ({"decision": "deny", "authorization_outcome": "Held"}, "keel_incomplete"),
        ({"decision": "deny", "authorization_outcome": "error"}, "keel_incomplete"),
        ({"decision": "error"}, "keel_incomplete"),
        # A throttle reason on a non-deny decision is not upgraded to a throttle.
        ({"decision": "allow", "reason": "budget.rate_limit_throttled"}, "allow"),
        ({"decision": "escalate"}, "other"),
        ({}, None),
    ),
)
def test_outcome_class(permit: dict, expected: str | None) -> None:
    assert outcome_class(permit) == expected


@pytest.mark.parametrize("reason", ("budget.rate_limit_throttled", "budget_guardrail_rate_throttled"))
def test_throttle_is_labelled_throttled_not_denied(reason: str) -> None:
    report = _report(_permit(decision="deny", reason=reason))
    human = build_human_artifact(report, session=SESSION)
    assert human is not None
    _schema_valid(human)
    # The v1 schema fixes a denial artifact's title; the label and summary differ.
    assert human["title"] == "AI Action Denied"
    assert human["state_label"] == "Throttled by rate limit before dispatch"
    assert human["artifact_kind"] == "denial"
    # keel-permit's v1 schema has no throttled status; the signed decision is deny.
    assert human["lifecycle"]["status"] == "denied"
    text = human["summary"]["text"]
    assert text.startswith(
        "Keel throttled chat.completions on openai/gpt-4o under a rate limit "
        "before provider dispatch; this is a rate limit, not a policy denial."
    )
    assert "denied" not in text

    out = render_human(report, session=SESSION)
    assert out.startswith("AI Action Throttled — Verification Report")
    assert "Finding:   Permit decision DENY recorded as a rate-limit throttle, not a policy denial." in out
    assert "VIOLATION" not in out


def test_policy_denial_keeps_denied_labels() -> None:
    report = _report(_permit(decision="deny", reason="policy.blocked"))
    human = build_human_artifact(report, session=SESSION)
    assert human is not None
    _schema_valid(human)
    assert human["title"] == "AI Action Denied"
    assert human["state_label"] == "Denied before dispatch"
    assert human["summary"]["text"].startswith(
        "Keel denied chat.completions on openai/gpt-4o before provider dispatch."
    )
    out = render_human(report, session=SESSION)
    assert out.startswith("AI Action Denied — Verification Report")
    assert "Finding:   Permit decision DENY." in out


def test_keel_side_failure_is_not_labelled_denied() -> None:
    report = _report(_permit(decision="deny", reason="permit.timestamp_unavailable"))
    human = build_human_artifact(report, session=SESSION)
    assert human is not None
    _schema_valid(human)
    assert human["title"] == "AI Action Denied"  # fixed by the v1 schema
    assert human["state_label"] == "Keel could not complete the decision"
    assert human["summary"]["text"].startswith(
        "Keel could not complete the decision on chat.completions on "
        "openai/gpt-4o (recorded reason: permit.timestamp_unavailable); this "
        "is a Keel-side failure, not a policy denial."
    )
    out = render_human(report, session=SESSION)
    assert out.startswith("Keel Could Not Complete the Decision — Verification Report")
    assert "Keel could not complete the decision; the signed record is not a policy denial." in out
    assert "Denied" not in out


def test_held_outcome_without_reason_uses_reasonless_template() -> None:
    permit = _permit(decision="deny", authorization_outcome="Held")
    text = derive_human_summary(_report(permit), evidence_state="VERIFIED", trust_mode=None)
    assert text == (
        "Keel could not complete the decision on chat.completions on openai/gpt-4o; "
        "this is a Keel-side failure, not a policy denial. "
        "No provider dispatch is represented."
    )


def test_error_decision_renders_no_schema_artifact_and_never_authorizes() -> None:
    report = _report(_permit(decision="error", reason="permit.timestamp_unavailable"))
    assert build_human_artifact(report, session=SESSION) is None
    text = derive_human_summary(report, evidence_state="VERIFIED", trust_mode=None) or ""
    assert "authorized" not in text
    out = render_human(report, session=SESSION)
    assert out.startswith("Keel Could Not Complete the Decision — Verification Report")


def test_unknown_decision_is_stated_not_dropped() -> None:
    report = _report(_permit(decision="escalate"))
    assert build_human_artifact(report, session=SESSION) is None
    out = render_human(report, session=SESSION)
    assert "Finding:   Permit decision ESCALATE: neither ALLOW nor DENY." in out
    assert "Keel authorized" not in out


def test_review_decision_is_stated_in_finding() -> None:
    report = _report(_permit(decision="challenge"))
    out = render_human(report, session=SESSION)
    assert out.startswith("AI Action Awaiting Approval — Verification Report")
    assert "Finding:   Permit decision REVIEW: awaiting approval; no dispatch is represented." in out


def test_throttle_alone_never_raises_violation_but_execution_under_deny_still_does() -> None:
    quiet = render_human(_report(_permit(decision="deny", reason="rate_limited")), session=SESSION)
    assert "VIOLATION" not in quiet
    executed = _report(
        _permit(decision="deny", reason="rate_limited"),
        claims=[
            {"name": "permit.decision.v1", "verdict": "supported", "required": True},
            {"name": "closure.dispatch_binding.v1", "verdict": "supported", "required": True},
        ],
    )
    # Unchanged condition: the signed decision is deny and an action executed.
    assert "⚠ VIOLATION — an action executed under a denied permit" in render_human(
        executed, session=SESSION
    )


@pytest.mark.parametrize(
    ("state", "label", "schema_status"),
    (
        ("rejected", "Provider rejected", "provider_rejected"),
        ("failed", "Provider accepted, then reported failure", "provider_rejected"),
        ("rolled_back", "Provider reported rollback", "provider_rejected"),
        ("completed", "Provider reported completion", "provider_completed"),
        ("outcome_unknown", "External outcome unknown", "outcome_unknown"),
    ),
)
def test_provider_failure_is_not_labelled_rejection(
    state: str, label: str, schema_status: str
) -> None:
    permit = _permit(
        decision="allow",
        provider_receipts=[{"receipt_sequence": 1, "state": state}],
    )
    human = build_human_artifact(_report(permit), session=SESSION)
    assert human is not None
    _schema_valid(human)
    assert human["state_label"] == label
    # The v1 schema enum is unchanged; the raw state stays in outcome.provider_state.
    assert human["lifecycle"]["status"] == schema_status
    assert human["outcome"]["provider_state"] == state


def test_keel_permit_canonical_artifacts_are_untouched() -> None:
    root = resources.files("keel_verifier").joinpath("data")
    summary = root.joinpath("semantics/permit/human_summary_v1.json").read_bytes()
    assert hashlib.sha256(summary).hexdigest() == (
        "3ef3977347117bbc8930c5f4d3a3c6b666d02a78aba6a905387c054ea533eeb7"
    )
    schema = json.loads(
        root.joinpath("permit_to_x/schemas/permit-human-artifact-v1.schema.json").read_text()
    )
    assert "throttled" not in schema["properties"]["lifecycle"]["properties"]["status"]["enum"]


def test_every_supplement_status_projects_to_a_schema_status() -> None:
    labels = json.loads(
        resources.files("keel_verifier").joinpath("data/human_outcome_labels_v1.json").read_text()
    )
    schema = json.loads(
        resources.files("keel_verifier")
        .joinpath("data/permit_to_x/schemas/permit-human-artifact-v1.schema.json")
        .read_text()
    )
    enum = schema["properties"]["lifecycle"]["properties"]["status"]["enum"]
    projection = {k: v for k, v in labels["lifecycle_status_projection"].items() if k != "rule"}
    assert set(projection) == set(labels["status_labels"])
    assert all(value in enum for value in projection.values())
