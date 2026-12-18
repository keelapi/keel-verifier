"""Human report layout: section spacing, plain-words rules, the security-key label and --details.

Rendering only. The checks and verdicts are the same with or without ``--details``; ``--json``
is unchanged.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keel_verifier.permit_presentation import _rule_lines
from keel_verifier.review_key_vote import VERIFIED_SENTENCE

VECTOR = Path(__file__).parent / "fixtures" / "review_key_vote" / "permit_review_key_vote_v1.json"
SECTIONS = ("Decision", "Change", "Policy", "Approval", "Execution", "Integrity", "Boundary", "Verifier")


@pytest.fixture(scope="module")
def vector() -> dict:
    return json.loads(VECTOR.read_text(encoding="utf-8"))


def _text(vector: dict, which: str, tmp_path: Path, capsys, *extra: str) -> tuple[int, str]:
    from keel_verifier.cli import main

    path = tmp_path / f"{which}.json"
    path.write_text(json.dumps(vector[which]), encoding="utf-8")
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(vector["key_manifest"]), encoding="utf-8")
    capsys.readouterr()
    code = main([str(path), "--key-manifest", str(keys), *extra])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("which", ["approval_permit", "execution_permit"])
def test_one_blank_line_before_every_section(vector, tmp_path, capsys, which):
    code, text = _text(vector, which, tmp_path, capsys)
    assert code == 0
    lines = text.rstrip("\n").splitlines()
    assert lines[1].startswith("VERIFIED") and lines[2] == ""
    for index, line in enumerate(lines[2:], start=2):
        if line.startswith("Mode "):
            # The Mode line is part of the Decision section, directly under the Decision line.
            assert lines[index - 1].startswith("Decision "), line
            continue
        if line and not line.startswith(" "):
            assert lines[index - 1] == "", line
            assert line.split()[0] in SECTIONS, line
    assert "\n\n\n" not in text


def test_security_key_vote_uses_its_own_sentence(vector, tmp_path, capsys):
    _, text = _text(vector, "approval_permit", tmp_path, capsys)
    assert f"  {VERIFIED_SENTENCE} · Signed by security key (WebAuthn)" in text
    assert "key-to-approver link attested by Keel · 1 approver(s)" in text
    assert "Transaction-bound signature independently verified" not in text


def test_execution_permit_shows_the_dispatch_time_key_check(vector, tmp_path, capsys):
    _, text = _text(vector, "execution_permit", tmp_path, capsys)
    assert f"  {VERIFIED_SENTENCE} · " in text
    assert "  Security key still active at dispatch · checked " in text


def test_default_rule_is_plain_words(vector, tmp_path, capsys):
    _, text = _text(vector, "approval_permit", tmp_path, capsys)
    assert "  Rule text" not in text
    assert "\n  Then  " in text and "\n  When  " in text
    assert "  Requires  hardware security key" in text
    assert "Claims" not in text


def test_details_adds_exact_rule_claims_and_keeps_the_verdict(vector, tmp_path, capsys):
    code, plain = _text(vector, "approval_permit", tmp_path, capsys)
    details_code, details = _text(vector, "approval_permit", tmp_path, capsys, "--details")
    assert code == details_code == 0
    assert "  Rule (exact signed JSON)\n    {\n" in details
    assert "\nClaims\n  ✓ " in details
    assert " · supported · " in details
    for line in plain.splitlines():
        if line.startswith("Verifier "):
            continue
        assert line in details.splitlines(), line


def test_json_output_has_no_layout_changes(vector, tmp_path, capsys):
    _, text = _text(vector, "approval_permit", tmp_path, capsys, "--json")
    report = json.loads(text)
    assert report["ok"] is True and "Claims" not in text


OWNER_RULE = {
    "action": "require_human_review",
    "if": {"all": [
        {"field": "action.attributes.trusted_facts.tool_name", "op": "in",
         "value": ["identity.group_access.grant", "identity.group_access.remove"]},
        {"field": "action.attributes.trusted_facts.max_uses", "op": "eq", "value": 1},
    ]},
    "require_attestation": {
        "attestor": "project_owner",
        "timeout_seconds": 600,
        "verification": {"require": ["security_key"], "security_key": {"authenticator_class": "hardware_attested"}, "version": 1},
    },
}


def test_owner_review_rule_in_plain_words():
    assert _rule_lines(json.dumps(OWNER_RULE), details=False) == [
        "  When  all of:",
        '    action.attributes.trusted_facts.tool_name is one of "identity.group_access.grant", "identity.group_access.remove"',
        "    action.attributes.trusted_facts.max_uses is 1",
        "  Then  Hold for human review",
        "  Approver  project owner",
        "  Requires  hardware security key · decision within 10 minutes",
    ]


def test_typed_approver_with_okta_level_and_quorum():
    rule = {
        "action": "allow",
        "approval_requirement": {
            "type": "approver_group", "group_slug": "finance", "min_approvals": 2,
            "separation_of_duties": True, "timeout_seconds": 3600,
            "verification": {"require": ["idp_level"], "idp_level": {
                "identity_source_id": "s1", "identity_source_issuer": "https://x.okta.com", "accepted_acr": ["phrh"]}},
        },
    }
    assert _rule_lines(rule, details=False) == [
        "  When  every request this policy covers",
        "  Then  Allow after approval",
        "  Approver  2 approvals from approver group finance",
        "  Requires  identity-provider sign-in level phrh · approver is not the requester · decision within 1 hour",
    ]


@pytest.mark.parametrize("rule", [
    {"action": "deny_if_cost_exceeds", "max_cost_usd": 5},
    {"action": "allow", "approval_requirement": {"type": "user", "user_id": "u1", "transaction_webauthn": True}},
    {"action": "allow", "approval_requirement": {"type": "idp_group", "group_id": "g"}},
    {"action": "deny", "if": {"field": "model", "op": "matches", "value": "gpt-*"}},
    {"action": "deny", "if": {"all": [{"any": [{"field": "a", "op": "eq", "value": 1}]}]}},
    {"action": "allow", "require_attestation": {"attestor": "project_owner"},
     "approval_requirement": {"type": "user", "user_id": "u1"}},
    {"action": "allow", "if": {"field": "model", "op": "eq", "value": {"nested": 1}}},
])
def test_anything_untranslatable_falls_back_to_indented_json(rule):
    lines = _rule_lines(rule, details=False)
    assert lines[0] == "  Rule text"
    assert json.loads("\n".join(line[4:] for line in lines[1:])) == rule


def test_unparseable_rule_text_is_shown_verbatim():
    assert _rule_lines("not json", details=False) == ["  Rule text  not json"]
