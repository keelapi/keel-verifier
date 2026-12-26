"""permit.review_key_vote.v2: the vote says how its key was registered.

Every export here is fully signed with throwaway keys (see
``review_key_vote_v2_builder``), and goes through the command line unless the
test is about one check on its own.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from keel_verifier.approval_evidence import EvidenceError, digest
from keel_verifier.permit_presentation import _plain_verification, _Untranslatable
from keel_verifier.review_key_vote import REGISTRATION_SENTENCES, VERIFIED_SENTENCE, adjudicate
from review_key_vote_v2_builder import (
    FIRST_USE,
    REGISTERED_AT,
    V1,
    after,
    build,
    sign_export,
    sign_statement,
    slot,
)

ACCOUNT = REGISTRATION_SENTENCES["account"]
COMPANY = REGISTRATION_SENTENCES["company_identity"]


def _cli(built: tuple[dict, dict], tmp_path: Path, capsys, *flags: str) -> tuple[int, str]:
    from keel_verifier.cli import main

    document, manifest = built
    path, keys = tmp_path / "permit.json", tmp_path / "keys.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    keys.write_text(json.dumps(manifest), encoding="utf-8")
    capsys.readouterr()
    code = main([str(path), "--trust-root", str(keys), *flags])
    return code, capsys.readouterr().out


def _view(out: str) -> dict:
    return json.loads(out)["artifact"]["permit_evidence"]["review_key"]


def _refused(built, tmp_path, capsys, reason: str) -> None:
    code, out = _cli(built, tmp_path, capsys, "--json")
    assert code != 0
    assert reason in out, json.loads(out).get("error")


# --- Accepted ----------------------------------------------------------------


def test_an_account_key_counts_where_the_signed_rule_accepts_it(tmp_path, capsys):
    built = build()
    code, out = _cli(built, tmp_path, capsys, "--json")
    assert code == 0, json.loads(out).get("error")
    view = _view(out)
    assert view["status"] == VERIFIED_SENTENCE
    assert view["registration"] == [ACCOUNT]
    assert view["votes"][0]["registration"] == {
        "kind": "account", "statement": ACCOUNT, "registered_at": REGISTERED_AT,
        "first_use_not_before": FIRST_USE, "provenance": "Attested by Keel",
    }

    code, text = _cli(built, tmp_path, capsys)
    assert code == 0
    assert f"{ACCOUNT} · Attested by Keel" in text


@pytest.mark.parametrize("rule", [None, "account"])
def test_a_company_key_counts_under_either_rule(tmp_path, capsys, rule):
    needed = "account" if rule else "company_identity"
    code, out = _cli(build(kind="company_identity", needed=needed, rule=rule), tmp_path, capsys, "--json")
    assert code == 0, json.loads(out).get("error")
    assert _view(out)["registration"] == [COMPANY]


@pytest.mark.parametrize("kind, sentence", [("account", ACCOUNT), ("company_identity", COMPANY)])
def test_the_human_view_says_who_vouched(tmp_path, capsys, kind, sentence):
    from keel_verifier.report_render import build_human_artifact

    _, out = _cli(build(kind=kind), tmp_path, capsys, "--json")
    human = build_human_artifact(json.loads(out), session={"verified_at": "2026-12-01T00:00:00+00:00"})
    approval = human["authorization"]["approval"]
    assert approval["registration"] == [sentence]
    assert approval["registration_provenance"] == "Attested by Keel"


# --- Refused -----------------------------------------------------------------


def test_a_rule_written_before_v2_refuses_an_account_key(tmp_path, capsys):
    """Absent means company identity: an existing rule never gets weaker."""

    _refused(build(needed="company_identity", rule=None), tmp_path, capsys,
             "this key was registered to the Keel account only")


def test_terms_cannot_be_looser_than_the_signed_rule(tmp_path, capsys):
    _refused(build(needed="account", rule=None), tmp_path, capsys,
             "The vote's terms accept a key registration the Permit's signed rule does not.")


def test_terms_stricter_than_the_rule_refuse_an_account_key(tmp_path, capsys):
    """An organization raised its floor after the request was held."""

    _refused(build(needed="company_identity", rule="account"), tmp_path, capsys,
             "this key was registered to the Keel account only")


@pytest.mark.parametrize("first_use", [REGISTERED_AT, after(REGISTERED_AT, seconds=-1)])
def test_a_key_without_a_waiting_period_is_refused(tmp_path, capsys, first_use):
    _refused(build(first_use=first_use), tmp_path, capsys, "had no waiting period")


def test_a_key_used_while_waiting_is_refused(tmp_path, capsys):
    _refused(build(first_use="2026-12-02T00:00:00+00:00"), tmp_path, capsys,
             "before its waiting period ended")


def test_a_tap_made_while_waiting_is_refused_even_if_counted_later(tmp_path, capsys):
    tapped = slot(build()[0]["body"])["proof"]["tap"]["verified_at"]
    _refused(build(first_use=after(tapped, microseconds=1)), tmp_path, capsys,
             "before its waiting period ended")


def test_a_key_may_be_used_from_the_exact_end_of_its_wait(tmp_path, capsys):
    tapped = slot(build()[0]["body"])["proof"]["tap"]["verified_at"]
    code, out = _cli(build(first_use=tapped), tmp_path, capsys, "--json")
    assert code == 0, json.loads(out).get("error")


@pytest.mark.parametrize("rule", ["company_identity", "any", "", None, True, ["account"]])
def test_an_unknown_rule_value_is_never_read_as_the_wider_one(tmp_path, capsys, rule):
    """Refused even with a company key, which either known rule accepts."""

    document, manifest = build(kind="company_identity")
    attrs = document["body"]["permit_decision"]["resource_attributes_json"]
    attrs["approval_requirement"]["auth"]["key_registration"] = rule
    sign_export(document)
    _refused((document, manifest), tmp_path, capsys, "Unknown security-key registration rule.")


def test_changing_the_kind_without_keels_signature_is_tampering(tmp_path, capsys):
    document, manifest = build()
    slot(document["body"])["statement"]["registration"] = {
        "kind": "company_identity", "first_use_not_before": None,
    }
    sign_export(document)
    code, out = _cli((document, manifest), tmp_path, capsys, "--json")
    assert code == 1 and "digest mismatch" in out


def test_the_approver_signed_the_registration_the_vote_needed(tmp_path, capsys):
    """Even Keel's key cannot restate it: the tap commits to the terms."""

    document, manifest = build(needed="company_identity", rule="account", kind="company_identity")
    statement = slot(document["body"])["statement"]
    statement["terms"]["key_registration"] = "account"
    statement["terms_digest"] = digest(statement["terms"])
    sign_statement(statement)
    sign_export(document)
    _refused((document, manifest), tmp_path, capsys, "The key tap belongs to another approval.")


# --- Formats, one check at a time --------------------------------------------


def _adjudicate(body: dict) -> dict:
    attrs = body["permit_decision"]["resource_attributes_json"]
    result = {
        "requirement": attrs["approval_requirement"],
        "verified_assurance": {"quorum": 0, "phishing_resistant": False, "hardware_key": False},
    }
    adjudicate(body, None, result, verify_signature=lambda row, at: None)
    return result


def _set(name, value):
    return lambda row: row["statement"]["registration"].__setitem__(name, value)


FORMATS = {
    "unknown kind": (_set("kind", "passkey"), "KEY_VOTE_REGISTRATION_KIND"),
    "kind of another type": (_set("kind", ["account"]), "KEY_VOTE_REGISTRATION_KIND"),
    "extra registration field": (_set("note", "x"), "KEY_VOTE_STATEMENT_FORMAT"),
    "no registration": (lambda row: row["statement"].pop("registration"), "KEY_VOTE_STATEMENT_FORMAT"),
    "registration is not an object": (
        lambda row: row["statement"].__setitem__("registration", "account"), "KEY_VOTE_STATEMENT_FORMAT"),
    "account key with no first use": (_set("first_use_not_before", None), "APPROVAL_TIME_MISSING"),
    "company key with a first use": (_set("kind", "company_identity"), "KEY_VOTE_STATEMENT_FORMAT"),
    "v1 terms": (
        lambda row: row["statement"]["terms"].__setitem__("version", "keel.step_up.review_approve.terms.v1"),
        "KEY_VOTE_STATEMENT_FORMAT"),
    "terms without the registration": (
        lambda row: row["statement"]["terms"].pop("key_registration"), "KEY_VOTE_STATEMENT_FORMAT"),
    "unknown registration in terms": (
        lambda row: row["statement"]["terms"].__setitem__("key_registration", "any"), "KEY_VOTE_REGISTRATION_KIND"),
    "extra term": (
        lambda row: row["statement"]["terms"].__setitem__("note", "x"), "KEY_VOTE_STATEMENT_FORMAT"),
    "v1 slot around a v2 statement": (
        lambda row: row.__setitem__("version", "permit.review_key_vote.v1"), "KEY_VOTE_STATEMENT_FORMAT"),
    "v2 slot around a v1 statement version": (
        lambda row: row["statement"].__setitem__("version", "permit.review_key_vote.v1"), "KEY_VOTE_VERSION"),
}


@pytest.mark.parametrize("name", sorted(FORMATS))
def test_every_malformed_record_is_refused(name):
    body = build()[0]["body"]
    change, reason = FORMATS[name]
    row = slot(body)
    change(row)
    statement = row["statement"]
    statement["canonical_hash"] = digest(
        {k: v for k, v in statement.items() if k not in ("canonical_hash", "signature")}
    )
    with pytest.raises(EvidenceError) as refused:
        _adjudicate(body)
    assert refused.value.code == reason, str(refused.value)


def test_a_v1_statement_cannot_carry_an_account_registration():
    """The kind must be stated, so v2 terms in a v1 record are refused."""

    body = build()[0]["body"]
    row = slot(body)
    statement = row["statement"]
    row["version"] = statement["version"] = "permit.review_key_vote.v1"
    del statement["registration"]
    sign_statement(statement)
    with pytest.raises(EvidenceError) as refused:
        _adjudicate(body)
    assert refused.value.code == "KEY_VOTE_TERMS_VERSION"


def test_a_missing_proof_still_says_how_the_key_was_registered():
    body = build()[0]["body"]
    slot(body)["proof"] = None
    result = _adjudicate(body)
    assert result["verified_assurance"]["hardware_key"] is False
    assert result["review_key"]["registration"] == [ACCOUNT]


def test_the_wait_is_checked_without_the_proof_too():
    """Keel's signing time bounds the tap when the tap itself is not supplied."""

    body = build(first_use="2026-12-02T00:00:00+00:00")[0]["body"]
    slot(body)["proof"] = None
    with pytest.raises(EvidenceError) as refused:
        _adjudicate(body)
    assert refused.value.code == "KEY_VOTE_BEFORE_FIRST_USE"


# --- Beside other votes and Permits ------------------------------------------


def test_a_v1_and_a_v2_record_of_one_vote_are_tampering():
    body = build(kind="company_identity")[0]["body"]
    v1 = json.loads(V1.read_text(encoding="utf-8"))["approval_permit"]["body"]
    body["scope_evidence"].append(slot(v1))
    with pytest.raises(EvidenceError) as refused:
        _adjudicate(body)
    assert refused.value.verdict == "TAMPERED"


def test_one_approver_with_both_kinds_of_key_counts_once():
    body = build()[0]["body"]
    v1 = json.loads(V1.read_text(encoding="utf-8"))["approval_permit"]["body"]
    other = slot(v1)
    other["statement"]["vote_id"] = "47be01ed-eb08-44d6-ad20-706c18e68c30"
    other["proof"] = None
    statement = other["statement"]
    statement["canonical_hash"] = digest(
        {k: v for k, v in statement.items() if k not in ("canonical_hash", "signature")}
    )
    body["scope_evidence"].append(other)
    view = _adjudicate(body)["review_key"]
    assert view["approvers"] == 1 and len(view["votes"]) == 2
    assert view["registration"] == [ACCOUNT, COMPANY]


def test_an_execution_permit_binds_a_v2_vote_like_a_v1_vote():
    parent = _adjudicate(build()[0]["body"])
    vector = json.loads(V1.read_text(encoding="utf-8"))
    child = vector["execution_permit"]["body"]["execution_permit_bundle"]["body"]
    (row,) = [r for r in child["scope_evidence"] if "dispatch_check" in r.get("version", "")]

    def check():
        result = {"requirement": {"threshold": 0}, "verified_assurance": {"quorum": 0}}
        adjudicate(child, None, result, verify_signature=lambda row, at: None, parent=parent)
        return result

    with pytest.raises(EvidenceError) as refused:
        check()  # the record still names the v1 statement
    assert refused.value.code == "KEY_DISPATCH_VOTES"

    record = row["statement"]
    record["votes"][0]["statement_digest"] = parent["review_key"]["votes"][0]["statement_digest"]
    record["canonical_hash"] = digest(
        {k: v for k, v in record.items() if k not in ("canonical_hash", "signature")}
    )
    result = check()
    assert result["review_key_dispatch"]["votes"] == 1
    assert "match the execution Permit" in result["review_key_binding"]


# --- v1 is unchanged ---------------------------------------------------------


def test_v1_output_carries_nothing_new():
    body = copy.deepcopy(json.loads(V1.read_text(encoding="utf-8"))["approval_permit"]["body"])
    view = _adjudicate(body)["review_key"]
    assert set(view) == {
        "eligibility", "limits", "approvers", "hardware_verified_approvers",
        "proof_not_supplied", "status", "votes", "provenance",
    }
    assert "registration" not in view["votes"][0]


def test_the_rule_reads_in_plain_words():
    def rule(**key):
        return {"version": 1, "require": ["security_key"],
                "security_key": {"authenticator_class": "hardware_attested", **key}}

    assert _plain_verification(rule()) == ["hardware security key"]
    assert _plain_verification(rule(registration="account")) == [
        "hardware security key registered to the Keel account or through the company's sign-in"
    ]
    with pytest.raises(_Untranslatable):
        _plain_verification(rule(registration="any"))
