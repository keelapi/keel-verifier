"""permit.review_key_vote.v1: security-key proof for a counted review vote.

The vector is a byte copy of keel-api's test export
(``tests/fixtures/review_key_vote/permit_review_key_vote_v1.json``): a real
dashboard approval with a hardware-key step-up under a security-key rule, and
its execution Permit. Test keys and a throwaway test CA only.

The CLI cases check the real signatures. The mutation table re-hashes the
changed statement and stubs Keel's signature so each deeper check is reached
on its own; signature tampering is covered by the unhashed cases.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from keel_verifier.approval_evidence import EvidenceError, digest
from keel_verifier.review_key_vote import (
    PROOF_NOT_SUPPLIED,
    VERIFIED_SENTENCE,
    adjudicate,
)

VECTOR = Path(__file__).parent / "fixtures" / "review_key_vote" / "permit_review_key_vote_v1.json"


@pytest.fixture(scope="module")
def vector() -> dict:
    return json.loads(VECTOR.read_text(encoding="utf-8"))


def _cli(document: dict, manifest: dict, tmp_path: Path, capsys) -> tuple[int, dict]:
    from keel_verifier.cli import main

    path = tmp_path / "permit.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(manifest), encoding="utf-8")
    capsys.readouterr()
    code = main([str(path), "--key-manifest", str(keys), "--json"])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("which", ["approval_permit", "execution_permit"])
def test_vector_permits_verify_offline(vector, tmp_path, capsys, which):
    code, report = _cli(vector[which], vector["key_manifest"], tmp_path, capsys)
    assert code == 0, report.get("error")


def test_the_approval_permit_names_the_verified_hardware_key(vector, tmp_path, capsys):
    from keel_verifier.report_render import build_human_artifact

    code, report = _cli(vector["approval_permit"], vector["key_manifest"], tmp_path, capsys)
    assert code == 0
    evidence = report["artifact"]["permit_evidence"]
    assert evidence["review_key"]["status"] == VERIFIED_SENTENCE
    assert evidence["review_key"]["approvers"] == 1
    assert evidence["verified_assurance"]["hardware_key"] is True
    human = build_human_artifact(report, session={"verified_at": "2026-11-30T00:00:00+00:00"})
    approval = human["authorization"]["approval"]
    assert approval["kind"] == "security_key" and approval["statement"] == VERIFIED_SENTENCE


def test_the_execution_permit_reports_the_dispatch_time_key_check(vector, tmp_path, capsys):
    code, report = _cli(vector["execution_permit"], vector["key_manifest"], tmp_path, capsys)
    assert code == 0
    assert "review_key_dispatch" in json.dumps(report)
    assert VERIFIED_SENTENCE in json.dumps(report)


def test_an_unhashed_statement_change_is_tampering(vector, tmp_path, capsys):
    document = copy.deepcopy(vector["approval_permit"])
    _slot(document["body"])["statement"]["approver"]["user_id"] = "00000000-0000-0000-0000-000000000000"
    code, report = _cli(document, vector["key_manifest"], tmp_path, capsys)
    assert code == 1


# --- Mutation table ----------------------------------------------------------


def _slot(body: dict) -> dict:
    (slot,) = [s for s in body["scope_evidence"] if s.get("version") == "permit.review_key_vote.v1"]
    return slot


def _rehash(statement: dict) -> None:
    unsigned = {k: v for k, v in statement.items() if k not in ("canonical_hash", "signature")}
    statement["canonical_hash"] = digest(unsigned)


def _run(body: dict, requirement: dict | None = None) -> dict:
    attrs = body["permit_decision"]["resource_attributes_json"]
    result = {
        "requirement": requirement or attrs["approval_requirement"],
        "verified_assurance": {"quorum": 0, "phishing_resistant": False, "hardware_key": False, "timestamp": False},
    }
    adjudicate(body, None, result, verify_signature=lambda row, at: None)
    return result


def _tap_change(change):
    def apply(slot):
        change(slot["proof"]["tap"])
        slot["statement"]["tap_digest"] = digest(slot["proof"]["tap"])
    return apply


def _statement_change(change):
    def apply(slot):
        change(slot["statement"])
    return apply


def _set(path, value):
    def change(node):
        *head, last = path
        for key in head:
            node = node[key]
        node[last] = value
    return change


MUTATIONS = {
    "wrong relying party": (_statement_change(_set(["credential", "rp_id"], "evil.example")), "KEY_VOTE_WRONG_SITE"),
    "wrong origin": (_statement_change(_set(["credential", "origin"], "https://evil.example")), "KEY_VOTE_WRONG_SITE"),
    "another key": (_statement_change(_set(["credential", "public_key_sha256"], "sha256:" + "1" * 64)), "KEY_VOTE_KEY_MISMATCH"),
    "another permit in terms": (_statement_change(_set(["terms", "permit_id"], "00000000-0000-0000-0000-000000000000")), "KEY_VOTE_BINDING"),
    "another request": (_statement_change(_set(["terms", "request_fingerprint"], "0" * 64)), "KEY_VOTE_BINDING"),
    "terms digest": (_statement_change(_set(["terms_digest"], "sha256:" + "2" * 64)), "KEY_VOTE_BINDING"),
    "another permit": (_statement_change(_set(["permit_id"], "00000000-0000-0000-0000-000000000000")), "KEY_VOTE_BINDING"),
    "inactive key": (_statement_change(_set(["status_at_approval", "state"], "revoked")), "KEY_VOTE_KEY_INACTIVE"),
    "signed after expiry": (_statement_change(_set(["signed_at"], "2099-01-01T00:00:00+00:00")), "KEY_VOTE_OUTSIDE_WINDOW"),
    "another vote's tap": (_tap_change(_set(["redeemed_by"], "review.approve:00000000-0000-0000-0000-000000000000")), "KEY_VOTE_TAP_BINDING"),
    "another purpose": (_tap_change(_set(["purpose"], "step_up.standing_approval.create")), "KEY_VOTE_TAP_BINDING"),
    "tap without user verification": (_tap_change(_set(["user_verified"], False)), "KEY_VOTE_USER_VERIFICATION_REQUIRED"),
    "forged tap signature": (_tap_change(lambda tap: tap.__setitem__("signature", tap["signature"][:-6] + "AAAAAA")), "KEY_VOTE_SIGNATURE_INVALID"),
    "another challenge": (_tap_change(_set(["commitment", "nonce"], "x" * 43)), "KEY_VOTE_CHALLENGE_MISMATCH"),
    "registration swapped": (lambda slot: slot["proof"]["registration"].__setitem__("aaguid", "00000000-0000-0000-0000-000000000000"), "KEY_VOTE_REGISTRATION_MISMATCH"),
    "tap not the signed one": (lambda slot: slot["proof"]["tap"].__setitem__("sign_count", slot["proof"]["tap"]["sign_count"] + 1), "KEY_VOTE_PROOF_MISMATCH"),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_every_check_refuses_its_mutation(vector, name):
    body = copy.deepcopy(vector["approval_permit"]["body"])
    change, reason = MUTATIONS[name]
    slot = _slot(body)
    change(slot)
    _rehash(slot["statement"])
    with pytest.raises(EvidenceError) as refused:
        _run(body)
    assert refused.value.code == reason, (name, refused.value.code, str(refused.value))


def test_the_untouched_vector_is_counted_once_with_hardware(vector):
    result = _run(copy.deepcopy(vector["approval_permit"]["body"]))
    assert result["review_key"]["approvers"] == 1
    assert result["verified_assurance"]["hardware_key"] is True
    assert result["credential_approval"]["quorum"] == 1


def test_one_approver_with_two_votes_or_keys_counts_once(vector):
    body = copy.deepcopy(vector["approval_permit"]["body"])
    first = _slot(body)
    second = copy.deepcopy(first)
    other = "11111111-1111-1111-1111-111111111111"
    second["statement"]["vote_id"] = other
    second["proof"]["tap"]["redeemed_by"] = "review.approve:" + other
    second["statement"]["tap_digest"] = digest(second["proof"]["tap"])
    _rehash(second["statement"])
    body["scope_evidence"].append(second)
    result = _run(body)
    assert result["review_key"]["approvers"] == 1
    assert result["credential_approval"]["quorum"] == 1


def test_the_same_vote_twice_is_tampering(vector):
    body = copy.deepcopy(vector["approval_permit"]["body"])
    body["scope_evidence"].append(copy.deepcopy(_slot(body)))
    with pytest.raises(EvidenceError) as refused:
        _run(body)
    assert refused.value.code == "KEY_VOTE_DUPLICATE"


def test_a_missing_attachment_counts_nothing_and_says_so(vector):
    body = copy.deepcopy(vector["approval_permit"]["body"])
    _slot(body)["proof"] = None
    result = _run(body)
    assert result["review_key"]["status"] == PROOF_NOT_SUPPLIED
    assert "credential_approval" not in result
    assert result["verified_assurance"]["hardware_key"] is False


def test_a_registration_without_client_data_leaves_hardware_unproven(vector):
    body = copy.deepcopy(vector["approval_permit"]["body"])
    slot = _slot(body)
    slot["proof"]["registration"]["registration_client_data_json"] = None
    slot["statement"]["credential"]["registration_digest"] = digest(slot["proof"]["registration"])
    _rehash(slot["statement"])
    result = _run(body)
    assert result["review_key"]["approvers"] == 1
    assert result["review_key"]["hardware_verified_approvers"] == 0
    assert result["verified_assurance"]["hardware_key"] is False
    assert result["verified_assurance"]["phishing_resistant"] is True


# --- Frozen requirement and review hashes ------------------------------------


def _execution_body(vector) -> dict:
    return copy.deepcopy(vector["execution_permit"]["body"]["execution_permit_bundle"]["body"])


def test_the_journey_binds_vote_hashes_to_the_execution_citation(vector, tmp_path, capsys):
    code, report = _cli(vector["execution_permit"], vector["key_manifest"], tmp_path, capsys)
    assert code == 0
    assert "requirement and review hashes match the execution Permit's signed citation" in json.dumps(report)


def test_the_approval_permit_alone_says_the_hashes_are_keel_attested(vector):
    result = _run(copy.deepcopy(vector["approval_permit"]["body"]))
    assert any("attested by Keel" in limit for limit in result["review_key"]["limits"])
    assert "review_key_binding" not in result


@pytest.mark.parametrize("field, reason", [
    ("approval_requirement_hash", "KEY_VOTE_REQUIREMENT_MISMATCH"),
    ("exact_request_review_hash", "KEY_VOTE_REVIEW_MISMATCH"),
])
def test_a_vote_naming_another_frozen_hash_fails_on_the_execution_permit(vector, field, reason):
    parent = _run(copy.deepcopy(vector["approval_permit"]["body"]))
    child = _execution_body(vector)
    result = {"requirement": {"threshold": 0}, "verified_assurance": {"quorum": 0}}
    adjudicate(child, None, dict(result), verify_signature=lambda row, at: None, parent=parent)
    parent["review_key"]["votes"][0][field] = "0" * 64
    with pytest.raises(EvidenceError) as refused:
        adjudicate(child, None, dict(result), verify_signature=lambda row, at: None, parent=parent)
    assert refused.value.code == reason


# --- Group eligibility -------------------------------------------------------


def _group_rule(vector, group: str) -> dict:
    rule = copy.deepcopy(vector["approval_permit"]["body"]["permit_decision"]["resource_attributes_json"]["approval_requirement"])
    rule["eligible"] = {"group": group, "idp": rule["eligible"]["idp"], "idp_issuer": rule["eligible"]["idp_issuer"]}
    return rule


def test_a_group_rule_counts_only_with_keel_attested_eligibility(vector):
    body = copy.deepcopy(vector["approval_permit"]["body"])
    result = _run(body, _group_rule(vector, "project_owner"))
    assert result["review_key"]["approvers"] == 1
    assert result["review_key"]["eligibility"] == ["group eligibility attested by Keel"]


@pytest.mark.parametrize("change", ["other group", "not eligible"])
def test_a_group_rule_refuses_a_vote_keel_did_not_attest(vector, change):
    body = copy.deepcopy(vector["approval_permit"]["body"])
    slot = _slot(body)
    if change == "other group":
        slot["statement"]["eligibility"]["group"] = "another-group"
    else:
        slot["statement"]["eligibility"]["eligible"] = False
    _rehash(slot["statement"])
    with pytest.raises(EvidenceError) as refused:
        _run(body, _group_rule(vector, "project_owner"))
    assert refused.value.code == "KEY_VOTE_ELIGIBILITY_UNATTESTED"


def test_a_rule_naming_no_eligible_approver_counts_nothing(vector):
    rule = _group_rule(vector, "x")
    rule["eligible"] = {}
    with pytest.raises(EvidenceError) as refused:
        _run(copy.deepcopy(vector["approval_permit"]["body"]), rule)
    assert refused.value.code == "KEY_VOTE_ELIGIBILITY_UNKNOWN"


def test_a_named_principal_is_matched_independently(vector):
    result = _run(copy.deepcopy(vector["approval_permit"]["body"]))
    assert result["review_key"]["eligibility"] == ["approver matched to the signed eligible principal"]
