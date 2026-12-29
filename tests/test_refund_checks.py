"""keel.refund_outcome_check.v1: the record, its answer and its place are checked apart."""

from copy import deepcopy
import json
from pathlib import Path

import pytest
import rfc8785

from keel_verifier import refund_checks
from keel_verifier.decision_records import verify_decision_record_pack
from keel_verifier.refund_checks import DOES_NOT_ESTABLISH, FACTS, compare
from standing_approval_vectors import sign_payload
from test_decision_record_pack import _mixed_window, _sign_record

GOVERNED = "7b000000-0000-4000-8000-000000000001"
SERVER = "7b000000-0000-4000-8000-000000000002"


def _commit(letter):
    return {"method": "keel.salted_sha256_jcs.v1", "digest": "sha256:" + letter * 64}


APPROVED = {"amount_minor": 20000, "currency": "USD", "payment_commitment": _commit("a"),
            "provider_environment": "test"}
FOUND = {**APPROVED, "status": "succeeded", "refund_commitment": _commit("b")}


def _decision(facts=None, tool="stripe.refund.create"):
    import hashlib

    data = json.loads((Path(__file__).parent / "fixtures/decision_binding_v9.json").read_text())
    payload = data["decision"]["canonical_payload"]
    attrs = data["decision"]["resource_attributes_json"]
    attrs["permit_authorization_facts_v1"] = {
        "fact_profile_id": "keel.facts.refund_exact.v2", "action": "payment.refund",
        "payment_reference_kind": "payment_intent", "max_uses": 1, "amount_minor": 20000, "currency": "USD",
        "original_payment_reference_commitment": _commit("a"), "provider_environment": "test", **(facts or {}),
    }
    payload["resource_attributes_canonical_hash"] = hashlib.sha256(rfc8785.dumps(attrs)).hexdigest()
    payload["exact_action"] = {**payload["exact_action"], "tool": tool, "target": SERVER}
    decision = sign_payload(payload)
    decision["resource_attributes_json"] = attrs
    attempt = data["dispatch_attempt"]["record"]
    attempt.update(key_id=payload["binding_key_id"], decision_digest="sha256:" + decision["binding_canonical_hash"])
    return decision, _sign_record(attempt)[0]


def _record(decision, attempt, sequence=1, previous=None, **changes):
    payload = decision["canonical_payload"]
    at = attempt["record"]["signed_at"][:10] + f"T23:0{sequence}:"
    record = {
        "kind": "keel.refund_outcome_check.v1", "key_id": payload["binding_key_id"],
        "project_id": payload["project_id"], "permit_id": payload["permit_id"],
        "execution_id": "7b000000-0000-4000-8000-000000000003", "governed_request_id": GOVERNED,
        "decision_digest": "sha256:" + decision["binding_canonical_hash"],
        "attempt_digest": attempt["digest"], "attempt_sequence": attempt["record"]["sequence"],
        "check_sequence": sequence, "previous_check_digest": previous,
        "comparison_version": "keel.refund_comparison.v1", "fact_profile": "keel.facts.refund_exact.v2",
        "amount_rule": "exact", "source_class": "connector_relayed_read",
        "connector": {"mcp_server_id": SERVER, "tool": "stripe.refund.retrieve"},
        "requested_at": at + "00Z", "provider_checked_at": at + "01Z", "received_at": at + "02Z",
        "recorded_at": at + "03Z", "blocker": None, "read_result": "found", "approved": dict(APPROVED),
        "refund_commitment": _commit("b"), "found": dict(FOUND), "refund_linked_elsewhere": False,
        "does_not_establish": list(DOES_NOT_ESTABLISH),
    }
    record.update(changes)
    if "answer" not in changes:
        record["answer"], record["reasons"], record["comparison"] = compare(record)
    return record


def _unread(result):
    return {"read_result": result, "provider_checked_at": None, "found": None, "refund_linked_elsewhere": None}


def _blocked(blocker, **more):
    return {"blocker": blocker, "received_at": None, **_unread("not_attempted"), **more}


def _entry(decision, attempt, records):
    checks = [_sign_record(record)[0] for record in records]
    return {"id": GOVERNED, "kind": "refund_outcome_checks", "decision": decision, "approval": None,
            "attempt": attempt, "chain_length": len(checks), "checks": checks}


def _verify(entry):
    pack, public = _sign_record(_mixed_window(entry))
    result = verify_decision_record_pack(pack, public_key=public)
    return result, result.artifact["records"][1]


def _chain(decision, attempt, *changes):
    records, previous = [], None
    for sequence, change in enumerate(changes, start=1):
        records.append(_record(decision, attempt, sequence, previous, **change))
        previous = _sign_record(records[-1])[0]["digest"]
    return records


ANSWERS = [
    ({}, "matches", []),
    ({"found": {**FOUND, "amount_minor": 15000}}, "does_not_match", ["amount_differs"]),
    ({"found": {**FOUND, "amount_minor": 25000}}, "does_not_match", ["amount_differs"]),
    ({"found": {**FOUND, "currency": "EUR"}}, "does_not_match", ["currency_differs"]),
    ({"found": {**FOUND, "payment_commitment": _commit("c")}}, "does_not_match", ["payment_differs"]),
    ({"found": {**FOUND, "status": "failed"}}, "does_not_match", ["refund_failed"]),
    ({"found": {**FOUND, "status": "canceled"}}, "does_not_match", ["refund_canceled"]),
    ({"refund_linked_elsewhere": True}, "does_not_match", ["refund_already_linked"]),
    ({"found": {**FOUND, "status": "pending", "amount_minor": 1}}, "does_not_match", ["amount_differs"]),
    ({"found": {**FOUND, "status": "pending"}}, "not_confirmed_yet", ["refund_pending"]),
    ({"found": {**FOUND, "status": "requires_action"}}, "not_confirmed_yet", ["refund_requires_action"]),
    (_unread("not_found"), "not_confirmed_yet", ["refund_not_found"]),
    (_unread("unavailable"), "not_confirmed_yet", ["provider_unavailable"]),
    (_unread("invalid_reply"), "not_confirmed_yet", ["invalid_reply"]),
    ({"found": {**FOUND, "provider_environment": "live", "amount_minor": 1}}, "cannot_be_checked", ["environment_differs"]),
    (_blocked("no_refund_id", refund_commitment=None), "cannot_be_checked", ["no_refund_id"]),
]


@pytest.mark.parametrize(("change", "answer", "reasons"), ANSWERS)
def test_every_answer_verifies_as_an_intact_record_and_is_reported_apart(change, answer, reasons):
    decision, attempt = _decision()
    result, entry = _verify(_entry(decision, attempt, _chain(decision, attempt, change)))
    assert result.ok, (result.error, entry)
    check = entry["refund_check"]
    assert (check["record_intact"], check["answer_recorded"], check["reasons"]) == (True, answer, reasons)
    assert entry["answers"]["outcome"]["verdict"] == "not_covered"
    assert entry["grants_authority"] is False
    assert {"recipient", "refund_count"} <= set(check["not_checked"])
    assert result.artifact["counts"]["refund_checks"] == {"records": 1, "intact": 1, "invalid": 0, "answers": {answer: 1}}
    assert result.artifact["counts"]["online"]["records"] == 1


def test_a_later_failure_is_the_answer_and_the_match_stays_in_history():
    decision, attempt = _decision()
    records = _chain(decision, attempt, {}, {"found": {**FOUND, "status": "failed"}})
    result, entry = _verify(_entry(decision, attempt, records))
    assert result.ok
    assert entry["refund_check"]["answer_recorded"] == "does_not_match"
    assert [item["answer"] for item in entry["refund_check"]["history"]] == ["matches", "does_not_match"]


def test_the_newest_read_wins_when_an_older_one_was_stored_last():
    decision, attempt = _decision()
    first = _record(decision, attempt, 1, None, found={**FOUND, "status": "failed"},
                    received_at=attempt["record"]["signed_at"][:10] + "T23:01:30Z",
                    recorded_at=attempt["record"]["signed_at"][:10] + "T23:01:31Z")
    second = _record(decision, attempt, 2, _sign_record(first)[0]["digest"], requested_at=first["requested_at"],
                     provider_checked_at=first["provider_checked_at"],
                     received_at=attempt["record"]["signed_at"][:10] + "T23:01:10Z")
    result, entry = _verify(_entry(decision, attempt, [first, second]))
    assert result.ok
    assert entry["refund_check"]["answer_recorded"] == "does_not_match"


def _leaves(value, path=()):
    if isinstance(value, dict) and value:
        for key, item in value.items():
            yield from _leaves(item, (*path, key))
    else:
        yield path


def _different(value):
    if type(value) is bool:
        return not value
    if type(value) is int:
        return value + 1
    if value is None:
        return "x"
    if isinstance(value, list):
        return [*value, "x"]
    return value[:-1] + ("0" if value[-1] != "0" else "1")


def test_each_changed_field_is_rejected():
    decision, attempt = _decision()
    record = _chain(decision, attempt, {})[0]
    for path in _leaves(record):
        entry = _entry(decision, attempt, [deepcopy(record)])
        target = entry["checks"][0]["record"]
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = _different(target[path[-1]])
        result, _ = _verify(entry)
        assert not result.ok, path


# Fields whose change, even correctly signed, contradicts something else in the bundle.
@pytest.mark.parametrize("change", [
    {"kind": "keel.refund_outcome_check.v2"},
    {"comparison_version": "keel.refund_comparison.v2"},
    {"project_id": "7b000000-0000-4000-8000-0000000000ff"},
    {"permit_id": "7b000000-0000-4000-8000-0000000000ff"},
    {"governed_request_id": "7b000000-0000-4000-8000-0000000000ff"},
    {"decision_digest": "sha256:" + "0" * 64},
    {"attempt_digest": "sha256:" + "0" * 64},
    {"attempt_sequence": 9},
    {"check_sequence": 2},
    {"check_sequence": True},
    {"previous_check_digest": "sha256:" + "0" * 64},
    {"connector": {"mcp_server_id": GOVERNED, "tool": "stripe.refund.retrieve"}},
    {"source_class": "provider_direct_read"},
    {"fact_profile": "keel.facts.refund_exact.v1"},
    {"amount_rule": "maximum"},
    {"approved": {**APPROVED, "amount_minor": 15000}, "found": {**FOUND, "amount_minor": 15000}},
    {"approved": None},
    {"approved": {**APPROVED, "amount_minor": True}},
    {"found": {**FOUND, "amount_minor": 20000.0}},
    {"found": {**FOUND, "status": "refunded"}},
    {"found": {**FOUND, "refund_commitment": _commit("d")}},
    {"found": {key: value for key, value in FOUND.items() if key != "payment_commitment"}},
    {"refund_linked_elsewhere": None},
    {"requested_at": "2020-01-01T00:00:00Z"},
    {"provider_checked_at": "2020-01-01T00:00:00Z"},
    {"provider_checked_at": None},
    {"does_not_establish": []},
    {"note": "an extra field"},
])
def test_a_signed_record_that_contradicts_the_bundle_is_rejected(change):
    decision, attempt = _decision()
    record = _record(decision, attempt)
    record.update(change)
    result, entry = _verify(_entry(decision, attempt, [record]))
    assert not result.ok
    assert entry["coverage"] == "invalid" and entry["refund_check"]["record_intact"] is False


def test_a_signed_answer_that_does_not_follow_from_its_facts_is_rejected():
    decision, attempt = _decision()
    for change, answer, reasons in ANSWERS:
        honest = _record(decision, attempt, **change)
        for claimed in refund_checks.ANSWERS:
            if claimed != answer:
                assert not _verify(_entry(decision, attempt, [{**honest, "answer": claimed}]))[0].ok
        assert not _verify(_entry(decision, attempt, [{**honest, "reasons": [*reasons, "x"]}]))[0].ok
        for fact in FACTS:
            wrong = {**honest["comparison"], fact: "different" if honest["comparison"][fact] != "different" else "equal"}
            assert not _verify(_entry(decision, attempt, [{**honest, "comparison": wrong}]))[0].ok


def test_missing_checks_in_the_chain_are_noticed():
    decision, attempt = _decision()
    records = _chain(decision, attempt, {}, {"found": {**FOUND, "status": "failed"}}, _unread("unavailable"))
    assert _verify(_entry(decision, attempt, records))[0].ok
    for kept in ([0, 2], [1, 2], [0, 2, 1], [0, 0, 1]):
        assert not _verify(_entry(decision, attempt, [records[i] for i in kept]))[0].ok
    # The newest removed: the chain still links, but Keel's signed count says otherwise.
    shortened = {**_entry(decision, attempt, records[:2]), "chain_length": 3}
    assert not _verify(shortened)[0].ok
    assert not _verify(_entry(decision, attempt, []))[0].ok


def test_checks_need_the_decision_and_attempt_they_name():
    decision, attempt = _decision()
    records = _chain(decision, attempt, {})
    entry = _entry(decision, attempt, records)
    other_decision, other_attempt = _decision({"amount_minor": 15000})
    for change in ({"decision": other_decision}, {"decision": None}, {"attempt": other_attempt}, {"attempt": None}):
        assert not _verify({**entry, **change})[0].ok
    not_a_refund, its_attempt = _decision(tool="stripe.transfer.create")
    assert not _verify(_entry(not_a_refund, its_attempt, _chain(not_a_refund, its_attempt, {})))[0].ok


def test_an_old_permit_without_a_signed_attempt_only_says_it_cannot_be_checked():
    decision, attempt = _decision()
    unlinked = {"attempt_digest": None, "attempt_sequence": None}
    blocked = _record(decision, attempt, **_blocked("no_signed_attempt", **unlinked))
    result, entry = _verify(_entry(decision, None, [blocked]))
    assert result.ok and entry["refund_check"]["answer_recorded"] == "cannot_be_checked"
    assert not _verify(_entry(decision, None, [_record(decision, attempt, **unlinked)]))[0].ok


def test_a_live_refund_is_never_compared():
    decision, attempt = _decision({"provider_environment": "live"})
    live = {**APPROVED, "provider_environment": "live"}
    assert _verify(_entry(decision, attempt, [_record(decision, attempt, **_blocked("live_not_supported", approved=live))]))[0].ok
    compared = _record(decision, attempt, approved=live, found={**FOUND, "provider_environment": "live"})
    assert compared["answer"] == "matches"
    assert not _verify(_entry(decision, attempt, [compared]))[0].ok


def test_a_check_hidden_in_another_section_is_never_passed_as_checked():
    # An unknown field inside a decision is ignored by this reader, and by 3.53.0. That is why a check is
    # its own record kind: 3.53.0 reports an unknown kind as unsupported and does not verify the pack.
    decision, attempt = _decision()
    check = _sign_record(_record(decision, attempt))[0]
    window = _mixed_window()
    window["records"][0]["refund_checks"] = [check]
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert "refund_checks" not in result.artifact["counts"]
    assert "refund_check" not in json.dumps(result.artifact["records"])
    # Among the lookups it breaks the pack.
    window = _mixed_window()
    window["records"][0].update(decision=decision, id=decision["canonical_payload"]["permit_id"],
                                attempts=[{"send": attempt, "stripe_lookups": [check]}])
    pack, public = _sign_record(window)
    assert not verify_decision_record_pack(pack, public_key=public).ok


def test_human_output_keeps_the_record_and_the_answer_on_two_lines(tmp_path, run_cli):
    decision, attempt = _decision()
    entry = _entry(decision, attempt, _chain(decision, attempt, {"found": {**FOUND, "status": "failed"}}))
    pack, public = _sign_record(_mixed_window(entry))
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(pack))
    result = run_cli(str(path), "--public-key", public)
    output = result.stdout + result.stderr
    assert "Decision record pack: records intact; read the refund answers below" in output
    assert "Decision record pack: verified" not in output
    assert "Answers recorded: 1 doesn't match" in output
    assert "Record is intact: yes" in output
    assert "Answer recorded: doesn't match (refund_failed)" in output
    assert "An intact record is not a matching refund" in output
    assert "through the customer's connector" in output
