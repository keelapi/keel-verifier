"""keel.outcome_check.v1: the record, its answer and its place are checked apart, for every action."""

from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path

import pytest
import rfc8785

from keel_verifier import outcome_checks
from keel_verifier.decision_records import verify_decision_record_pack
from keel_verifier.outcome_checks import WITHOUT_PROFILE_OPEN, compare, known_profiles
from standing_approval_vectors import sign_payload
from test_decision_record_pack import _mixed_window, _sign_record

GOVERNED = "7b000000-0000-4000-8000-000000000001"
SERVER = "7b000000-0000-4000-8000-000000000002"


def _commit(letter):
    return {"method": "keel.salted_sha256_jcs.v1", "digest": "sha256:" + letter * 64}


@dataclass
class Action:
    profile: str
    semantic_id: str
    tool: str
    signed: dict
    found: dict
    environment: str | None
    #: One change per way to differ: the fact and another valid value.
    others: dict = field(default_factory=dict)
    failed: str = ""
    waiting: str = ""


ACTIONS = {
    "refund": Action(
        "keel.outcome.payment_refund", "keel.action.payment_refund.v2", "stripe.refund.create",
        {"fact_profile_id": "keel.facts.refund_exact.v2", "action": "payment.refund", "connector_identity": "stripe",
         "payment_reference_kind": "payment_intent", "max_uses": 1, "amount_minor": 20000, "currency": "USD",
         "original_payment_reference_commitment": _commit("a"), "provider_environment": "test"},
        {"amount": 20000, "currency": "USD", "payment": _commit("a"), "status": "succeeded"},
        "test",
        {"amount": 15000, "currency": "EUR", "payment": _commit("c")}, "failed", "pending",
    ),
    "merge": Action(
        "keel.outcome.repository_pull_request_merge", "keel.action.repository_pull_request_merge.v2",
        "repository.pull_request.merge",
        {"fact_profile_id": "keel.facts.repository_pull_request_merge_exact.v2", "max_uses": 1,
         "action": "repository.pull_request.merge", "connector_identity": "github",
         "repository_reference_commitment": _commit("a"), "pull_request_number": 42, "head_commit_sha": "b" * 40,
         "base_branch": "main", "merge_method": "squash", "provider_environment": "dedicated_demo"},
        {"repository": _commit("a"), "pull_request": 42, "commit": "b" * 40, "base_branch": "main", "status": "merged"},
        None,
        {"repository": _commit("c"), "pull_request": 43, "commit": "e" * 40, "base_branch": "release"},
        "closed", "open",
    ),
}


@pytest.fixture(params=list(ACTIONS))
def action(request):
    return ACTIONS[request.param]


REFUND = ACTIONS["refund"]


def _decision(action, facts=None, tool=None, semantic_id=None):
    data = json.loads((Path(__file__).parent / "fixtures/decision_binding_v9.json").read_text())
    payload = data["decision"]["canonical_payload"]
    attrs = data["decision"]["resource_attributes_json"]
    attrs["permit_authorization_facts_v1"] = {**action.signed, **(facts or {})}
    attrs["permit_semantic_binding_v2"] = {
        "version": "keel.permit_semantic_binding.v2", "semantic_id": semantic_id or action.semantic_id,
    }
    payload["resource_attributes_canonical_hash"] = hashlib.sha256(rfc8785.dumps(attrs)).hexdigest()
    payload["exact_action"] = {**payload["exact_action"], "tool": tool or action.tool, "target": SERVER}
    decision = sign_payload(payload)
    decision["resource_attributes_json"] = attrs
    attempt = data["dispatch_attempt"]["record"]
    attempt.update(key_id=payload["binding_key_id"], decision_digest="sha256:" + decision["binding_canonical_hash"])
    return decision, _sign_record(attempt)[0]


def _profile(action):
    return known_profiles()[(action.profile, 1)]


def _facts(action, signed, found):
    digest, profile = _profile(action)
    entries = []
    for rule in profile["facts"]:
        approved = (sorted(name for name, state in rule["states"].items() if state["means"] == "done")
                    if rule["operator"] == "state" else signed[rule["signed"]])
        entries.append({"fact": rule["fact"], "operator": rule["operator"], "approved": approved,
                        "found": found.get(rule["fact"])})
    return entries + [{"fact": rule["fact"], "operator": "not_compared", "approved": signed.get(rule.get("signed")),
                       "found": None} for rule in profile["not_compared"]]


def _record(action, decision, attempt, sequence=1, previous=None, *, found=None, answer=None, **changes):
    payload = decision["canonical_payload"]
    signed = decision["resource_attributes_json"]["permit_authorization_facts_v1"]
    digest, profile = _profile(action)
    at = attempt["record"]["signed_at"][:10] + f"T23:0{sequence}:"
    record = {
        "kind": "keel.outcome_check.v1", "key_id": payload["binding_key_id"], "project_id": payload["project_id"],
        "subject": {
            "type": "action", "id": GOVERNED, "permit_id": payload["permit_id"],
            "execution_id": "7b000000-0000-4000-8000-000000000003",
            "decision_digest": "sha256:" + decision["binding_canonical_hash"],
            "attempt_digest": attempt["digest"], "attempt_sequence": attempt["record"]["sequence"],
        },
        "semantic_id": decision["resource_attributes_json"]["permit_semantic_binding_v2"]["semantic_id"],
        "fact_profile": signed["fact_profile_id"],
        "outcome_profile": {"id": action.profile, "version": 1, "digest": digest},
        "rules_version": "keel.outcome_rules.v1",
        "source": {"class": "connector_relayed_read", "reader_id": SERVER, "tool": "outcome.read"},
        "requested_at": at + "00Z", "received_at": at + "02Z", "recorded_at": at + "03Z", "blocker": None,
        "approved_environment": signed["provider_environment"],
        "lookup": {"kind": profile["lookup"]["kind"], "by": profile["lookup"]["by"], "id": _commit("b")},
        "read": {"result": "read", "complete": True, "read_at": at + "01Z", "environment": action.environment, "account": _commit("d")},
        "facts": _facts(action, signed, {**action.found, **(found or {})}), "already_linked": False,
        "members": None, "window": None, "check_sequence": sequence, "previous_check_digest": previous,
        "does_not_establish": list(profile["does_not_establish"]),
    }
    record.update(changes)
    return _answered(record, profile if record["outcome_profile"] else None)


def _answered(record, profile):
    record["answer"], record["reasons"], results = compare(record, profile)
    for entry, result in zip(record["facts"], results, strict=True):
        entry["result"] = result
    return record


def _unread(result, action, signed=None):
    facts = _facts(action, signed or action.signed, {})
    return {"read": {"result": result, "complete": False, "read_at": None, "environment": None, "account": None},
            "facts": [{**fact, "found": None} for fact in facts]}


def _blocked(blocker, action, **more):
    return {**_unread("not_attempted", action), "blocker": blocker, "received_at": None, "lookup": None, **more}


def _entry(decision, attempt, records):
    checks = [_sign_record(record)[0] for record in records]
    return {"id": GOVERNED, "kind": "outcome_checks", "subject_type": "action", "decision": decision,
            "approval": None, "attempt": attempt, "chain_length": len(checks), "checks": checks}


def _verify(entry):
    pack, public = _sign_record(_mixed_window(entry))
    result = verify_decision_record_pack(pack, public_key=public)
    return result, result.artifact["records"][1]


def _chain(action, decision, attempt, *changes):
    records, previous = [], None
    for sequence, change in enumerate(changes, start=1):
        records.append(_record(action, decision, attempt, sequence, previous, **change))
        previous = _sign_record(records[-1])[0]["digest"]
    return records


def _answers(action):
    first, other = next(iter(action.others.items()))
    cases = [({}, "matches", [])]
    cases += [({"found": {name: value}}, "does_not_match", [f"{name}_differs"]) for name, value in action.others.items()]
    cases += [
        ({"found": {"status": action.failed}}, "does_not_match", [f"status_is_{action.failed}"]),
        ({"found": {"status": action.waiting, first: other}}, "does_not_match", [f"{first}_differs"]),
        ({"found": {"status": action.waiting}}, "not_confirmed_yet", [f"status_is_{action.waiting}"]),
        ({"found": {first: None}}, "cannot_be_checked", [f"{first}_not_stated"]),
        ({"found": {first: None, "status": action.failed}}, "does_not_match", [f"status_is_{action.failed}"]),
        *((_unread(result, action), "not_confirmed_yet", [result]) for result in (
            "not_found", "provider_unavailable", "connection_needs_attention", "invalid_reply")),
        (_blocked("no_lookup_id", action), "cannot_be_checked", ["no_lookup_id"]),
        (_blocked("facts_not_supported", action, facts=[], approved_environment=None), "cannot_be_checked",
         ["facts_not_supported"]),
    ]
    return cases


def test_every_answer_verifies_as_an_intact_record_and_is_reported_apart(action):
    decision, attempt = _decision(action)
    for change, answer, reasons in _answers(action):
        result, entry = _verify(_entry(decision, attempt, _chain(action, decision, attempt, change)))
        assert result.ok, (change, result.error, entry)
        check = entry["outcome_check"]
        assert (check["record_intact"], check["answer_recorded"], check["reasons"]) == (True, answer, reasons)
        assert entry["answers"]["outcome"]["verdict"] == "not_covered"
        assert entry["grants_authority"] is False
        assert result.artifact["counts"]["outcome_checks"] == {
            "records": 1, "intact": 1, "unsupported": 0, "invalid": 0, "answers": {answer: 1}}
        assert result.artifact["counts"]["online"]["records"] == 1


def test_refund_only_rules_apply_to_refunds_only():
    for name, allowed in (("refund", True), ("merge", False)):
        action = ACTIONS[name]
        decision, attempt = _decision(action)
        record = _record(action, decision, attempt, already_linked=True)
        assert (record["answer"], record["reasons"]) == ("does_not_match", ["already_linked"])
        assert _verify(_entry(decision, attempt, [record]))[0].ok is allowed
    decision, attempt = _decision(REFUND)
    read = {"result": "read", "complete": True, "read_at": attempt["record"]["signed_at"][:10] + "T23:01:01Z", "environment": "live",
            "account": _commit("d")}
    record = _record(REFUND, decision, attempt, read=read, found={"amount": 1})
    assert (record["answer"], record["reasons"]) == ("cannot_be_checked", ["environment_differs"])
    assert _verify(_entry(decision, attempt, [record]))[0].ok


def test_an_action_without_a_profile_is_an_intact_record_that_cannot_be_checked(action):
    decision, attempt = _decision(action, semantic_id="keel.action.deployment_commit_deploy.v2", tool="deployment.commit.deploy")
    record = _record(action, decision, attempt, **_blocked(
        "no_outcome_profile", action, facts=[], approved_environment=None, outcome_profile=None,
        does_not_establish=list(WITHOUT_PROFILE_OPEN)))
    result, entry = _verify(_entry(decision, attempt, [record]))
    assert result.ok, entry
    assert entry["outcome_check"]["reasons"] == ["no_outcome_profile"]
    # The reason and the missing profile go together.
    other = _record(action, decision, attempt, **_blocked("no_outcome_profile", action))
    assert not _verify(_entry(decision, attempt, [other]))[0].ok


def test_what_this_version_does_not_know_is_unsupported_and_never_passed(action):
    decision, attempt = _decision(action)
    record = _record(action, decision, attempt)
    unknown = [
        {**record, "kind": "keel.outcome_check.v2"},
        {**record, "rules_version": "keel.outcome_rules.v3"},
        {**record, "subject": {**record["subject"], "type": "job"}},
        {**record, "outcome_profile": {**record["outcome_profile"], "version": 99}},
        {**record, "outcome_profile": {**record["outcome_profile"], "id": "keel.outcome.something_new"}},
    ]
    entries = [_entry(decision, attempt, [item]) for item in unknown]
    entries.append({**_entry(decision, attempt, [record]), "subject_type": "system_window"})
    for entry in entries:
        result, seen = _verify(entry)
        assert not result.ok
        assert seen["coverage"] == "unsupported" and seen["outcome_check"]["record_intact"] is False
        assert result.artifact["counts"]["outcome_checks"]["unsupported"] == 1
        assert result.artifact["counts"]["outcome_checks"]["answers"] == {}


def test_a_later_failure_is_the_answer_and_the_match_stays_in_history(action):
    decision, attempt = _decision(action)
    records = _chain(action, decision, attempt, {}, {"found": {"status": action.failed}})
    result, entry = _verify(_entry(decision, attempt, records))
    assert result.ok
    assert entry["outcome_check"]["answer_recorded"] == "does_not_match"
    assert [item["answer"] for item in entry["outcome_check"]["history"]] == ["matches", "does_not_match"]


def test_the_newest_read_wins_when_an_older_one_was_stored_last(action):
    decision, attempt = _decision(action)
    day = attempt["record"]["signed_at"][:10]
    first = _record(action, decision, attempt, 1, None, found={"status": action.failed},
                    received_at=day + "T23:01:30Z", recorded_at=day + "T23:01:31Z")
    second = _record(action, decision, attempt, 2, _sign_record(first)[0]["digest"],
                     requested_at=first["requested_at"], read=first["read"], received_at=day + "T23:01:10Z")
    result, entry = _verify(_entry(decision, attempt, [first, second]))
    assert result.ok
    assert entry["outcome_check"]["answer_recorded"] == "does_not_match"


def _leaves(value, path=()):
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    items = list(items)
    if not items:
        yield path
    for key, item in items:
        yield from _leaves(item, (*path, key))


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


def _set(record, path, value):
    target = record
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value


def test_each_changed_field_is_rejected(action):
    decision, attempt = _decision(action)
    record = _record(action, decision, attempt)
    for path in _leaves(record):
        entry = _entry(decision, attempt, [deepcopy(record)])
        target = entry["checks"][0]["record"]
        value = record
        for key in path:
            value = value[key]
        _set(target, path, _different(value))
        assert not _verify(entry)[0].ok, path


# Values whose change, even correctly signed, contradicts something else in the bundle.
@pytest.mark.parametrize(("path", "value"), [
    (("project_id",), "7b000000-0000-4000-8000-0000000000ff"),
    (("subject", "permit_id"), "7b000000-0000-4000-8000-0000000000ff"),
    (("subject", "id"), "7b000000-0000-4000-8000-0000000000ff"),
    (("subject", "decision_digest"), "sha256:" + "0" * 64),
    (("subject", "attempt_digest"), "sha256:" + "0" * 64),
    (("subject", "attempt_sequence"), 9),
    (("subject", "note"), "extra"),
    (("semantic_id",), "keel.action.customer_credit_issue.v1"),
    (("semantic_id",), None),
    (("fact_profile",), "keel.facts.other.v1"),
    (("outcome_profile", "digest"), "sha256:" + "0" * 64),
    (("outcome_profile",), None),
    (("check_sequence",), 2),
    (("check_sequence",), True),
    (("previous_check_digest",), "sha256:" + "0" * 64),
    (("source", "reader_id"), GOVERNED),
    (("source", "class"), "direct_provider_read"),
    (("source", "tool"), "stripe.refund.create"),
    (("approved_environment",), "live"),
    (("lookup",), None),
    (("lookup", "kind"), "other.record"),
    (("lookup", "id"), "plain"),
    (("read", "result"), "something"),
    (("read", "complete"), False),
    (("read", "complete"), 1),
    (("read", "account"), None),
    (("read", "account"), "acct_plain"),
    (("read", "read_at"), None),
    (("read", "read_at"), "2020-01-01T00:00:00Z"),
    (("read", "environment"), "staging"),
    (("requested_at",), "2020-01-01T00:00:00Z"),
    (("received_at",), None),
    (("already_linked",), None),
    (("members",), []),
    (("window",), {}),
    (("does_not_establish",), []),
    (("facts",), []),
    (("facts", 1, "found"), {}),
    (("facts", 1, "found"), True),
    (("facts", 1, "found"), 1.5),
    (("facts", 1, "note"), "extra"),
    (("note",), "an extra field"),
])
def test_a_signed_record_that_contradicts_the_bundle_is_rejected(action, path, value):
    decision, attempt = _decision(action)
    record = _record(action, decision, attempt)
    _set(record, path, value)
    result, entry = _verify(_entry(decision, attempt, [record]))
    assert not result.ok
    assert entry["coverage"] == "invalid" and entry["outcome_check"]["record_intact"] is False


def test_changed_approved_facts_are_rejected_even_when_they_agree_with_what_was_found(action):
    decision, attempt = _decision(action)
    _, profile = _profile(action)
    for position, entry in enumerate(_record(action, decision, attempt)["facts"]):
        record = _record(action, decision, attempt)
        other = action.others.get(entry["fact"], [action.failed] if entry["operator"] == "state" else "other")
        record["facts"][position]["approved"] = other
        if entry["fact"] in action.others:
            record["facts"][position]["found"] = other
            assert _answered(record, profile)["answer"] == "matches"
        assert not _verify(_entry(decision, attempt, [record]))[0].ok, entry["fact"]
    for change in (lambda facts: facts.pop(), lambda facts: facts.reverse(), lambda facts: facts.append(facts[0])):
        record = _record(action, decision, attempt)
        change(record["facts"])
        assert not _verify(_entry(decision, attempt, [record]))[0].ok


def test_a_signed_answer_that_does_not_follow_from_its_facts_is_rejected(action):
    decision, attempt = _decision(action)
    for change, answer, reasons in _answers(action):
        honest = _record(action, decision, attempt, **change)
        for claimed in outcome_checks.ANSWERS:
            if claimed != answer:
                assert not _verify(_entry(decision, attempt, [{**honest, "answer": claimed}]))[0].ok
        assert not _verify(_entry(decision, attempt, [{**honest, "reasons": [*reasons, "x"]}]))[0].ok
        for position in range(len(honest["facts"])):
            wrong = deepcopy(honest)
            entry = wrong["facts"][position]
            entry["result"] = "different" if entry["result"] != "different" else "same"
            assert not _verify(_entry(decision, attempt, [wrong]))[0].ok


def test_missing_checks_in_the_chain_are_noticed(action):
    decision, attempt = _decision(action)
    records = _chain(action, decision, attempt, {}, {"found": {"status": action.failed}},
                     _unread("provider_unavailable", action))
    assert _verify(_entry(decision, attempt, records))[0].ok
    for kept in ([0, 2], [1, 2], [0, 2, 1], [0, 0, 1]):
        assert not _verify(_entry(decision, attempt, [records[i] for i in kept]))[0].ok
    # The newest removed: the chain still links, but Keel's signed count says otherwise.
    shortened = {**_entry(decision, attempt, records[:2]), "chain_length": 3}
    assert not _verify(shortened)[0].ok
    assert not _verify(_entry(decision, attempt, []))[0].ok


def test_checks_need_the_decision_and_attempt_they_name(action):
    decision, attempt = _decision(action)
    entry = _entry(decision, attempt, [_record(action, decision, attempt)])
    other_decision, other_attempt = _decision(action, {"extra": 1})
    for change in ({"decision": other_decision}, {"decision": None}, {"attempt": other_attempt}, {"attempt": None}):
        assert not _verify({**entry, **change})[0].ok
    for changes in ({"tool": "some.other.tool"}, {"semantic_id": "keel.action.customer_credit_issue.v1"},
                    {"facts": {"max_uses": 2}}, {"facts": {"max_uses": True}}):
        other, its_attempt = _decision(action, **changes)
        assert not _verify(_entry(other, its_attempt, [_record(action, other, its_attempt)]))[0].ok, changes


@pytest.mark.parametrize("names, value", [
    (("received_at", "recorded_at"), "9999-12-31T23:59:59Z"),
    (("requested_at", "received_at", "recorded_at"), "9999-12-31T23:59:59Z"),
    (("requested_at",), "0001-01-01T00:00:00Z"),
])
def test_times_at_the_ends_of_the_calendar_are_refused(action, names, value):
    decision, attempt = _decision(action)
    result, entry = _verify(_entry(decision, attempt, _chain(action, decision, attempt, dict.fromkeys(names, value))))
    assert not result.ok and entry["outcome_check"]["record_intact"] is False


def test_an_old_permit_without_a_signed_attempt_only_says_it_cannot_be_checked(action):
    decision, attempt = _decision(action)
    subject = {**_record(action, decision, attempt)["subject"], "attempt_digest": None, "attempt_sequence": None}
    blocked = _record(action, decision, attempt, **_blocked("no_signed_attempt", action, subject=subject))
    result, entry = _verify(_entry(decision, None, [blocked]))
    assert result.ok and entry["outcome_check"]["answer_recorded"] == "cannot_be_checked"
    assert not _verify(_entry(decision, None, [_record(action, decision, attempt, subject=subject)]))[0].ok


def test_an_environment_the_profile_does_not_allow_is_never_compared(action):
    decision, attempt = _decision(action, {"provider_environment": "live"})
    blocked = _record(action, decision, attempt, **_blocked("environment_not_supported", action))
    assert _verify(_entry(decision, attempt, [blocked]))[0].ok
    read = {"result": "read", "complete": True, "read_at": attempt["record"]["signed_at"][:10] + "T23:01:01Z",
            "environment": "live" if action.environment else None, "account": _commit("d")}
    compared = _record(action, decision, attempt, read=read)
    assert compared["answer"] == "matches"
    assert not _verify(_entry(decision, attempt, [compared]))[0].ok


def test_a_check_hidden_in_another_section_is_never_passed_as_checked():
    # An unknown field inside a decision is ignored by this reader, and by 3.53.0. That is why a check is
    # its own record kind: 3.53.0 reports an unknown kind as unsupported and does not verify the pack.
    decision, attempt = _decision(REFUND)
    check = _sign_record(_record(REFUND, decision, attempt))[0]
    window = _mixed_window()
    window["records"][0]["outcome_checks"] = [check]
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert "outcome_checks" not in result.artifact["counts"]
    assert "outcome_check" not in json.dumps(result.artifact["records"])
    # Among the lookups it breaks the pack.
    window = _mixed_window()
    window["records"][0].update(decision=decision, id=decision["canonical_payload"]["permit_id"],
                                attempts=[{"send": attempt, "stripe_lookups": [check]}])
    pack, public = _sign_record(window)
    assert not verify_decision_record_pack(pack, public_key=public).ok


def test_who_started_each_check_is_checked_and_said(action):
    decision, attempt = _decision(action)
    schedule = {"by": "schedule", "schedule_id": "20000000-0000-4000-8000-000000000001"}
    request = {"by": "admin_request", "schedule_id": None}
    chain = _chain(action, decision, attempt, {}, {"started_by": request}, {"started_by": schedule})
    result, entry = _verify(_entry(decision, attempt, chain))
    check = entry["outcome_check"]
    assert result.ok and check["started_by"] == "schedule"
    assert [item["started_by"] for item in check["history"]] == ["not_stated", "admin_request", "schedule"]
    for stated, coverage in (({**request, "by": "agent"}, "unsupported"), ({**schedule, "schedule_id": None}, "invalid"),
                             ({**schedule, "by": "admin_request"}, "invalid"), ({}, "invalid"), (None, "invalid")):
        result, entry = _verify(_entry(decision, attempt, _chain(action, decision, attempt, {"started_by": stated})))
        assert not result.ok and entry["coverage"] == coverage


def test_the_rules_name_no_action():
    text = Path(outcome_checks.__file__).read_text().lower()
    for word in ("refund", "stripe", "github", "merge_", "pull_request"):
        assert word not in text


def test_human_output_keeps_the_record_and_the_answer_on_two_lines(action, tmp_path, run_cli):
    decision, attempt = _decision(action)
    entry = _entry(decision, attempt, _chain(action, decision, attempt, {"found": {"status": action.failed}}))
    pack, public = _sign_record(_mixed_window(entry))
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(pack))
    result = run_cli(str(path), "--public-key", public)
    output = result.stdout + result.stderr
    assert "Decision record pack: records intact; read the outcome answers below" in output
    assert "Decision record pack: verified" not in output
    assert "Answers recorded: 1 doesn't match" in output
    assert "Record is intact: yes" in output
    assert f"Answer recorded: doesn't match (status_is_{action.failed})" in output
    assert "An intact record is not a matching outcome" in output
    assert "through the customer's connector" in output
