"""keel.outcome_check.v1 for a whole window: what happened, matched with every Permit the pack holds."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest
import rfc8785

from keel_verifier import outcome_windows
from keel_verifier.decision_records import _parse_iso_or_none, verify_decision_record_pack
from keel_verifier.outcome_windows import RESULTS, answer_of, known_lists
from standing_approval_vectors import sign_payload
from test_decision_record_pack import _mixed_window, _sign_record
from test_outcome_checks import ACTIONS, SERVER, _commit, _decision

MERGE = ACTIONS["merge"]
DAY = "2026-11-13T"
((DIGEST, LISTED),) = known_lists().values()
OTHER_PERMIT = "10000000-0000-4000-8000-0000000005a9"


def _item(letter="1", at="10:02:00", result="covered", reasons=(), matched=None, different=(), **found):
    facts = {name: value for name, value in MERGE.found.items() if name != "status"}
    return {"entry": _commit(letter), "happened_at": f"{DAY}{at}Z", "account": _commit("9"), "found": {**facts, **found},
            "result": result, "reasons": list(reasons), "different": list(different), "matched": matched}


def _matched(decision, attempt=None, by="facts"):
    return {"permit_id": decision["canonical_payload"]["permit_id"],
            "decision_digest": "sha256:" + decision["binding_canonical_hash"], "transition_digest": None,
            "attempt_digest": attempt["digest"] if attempt else None, "by": by}


def _record(decision, items, **window):
    payload = decision["canonical_payload"]
    scope = _commit("a")
    subject = {"list": LISTED["id"], "reader_id": SERVER, "scope": scope}
    complete = window.get("complete", True)
    record = {
        "kind": "keel.outcome_check.v1", "key_id": payload["binding_key_id"], "project_id": payload["project_id"],
        "subject": {
            "type": "system_window", "id": "sha256:" + hashlib.sha256(rfc8785.dumps(subject)).hexdigest(),
            "system": "github", "scope": scope, "scope_from": "signed_permit", "scope_name": None, "scope_decision_digest": "sha256:" + decision["binding_canonical_hash"],
            "scope_permit_id": payload["permit_id"],
        },
        "semantic_id": None, "fact_profile": None,
        "outcome_profile": {"id": LISTED["id"], "version": LISTED["version"], "digest": DIGEST},
        "rules_version": "keel.outcome_window_rules.v1",
        "source": {"class": "separate_customer_reader", "reader_id": SERVER, "tool": "outcome.list"},
        "requested_at": DAY + "23:00:00Z", "received_at": DAY + "23:00:02Z", "recorded_at": DAY + "23:00:03Z",
        "blocker": None, "approved_environment": "dedicated_demo",
        "lookup": {"kind": LISTED["lookup"]["kind"], "by": LISTED["lookup"]["by"], "id": scope},
        "read": {"result": "read", "complete": complete, "read_at": DAY + "23:00:01Z", "environment": None,
                 "account": _commit("d")},
        "facts": [], "already_linked": False, "check_sequence": 1, "previous_check_digest": None,
        "members": {"complete": complete, "total": len(items),
                    "counts": {name: sum(item["result"] == name for item in items) for name in RESULTS}, "items": items},
        "window": {
            "from": DAY + "09:00:00Z", "to": DAY + "12:00:00Z", "complete": True, "settled_until": DAY + "12:00:00Z",
            "history_starts_at": "2020-01-01T00:00:00Z", "pages_read": 1, "stopped_by": None, "limits": [],
            "permits_compared": 1, "used_outside_window": {}, "earlier_uses_read": True,
            "earlier_uses_unclear": [], "sent_but_not_listed": 0, "offline_sites_not_uploaded": 0,
            **window,
        },
        "does_not_establish": list(LISTED["does_not_establish"]),
    }
    return _answered(record)


def _by_name(record, **subject):
    """The same record, as if an admin had named the place and no Permit had."""

    named = LISTED["named_scope"]
    record["subject"].update(scope_from="named_by_admin", scope_decision_digest=None, scope_permit_id=None,
                             scope_name=_commit("5"))
    record["subject"].update(subject)
    record["lookup"].update(by=named["by"], id=record["subject"]["scope"])
    record["does_not_establish"] = LISTED["does_not_establish"] + named["does_not_establish"]
    return _answered(record)


def _answered(record):
    record["answer"], record["reasons"] = answer_of(record, LISTED, _parse_iso_or_none)
    return record


def _entry(record, *decisions, attempts=(), transitions=None):
    return {"id": record["subject"]["id"], "kind": "outcome_checks", "subject_type": "system_window",
            "decisions": {item["canonical_payload"]["permit_id"]: item for item in decisions},
            "transitions": transitions or {}, "attempts": {item["digest"]: item for item in attempts},
            "chain_length": 1, "checks": [_sign_record(record)[0]]}


def _verify(entry):
    pack, public = _sign_record(_mixed_window(entry))
    result = verify_decision_record_pack(pack, public_key=public)
    return result, result.artifact["records"][1]


@pytest.fixture
def sent():
    return _decision(MERGE)


def _another(kind="allow", **facts):
    """A second signed decision about the same kind of action."""

    decision, _ = _decision(MERGE, facts)
    payload = {**decision["canonical_payload"], "permit_id": OTHER_PERMIT, "decision": kind}
    attributes = decision["resource_attributes_json"]
    if kind == "deny":
        exact = attributes.pop("permit_authorization_facts_v1")
        attributes["asset_summary"] = {"mcp": {"trusted_facts": exact}}
        payload["resource_attributes_canonical_hash"] = hashlib.sha256(rfc8785.dumps(attributes)).hexdigest()
    signed = sign_payload(payload)
    signed["resource_attributes_json"] = attributes
    return signed


def test_every_answer_verifies_and_is_reported_apart(sent):
    decision, attempt = sent
    covered = _item(matched=_matched(decision, attempt, "reference"))
    refusal, unsent = _another("deny", pull_request_number=7), _another(pull_request_number=7)
    cases = [
        ([covered], {}, [], "all_have_permits", []),
        ([], {}, [], "all_have_permits", []),
        ([covered, _item("2", result="no_permit_found", pull_request=7)], {}, [], "some_have_no_permit", ["no_permit_found"]),
        ([covered, _item("2", result="refused_but_happened", pull_request=7, matched=_matched(refusal))], {}, [refusal],
         "some_have_no_permit", ["refused_but_happened"]),
        ([_item("2", result="permit_exists_not_sent_by_keel", pull_request=7, matched=_matched(unsent))], {}, [unsent],
         "all_have_permits", []),
        ([_item(result="covered_but_different", reasons=["facts_differ"], different=["commit"], commit="e" * 40,
                matched=_matched(decision, attempt, "reference"))], {}, [], "not_finished", ["covered_but_different"]),
        ([covered, _item("2", result="no_permit_found", reasons=["same_facts_as_a_used_permit"],
                         matched=_matched(decision, by=None))], {}, [], "some_have_no_permit", ["no_permit_found"]),
        ([_item(result="waiting", reasons=["not_settled"])], {}, [], "not_finished", ["waiting"]),
        ([covered], {"earlier_uses_read": False}, [], "not_finished", ["earlier_uses_not_read"]),
        ([], {"earlier_uses_read": False}, [], "all_have_permits", []),
        ([covered], {"earlier_uses_unclear": [covered["matched"]["permit_id"]]}, [], "not_finished", ["earlier_uses_unclear"]),
        ([covered], {"complete": False}, [], "not_finished", ["list_not_complete"]),
        ([covered], {"history_starts_at": DAY + "12:00:00Z"}, [], "cannot_be_checked", ["history_does_not_reach"]),
    ]
    for items, window, more, answer, reasons in cases:
        result, entry = _verify(_entry(_record(decision, items, **window), decision, *more, attempts=[attempt]))
        assert result.ok, (answer, reasons, entry)
        check = entry["outcome_check"]
        assert (check["record_intact"], check["answer_recorded"], check["reasons"]) == (True, answer, reasons)
        assert entry["grants_authority"] is False and entry["answers"]["outcome"]["verdict"] == "not_covered"
        assert result.artifact["counts"]["outcome_checks"]["answers"] == {answer: 1}


def test_a_check_that_read_nothing_verifies(sent):
    decision, _ = sent
    record = _record(decision, [], complete=False, pages_read=0, settled_until=None, history_starts_at=None)
    record["read"] = {"result": "provider_unavailable", "complete": False, "read_at": None, "environment": None, "account": None}
    assert _verify(_entry(_answered(record), decision))[0].ok
    record = _record(decision, [])
    record.update(blocker="reader_has_no_secret", members=None, window=None, received_at=None,
                  read={"result": "not_attempted", "complete": False, "read_at": None, "environment": None, "account": None})
    result, entry = _verify(_entry(_answered(record), decision))
    assert result.ok and entry["outcome_check"]["answer_recorded"] == "cannot_be_checked"


def test_a_named_scope_is_reported_apart_and_an_empty_list_never_passes(sent):
    decision, attempt = sent
    covered = _item(matched=_matched(decision, attempt, "reference"))
    finding = _item("2", result="no_permit_found", pull_request=7)
    for items, decisions, attempts, answer, reasons in (
        ([finding], [], [], "some_have_no_permit", ["no_permit_found"]),
        ([covered], [decision], [attempt], "all_have_permits", []),
        ([], [], [], "not_finished", ["nothing_listed"]),
    ):
        result, entry = _verify(_entry(_by_name(_record(decision, items)), *decisions, attempts=attempts))
        check = entry["outcome_check"]
        assert result.ok and (check["answer_recorded"], check["reasons"]) == (answer, reasons), check
        assert check["scope_from"] == "named_by_admin" and "not stated by any signed Permit" in check["scope_source"]
        assert "that this place is a test one" in check["only_keels_word"]
    passes = _by_name(_record(decision, []))
    passes.update(answer="all_have_permits", reasons=[])
    assert not _verify(_entry(passes))[0].ok
    signed = _verify(_entry(_record(decision, [covered]), decision, attempts=[attempt]))[1]["outcome_check"]
    assert signed["scope_source"] == "stated by a signed Permit"


def test_a_named_scope_cannot_borrow_from_signed_evidence(sent):
    decision, _ = sent
    items = [_item("2", result="no_permit_found", pull_request=7)]
    payload = decision["canonical_payload"]
    for change in ({"scope_from": "signed_permit"}, {"scope_permit_id": payload["permit_id"]}, {"scope_name": None},
                   {"scope_name": "keelapi/shop"}, {"scope_decision_digest": "sha256:" + decision["binding_canonical_hash"]}):
        assert not _verify(_entry(_by_name(_record(decision, items), **change), decision))[0].ok, change
    record = _by_name(_record(decision, items))
    for change in ({"approved_environment": "provider_live"}, {"does_not_establish": LISTED["does_not_establish"]}):
        assert not _verify(_entry({**deepcopy(record), **change}))[0].ok, change
    result, entry = _verify(_entry(_by_name(_record(decision, items), scope_from="agent"), decision))
    assert not result.ok and entry["coverage"] == "unsupported"


def test_a_name_that_was_never_resolved_has_no_scope(sent):
    decision, _ = sent
    for scope, ok in ((None, True), (_commit("a"), False)):
        record = _record(decision, [], complete=False, pages_read=0, settled_until=None, history_starts_at=None)
        subject = {"list": LISTED["id"], "reader_id": SERVER, "scope": scope}
        record["read"] = {"result": "not_found", "complete": False, "read_at": None, "environment": None, "account": None}
        record = _by_name(record, scope=scope, id="sha256:" + hashlib.sha256(rfc8785.dumps(subject)).hexdigest())
        assert _verify(_entry(record))[0].ok is ok


SCHEDULED = {"by": "schedule", "schedule_id": "20000000-0000-4000-8000-000000000001"}
REQUESTED = {"by": "admin_request", "schedule_id": None}


def _again(decision, items, first, **subject):
    """A repeat check of the place that ``first``, a signed check, found by name."""

    record = _record(decision, items)
    record.update(requested_at="2026-11-14T00:00:00Z", received_at="2026-11-14T00:00:02Z",
                  recorded_at="2026-11-14T00:00:03Z", started_by=dict(SCHEDULED))
    record["read"]["read_at"] = "2026-11-14T00:00:01Z"
    record["subject"].update(scope_from="earlier_named_check", scope_decision_digest=None, scope_permit_id=None,
                             scope_check_digest=first["digest"], **subject)
    record["does_not_establish"] = LISTED["does_not_establish"] + LISTED["named_scope"]["does_not_establish"]
    return _answered(record)


def test_a_repeat_check_of_a_named_place_needs_the_signed_check_that_found_it(sent):
    decision, _ = sent
    finding = _item("2", result="no_permit_found", pull_request=7)
    first = _sign_record(_by_name(_record(decision, [finding])))[0]
    for items, answer in (([finding], "some_have_no_permit"), ([], "not_finished")):
        entry = {**_entry(_again(decision, items, first)), "scope_check": first}
        result, checked = _verify(entry)
        check = checked["outcome_check"]
        assert result.ok and check["answer_recorded"] == answer, check
        assert check["scope_from"] == "earlier_named_check" and check["started_by"] == "schedule"
        assert "not stated by any signed Permit" in check["scope_source"]
        assert "that this place is a test one" in check["only_keels_word"]
    record = _again(decision, [finding], first)
    good = {**_entry(record), "scope_check": first}
    altered = deepcopy(first)
    altered["record"]["answer"] = "all_have_permits"
    by_permit = _sign_record(_record(decision, [], ))[0]
    elsewhere = _sign_record(_by_name(_record(decision, [finding]), scope=_commit("c")))[0]
    late = _by_name(_record(decision, [finding]))
    late.update(requested_at="2026-11-14T01:00:00Z", received_at="2026-11-14T01:00:01Z", recorded_at="2026-11-14T01:00:02Z")
    for other in (None, altered, by_permit, elsewhere, _sign_record(late)[0], {}, "x"):
        assert not _verify({**good, "scope_check": other})[0].ok, other
        if isinstance(other, dict) and "digest" in other:
            assert not _verify({**_entry(_again(decision, [finding], other)), "scope_check": other})[0].ok
    for started_by in (REQUESTED, None):
        changed = deepcopy(record)
        changed["started_by"] = started_by
        if started_by is None:
            del changed["started_by"]
        assert not _verify({**_entry(changed), "scope_check": first})[0].ok


@pytest.mark.parametrize(("stated", "told"), [
    (REQUESTED, "admin_request"), (SCHEDULED, "schedule"), (None, "not_stated"),
    ({"by": "agent", "schedule_id": None}, "unsupported"),
    ({"by": "schedule", "schedule_id": None}, "invalid"), ({"by": "schedule", "schedule_id": "42"}, "invalid"),
    ({**SCHEDULED, "by": "admin_request"}, "invalid"), ({"by": "schedule"}, "invalid"), ("schedule", "invalid"),
])
def test_who_started_a_window_check_is_checked_and_said(sent, stated, told):
    decision, attempt = sent
    record = _record(decision, [_item(matched=_matched(decision, attempt, "reference"))])
    if stated is not None:
        record["started_by"] = stated
    result, entry = _verify(_entry(record, decision, attempts=[attempt]))
    if told in ("unsupported", "invalid"):
        assert not result.ok and entry["coverage"] == told
    else:
        assert result.ok and entry["outcome_check"]["started_by"] == told


CHANGES = [
    (("subject", "scope_from"), "agent", "unsupported"),
    (("subject", "scope_from"), "named_by_admin", "invalid"),
    (("subject", "scope_name"), _commit("5"), "invalid"),
    (("kind",), "keel.outcome_check.v2", "unsupported"),
    (("rules_version",), "keel.outcome_window_rules.v3", "unsupported"),
    (("subject", "type"), "job", "unsupported"),
    (("outcome_profile", "version"), 2, "unsupported"),
    (("source", "class"), "provider_push", "unsupported"),
    (("members", "items", 0, "result"), "fine", "unsupported"),
    (("members", "items", 0, "reasons"), ["because"], "unsupported"),
    (("outcome_profile", "digest"), "sha256:" + "0" * 64, "invalid"),
    (("project_id",), OTHER_PERMIT, "invalid"),
    (("subject", "id"), "sha256:" + "0" * 64, "invalid"),
    (("subject", "scope"), None, "invalid"),
    (("subject", "scope_permit_id"), OTHER_PERMIT, "invalid"),
    (("subject", "scope_decision_digest"), "sha256:" + "0" * 64, "invalid"),
    (("source", "reader_id"), OTHER_PERMIT, "invalid"),
    (("source", "class"), "connector_relayed_read", "invalid"),
    (("source", "tool"), "outcome.read", "invalid"),
    (("approved_environment",), "live", "invalid"),
    (("answer",), "some_have_no_permit", "invalid"),
    (("reasons",), ["not_settled"], "invalid"),
    (("check_sequence",), 2, "invalid"),
    (("check_sequence",), True, "invalid"),
    (("already_linked",), True, "invalid"),
    (("facts",), [{}], "invalid"),
    (("does_not_establish",), [], "invalid"),
    (("received_at",), None, "invalid"),
    (("requested_at",), "2100-01-01T00:00:00Z", "invalid"),
    (("read", "read_at"), "2020-01-01T00:00:00Z", "invalid"),
    (("read", "account"), "keelapi", "invalid"),
    (("read", "complete"), False, "invalid"),
    (("read", "environment"), "live", "invalid"),
    (("members",), None, "invalid"),
    (("window",), None, "invalid"),
    (("members", "total"), 2, "invalid"),
    (("members", "counts", "covered"), 0, "invalid"),
    (("members", "counts", "covered"), True, "invalid"),
    (("window", "complete"), False, "invalid"),
    (("window", "stopped_by"), "page_limit", "invalid"),
    (("window", "limits"), ["only_newest_1000"], "invalid"),
    (("window", "pages_read"), 0, "invalid"),
    (("window", "to"), DAY + "08:00:00Z", "invalid"),
    (("window", "from"), "2026-01-01T00:00:00Z", "invalid"),
    (("window", "settled_until"), DAY + "22:30:00Z", "invalid"),
    (("window", "settled_until"), None, "invalid"),
    (("window", "history_starts_at"), None, "invalid"),
    (("window", "sent_but_not_listed"), 1, "invalid"),
    (("window", "used_outside_window"), {"10000000-0000-4000-8000-0000000005a8": 1}, "invalid"),
    (("window", "earlier_uses_read"), False, "invalid"),
    (("window", "earlier_uses_read"), None, "invalid"),
    (("window", "earlier_uses_unclear"), ["10000000-0000-4000-8000-0000000005a8"], "invalid"),
    (("window", "earlier_uses_unclear"), None, "invalid"),
    (("window", "note"), 1, "invalid"),
    (("members", "items", 0, "entry"), "merge-42", "invalid"),
    (("members", "items", 0, "account"), "maria", "invalid"),
    (("members", "items", 0, "happened_at"), DAY + "12:00:00Z", "invalid"),
    (("members", "items", 0, "happened_at"), DAY + "10:21:01Z", "invalid"),
    (("members", "items", 0, "happened_at"), DAY + "09:55:59Z", "invalid"),
    (("members", "items", 0, "found", "pull_request"), 43, "invalid"),
    (("members", "items", 0, "found", "pull_request"), True, "invalid"),
    (("members", "items", 0, "found", "commit"), None, "invalid"),
    (("members", "items", 0, "found", "repository"), _commit("c"), "invalid"),
    (("members", "items", 0, "matched"), None, "invalid"),
    (("members", "items", 0, "matched", "attempt_digest"), None, "invalid"),
    (("members", "items", 0, "matched", "transition_digest"), "sha256:" + "0" * 64, "invalid"),
    (("members", "items", 0, "matched", "permit_id"), OTHER_PERMIT, "invalid"),
    (("members", "items", 0, "different"), ["commit"], "invalid"),
    (("note",), "an extra field", "invalid"),
]


@pytest.mark.parametrize(("path", "value", "coverage"), CHANGES)
def test_a_signed_record_that_does_not_hold_together_never_passes(sent, path, value, coverage):
    decision, attempt = sent
    record = _record(decision, [_item(matched=_matched(decision, attempt, "reference"))])
    assert _verify(_entry(record, decision, attempts=[attempt]))[0].ok
    part = record
    for name in path[:-1]:
        part = part[name]
    part[path[-1]] = value
    entry_in = _entry(record, decision, attempts=[attempt])
    result, entry = _verify(entry_in)
    assert not result.ok and entry["coverage"] == coverage, entry


def test_a_doubt_names_only_a_permit_that_an_entry_relies_on(sent):
    decision, attempt = sent
    covered = _item(matched=_matched(decision, attempt, "reference"))
    record = _record(decision, [covered], earlier_uses_unclear=[OTHER_PERMIT])
    assert record["answer"] == "not_finished"
    assert not _verify(_entry(record, decision, attempts=[attempt]))[0].ok


def test_one_permit_never_covers_two_entries(sent):
    decision, attempt = sent
    covered = _item(matched=_matched(decision, attempt, "reference"))
    for second in (
        {**covered, "entry": _commit("2")},
        _item("2", result="permit_exists_not_sent_by_keel", matched=_matched(decision)),
        covered,
    ):
        assert not _verify(_entry(_record(decision, [covered, second]), decision, attempts=[attempt]))[0].ok
    # "Already used" must be true.
    alone = _item("2", result="no_permit_found", reasons=["same_facts_as_a_used_permit"], matched=_matched(decision))
    assert not _verify(_entry(_record(decision, [alone]), decision))[0].ok
    assert _verify(_entry(_record(decision, [alone], used_outside_window={decision["canonical_payload"]["permit_id"]: 1}),
                          decision))[0].ok


def test_a_finding_needs_a_settled_list_and_no_open_offline_site(sent):
    decision, _ = sent
    finding = _item(result="no_permit_found", pull_request=7)
    assert _verify(_entry(_record(decision, [finding]), decision))[0].ok
    for window in ({"settled_until": None}, {"settled_until": finding["happened_at"]}, {"offline_sites_not_uploaded": 1}):
        assert not _verify(_entry(_record(decision, [finding], **window), decision))[0].ok


def test_a_refusal_is_not_an_approval(sent):
    decision, _ = sent
    refusal, allowed = _another("deny"), _another()
    for item, more in (
        (_item(result="permit_exists_not_sent_by_keel", matched=_matched(refusal)), refusal),
        (_item(result="refused_but_happened", matched=_matched(allowed)), allowed),
        (_item(at="09:59:59", result="refused_but_happened", matched=_matched(refusal)), refusal),
        (_item(result="no_permit_found", reasons=["asked_but_not_approved"], matched=_matched(allowed)), allowed),
    ):
        assert not _verify(_entry(_record(decision, [item]), decision, more))[0].ok


def test_missing_evidence_or_signature_never_passes(sent):
    decision, attempt = sent
    entry = _entry(_record(decision, [_item(matched=_matched(decision, attempt, "reference"))]), decision, attempts=[attempt])
    altered = deepcopy(entry)
    altered["checks"][0]["record"]["answer"] = "not_finished"
    forged = deepcopy(entry)
    next(iter(forged["decisions"].values()))["canonical_payload"]["reason"] = "other"
    for change in (altered, forged, {**entry, "decisions": {}}, {**entry, "attempts": {}}, {**entry, "decisions": None},
                   {**entry, "checks": []}, {**entry, "checks": entry["checks"] * 2}, {**entry, "chain_length": 0},
                   {**entry, "id": "sha256:" + "0" * 64}, {**entry, "transitions": {OTHER_PERMIT: {}}}):
        result, checked = _verify(change)
        assert not result.ok and checked["outcome_check"]["record_intact"] is False


def test_the_rules_name_no_system():
    text = Path(outcome_windows.__file__).read_text().lower()
    for word in ("refund", "stripe", "github", "merge", "pull_request", "repository"):
        assert word not in text


def test_human_output_says_what_was_looked_at_and_what_is_only_keels_word(sent, tmp_path, run_cli):
    decision, attempt = sent
    items = [_item(matched=_matched(decision, attempt, "reference")), _item("2", result="no_permit_found", pull_request=7)]
    pack, public = _sign_record(_mixed_window(_entry(_record(decision, items), decision, attempts=[attempt])))
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(pack))
    done = run_cli(str(path), "--public-key", public)
    output = done.stdout + done.stderr
    for text in (
        "Decision record pack: records intact; read the outcome answers below", "Answers recorded: 1 some have no Permit",
        "Record is intact: yes", "Answer recorded: some have no Permit (no_permit_found)",
        "list complete, read through a reader Keel registered as separate: 1 covered, 1 no_permit_found",
        "Only Keel's word: that the reader's list was true and whole", "Started by: not stated",
    ):
        assert text in output, output
    assert "Decision record pack: verified" not in output
