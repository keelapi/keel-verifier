"""Checks read through a separate reader: one action, a list, and the roll-ups that count them.

Every record here is made and signed by hand, as Keel itself could sign it. So only what a
record says and proves can catch a wrong one.
"""

from copy import deepcopy
import sys

import pytest

from keel_verifier import cli
from keel_verifier.outcome_checks import READER_BLOCKERS, compare, known_profiles
from test_decision_record_pack import _sign_record
import test_outcome_checks as one
import test_outcome_rollups as whole
import test_outcome_windows as many
from test_outcome_checks import ACTIONS, REFUND, SERVER, _commit, _decision, _unread

READER = "7b000000-0000-4000-8000-0000000000aa"
SECOND = "7b000000-0000-4000-8000-0000000000bb"
SETUP = "7b000000-0000-4000-8000-0000000000cc"
OWN, OTHER = _commit("d"), _commit("e")


@pytest.fixture(params=list(ACTIONS))
def action(request):
    return ACTIONS[request.param]


def _profile(action):
    return known_profiles()[(action.profile, 2)]


def _reader(found=OWN, environment="test"):
    account = {"expected": OWN, "basis": "stated_by_admin", "result": "not_read"}
    if found is not None:
        account.update(found=found, result="same" if found == OWN else "different")
    return {"setup_id": SETUP, "acting_connection_id": SERVER, "separation_rule": "keel.separate_connection.v1",
            "environment": environment, "account": account}


def _separate(action, decision, attempt, sequence=1, previous=None, *, reader=None, reader_id=READER, **changes):
    """The record of one check through a separate reader. ``reader`` is its whole ``reader`` part."""

    digest, profile = _profile(action)
    record = one._record(action, decision, attempt, sequence, previous, **changes)
    names = {rule["fact"] for rule in (*profile["facts"], *profile["not_compared"])}
    record["facts"] = [fact for fact in record["facts"] if fact["fact"] in names]
    read = record["read"]["result"]
    if reader is None:
        reader = _reader(OWN if read in ("read", "not_found") else None)
        if read == "read":
            record["read"]["account"] = reader["account"]["found"]
    record.update(
        rules_version="keel.outcome_rules.v2", reader=reader,
        outcome_profile={"id": action.profile, "version": 2, "digest": digest},
        does_not_establish=list(profile["does_not_establish"]),
    )
    if "source" not in changes:
        record["source"] = {"class": "separate_customer_reader", "reader_id": reader_id, "tool": "outcome.read"}
    return one._answered(record, profile)


def _seen(decision, attempt, *records):
    return one._verify(one._entry(decision, attempt, list(records)))


def _chained(*makers):
    records, previous = [], None
    for sequence, make in enumerate(makers, start=1):
        records.append(make(sequence, previous))
        previous = _sign_record(records[-1])[0]["digest"]
    return records


def test_a_separate_read_verifies_and_says_what_stays_keels_word(action, capsys):
    decision, attempt = _decision(action)
    result, entry = _seen(decision, attempt, _separate(action, decision, attempt))
    assert result.ok, entry
    check = entry["outcome_check"]
    assert (check["answer_recorded"], check["source_class"]) == ("matches", "separate_customer_reader")
    assert check["reader"]["account"] == "same" and check["reader"]["reader_id"] == READER
    assert "that the connection that acted uses the account the admin fixed" in check["only_keels_word"]
    assert any("not on the host this action was sent to" in item for item in check["only_keels_word"])
    assert entry["grants_authority"] is False
    cli._print_human(result, "pack.json", sys.stdout)
    shown = capsys.readouterr().out
    said = next(line for line in shown.splitlines() if "Answer recorded: matches" in line)
    assert "a reader Keel registered as separate" in said
    assert "independent" not in str(check).lower()


def test_every_answer_of_a_separate_read_verifies(action):
    decision, attempt = _decision(action)
    first, other = next(iter(action.others.items()))
    for change, answer in (
        ({"found": {first: other}}, "does_not_match"),
        ({"found": {"status": action.waiting}}, "not_confirmed_yet"),
        (_unread("not_found", action), "not_confirmed_yet"),
        (_unread("provider_unavailable", action), "not_confirmed_yet"),
    ):
        result, entry = _seen(decision, attempt, _separate(action, decision, attempt, **change))
        assert result.ok, (change, entry)
        assert entry["outcome_check"]["answer_recorded"] == answer


@pytest.mark.parametrize("read", ["read", "not_found"])
def test_another_account_never_matches_and_never_means_absent(action, read):
    decision, attempt = _decision(action)
    changes = {} if read == "read" else _unread("not_found", action)
    record = _separate(action, decision, attempt, **changes, reader=_reader(OTHER))
    if read == "read":
        record["read"]["account"] = OTHER
        record = one._answered(record, _profile(action)[1])
    result, entry = _seen(decision, attempt, record)
    assert result.ok, entry
    assert (entry["outcome_check"]["answer_recorded"], entry["outcome_check"]["reasons"]) == (
        "cannot_be_checked", ["account_differs"])
    # Keel signs a match all the same: the record does not hold together.
    record.update(answer="matches", reasons=[])
    assert not _seen(decision, attempt, record)[0].ok


def test_a_set_up_that_cannot_be_used_is_an_answer_without_a_source(action):
    decision, attempt = _decision(action)
    source = {"class": None, "reader_id": READER, "tool": "outcome.read"}
    for blocker in sorted(READER_BLOCKERS):
        blocked = one._blocked(blocker, action)
        result, entry = _seen(decision, attempt, _separate(action, decision, attempt, **blocked, source=source))
        assert result.ok, (blocker, entry)
        assert entry["outcome_check"]["reasons"] == [blocker]
        named = {**source, "class": "separate_customer_reader"}
        assert not _seen(decision, attempt, _separate(action, decision, attempt, **blocked, source=named))[0].ok
        # A record without a set-up cannot give such a reason.
        assert not _seen(decision, attempt, one._record(action, decision, attempt, **blocked))[0].ok
    # And a read always has a source.
    assert not _seen(decision, attempt, _separate(action, decision, attempt, source=source))[0].ok


def _set(path, value):
    def change(record):
        target = record
        for name in path[:-1]:
            target = target[name]
        target[path[-1]] = value
    return change


@pytest.mark.parametrize("change", [
    _set(("source", "class"), "connector_relayed_read"),
    _set(("source", "class"), "direct_provider_read"),
    _set(("source", "class"), None),
    _set(("source", "reader_id"), SERVER),
    _set(("source", "reader_id"), None),
    _set(("source", "tool"), "outcome.list"),
    _set(("reader", "acting_connection_id"), SECOND),
    _set(("reader", "setup_id"), "x"),
    _set(("reader", "separation_rule"), "keel.separate_connection.v2"),
    _set(("reader", "environment"), "live"),
    _set(("reader", "environment"), None),
    _set(("reader", "account", "basis"), "stated_by_reader"),
    _set(("reader", "account", "expected"), OTHER),
    _set(("reader", "account", "found"), OTHER),
    _set(("reader", "account", "result"), "not_read"),
    _set(("reader", "account", "result"), "different"),
    _set(("reader", "account"), None),
    _set(("reader", "extra"), 1),
    _set(("reader",), None),
    _set(("read", "account"), OTHER),
    lambda record: record.pop("reader"),
    lambda record: record["reader"].pop("separation_rule"),
    _set(("rules_version",), "keel.outcome_rules.v1"),
    _set(("rules_version",), "keel.outcome_rules.v3"),
])
def test_a_reader_part_that_does_not_hold_never_passes(action, change):
    decision, attempt = _decision(action)
    record = _separate(action, decision, attempt)
    change(record)
    assert not _seen(decision, attempt, record)[0].ok


def test_the_profile_of_one_source_does_not_serve_the_other(action):
    decision, attempt = _decision(action)
    record = one._record(action, decision, attempt)
    digest, profile = _profile(action)
    record.update(outcome_profile={"id": action.profile, "version": 2, "digest": digest},
                  does_not_establish=list(profile["does_not_establish"]))
    record["facts"] = _separate(action, decision, attempt)["facts"]
    assert not _seen(decision, attempt, record)[0].ok
    record = _separate(action, decision, attempt)
    digest, profile = one._profile(action)
    record.update(outcome_profile={"id": action.profile, "version": 1, "digest": digest},
                  does_not_establish=list(profile["does_not_establish"]))
    assert not _seen(decision, attempt, record)[0].ok


def test_test_evidence_never_answers_for_live_or_the_reverse():
    decision, attempt = _decision(REFUND, {"provider_environment": "live"})

    def record(read, reader, **changes):
        made = _separate(REFUND, decision, attempt, reader=_reader(environment=reader), **changes)
        made["read"]["environment"] = read
        return one._answered(made, _profile(REFUND)[1])

    result, entry = _seen(decision, attempt, record("live", "live"))
    assert result.ok and entry["outcome_check"]["reader"]["environment"] == "live"
    mixed = record("test", "live")
    assert (mixed["answer"], mixed["reasons"]) == ("cannot_be_checked", ["environment_differs"])
    mixed.update(answer="matches", reasons=[])
    assert not _seen(decision, attempt, mixed)[0].ok
    # A live action read through a reader set up for test, or through the connector that acted.
    assert not _seen(decision, attempt, record("live", "test"))[0].ok
    relayed = one._record(REFUND, decision, attempt)
    relayed["read"]["environment"] = "live"
    assert not _seen(decision, attempt, one._answered(relayed, one._profile(REFUND)[1]))[0].ok
    # A merge has no live at all.
    decision, attempt = _decision(ACTIONS["merge"], {"provider_environment": "live"})
    assert not _seen(decision, attempt, _separate(ACTIONS["merge"], decision, attempt, reader=_reader(environment="live")))[0].ok


def test_a_weaker_match_never_hides_a_stronger_mismatch(action, capsys):
    decision, attempt = _decision(action)
    first, other = next(iter(action.others.items()))
    wrong = {"found": {first: other}}

    def separate(**changes):
        return lambda sequence, previous: _separate(action, decision, attempt, sequence, previous, **changes)

    def relayed(**changes):
        return lambda sequence, previous: one._record(action, decision, attempt, sequence, previous, **changes)

    cases = [
        # The checks in order, the check that counts, and whether two sources disagree.
        ((separate(**wrong), relayed()), "does_not_match", 1, True),
        ((relayed(), separate(**wrong)), "does_not_match", 2, True),
        ((relayed(**wrong), separate()), "matches", 2, True),
        ((separate(), relayed(**wrong)), "does_not_match", 2, True),
        ((relayed(), separate()), "matches", 2, False),
        ((separate(**wrong), separate(), relayed()), "matches", 3, False),
        # Another reader is another source. It does not silence the first.
        ((separate(**wrong), separate(reader_id=SECOND)), "matches", 2, True),
        ((separate(**wrong), relayed(**_unread("not_found", action))), "not_confirmed_yet", 2, False),
    ]
    for makers, answer, counted, disagree in cases:
        result, entry = _seen(decision, attempt, *_chained(*makers))
        assert result.ok, entry
        check = entry["outcome_check"]
        assert (check["answer_recorded"], check["counted_check"]) == (answer, counted)
        assert bool(check["sources_disagree"]) is disagree
        cli._print_human(result, "pack.json", sys.stdout)
        assert ("SOURCES DISAGREE" in capsys.readouterr().out) is disagree


# ── Lists ──────────────────────────────────────────────────────────────────


def _list_reader(record, *found, read=True):
    accounts = []
    for number, account in enumerate(found):
        accounts.append({
            "setup_id": SETUP[:-1] + str(number), "acting_connection_id": f"7b000000-0000-4000-8000-00000000010{number}",
            "environment": "test", "expected": OWN, "found": account, "basis": "stated_by_admin",
            "result": "not_read" if account is None else "same" if account == OWN else "different",
        })
    record.update(rules_version="keel.outcome_window_rules.v2",
                  reader={"separation_rule": "keel.separate_connection.v1", "accounts": accounts})
    return record


def _other_account(record):
    record.update(members=None, window=None)
    record["read"].update(complete=False)
    return record


def test_a_list_of_the_fixed_account_verifies_and_one_of_another_is_not_used():
    decision, attempt = _decision(many.MERGE)
    covered = many._item(matched=many._matched(decision, attempt, "reference"))
    record = many._answered(_list_reader(many._record(decision, [covered]), OWN, OWN))
    result, entry = many._verify(many._entry(record, decision, attempts=[attempt]))
    assert result.ok, entry
    assert entry["outcome_check"]["answer_recorded"] == "all_have_permits" and entry["outcome_check"]["account_fixed"]
    for found in ((OTHER,), (OWN, OTHER)):
        record = many._answered(_other_account(_list_reader(many._record(decision, []), *found)))
        assert (record["answer"], record["reasons"]) == ("cannot_be_checked", ["account_differs"])
        result, entry = many._verify(many._entry(record, decision))
        assert result.ok, entry
        # An empty list of another account, called a pass.
        empty = _list_reader(many._record(decision, []), *found)
        empty.update(answer="all_have_permits", reasons=[])
        assert not many._verify(many._entry(empty, decision))[0].ok


def test_a_list_through_a_set_up_that_cannot_be_used():
    decision, _ = _decision(many.MERGE)
    for blocker in sorted(READER_BLOCKERS | {"reader_set_up_for_live"}):
        record = _list_reader(many._record(decision, []), None)
        record.update(
            blocker=blocker, members=None, window=None, received_at=None, source={**record["source"], "class": None},
            read={"result": "not_attempted", "complete": False, "read_at": None, "environment": None, "account": None},
        )
        result, entry = many._verify(many._entry(many._answered(record), decision))
        assert result.ok, entry
        assert entry["outcome_check"]["reasons"] == [blocker]


@pytest.mark.parametrize("change", [
    _set(("reader", "accounts"), []),
    _set(("reader", "accounts", 0, "found"), OTHER),
    _set(("reader", "accounts", 0, "found"), None),
    _set(("reader", "accounts", 0, "result"), "not_read"),
    _set(("reader", "accounts", 0, "environment"), "live"),
    _set(("reader", "accounts", 0, "acting_connection_id"), SERVER),
    _set(("reader", "accounts", 0, "basis"), "stated_by_reader"),
    _set(("reader", "separation_rule"), "keel.separate_connection.v2"),
    _set(("source", "class"), "connector_relayed_read"),
    _set(("source", "class"), None),
    _set(("rules_version",), "keel.outcome_window_rules.v1"),
    lambda record: record.pop("reader"),
])
def test_a_list_with_a_reader_part_that_does_not_hold_never_passes(change):
    decision, _ = _decision(many.MERGE)
    record = many._answered(_list_reader(many._record(decision, []), OWN))
    assert many._verify(many._entry(record, decision))[0].ok
    change(record)
    assert not many._verify(many._entry(record, decision))[0].ok


# ── A whole job ────────────────────────────────────────────────────────────


def _line(envelope, other=None):
    record = envelope["record"]
    line = {"digest": envelope["digest"], "answer": record["answer"], "check_sequence": record["check_sequence"],
            "read_at": record["read"]["read_at"], "source_class": record["source"]["class"]}
    return line if other is False else {**line, "disagrees_with": other and _line(other, False)}


def _job(first=("separate", {}), against=None):
    """A job of two sends: the first checked as asked, the second through the connector that acted."""

    entry = whole._job()
    record = entry["checks"][0]["record"]
    record["rules_version"] = "keel.outcome_rollup_rules.v2"
    items = [item for item in record["members"]["items"] if item["check"]]

    def made(item, how, change, sequence=1):
        decision, attempt = entry["decisions"][item["permit_id"]], entry["attempts"][item["attempt_digest"]]
        if how == "separate":
            check = _separate(REFUND, decision, attempt, sequence, **change)
        else:
            check = one._record(REFUND, decision, attempt, sequence, **change)
        check["subject"]["id"] = item["request_id"]
        envelope = _sign_record(check)[0]
        entry["child_checks"][envelope["digest"]] = envelope
        return envelope

    del entry["child_checks"][items[0]["check"]["digest"]]
    counted = made(items[0], *first)
    items[0]["check"] = _line(counted, made(items[0], *against, 2) if against else None)
    items[1]["check"] = _line(entry["child_checks"][items[1]["check"]["digest"]])
    return whole._changed(entry, lambda *_: None)


WRONG = {"found": {"amount": 15000}}


def test_a_job_says_its_weakest_source(capsys):
    result, seen = whole._verify(_job())
    assert result.ok, seen
    check = seen["outcome_check"]
    assert check["answer_recorded"] == "matches"
    assert check["child_sources"] == {
        "weakest": "connector_relayed_read", "counts": {"connector_relayed_read": 1, "separate_customer_reader": 1}}
    cli._print_human(result, "pack.json", sys.stdout)
    assert "Weakest source behind it: the customer's connector" in capsys.readouterr().out


def test_a_job_with_two_sources_that_disagree_never_matches():
    for first, against, answer, reason in (
        (("separate", {}), ("relayed", WRONG), "cannot_be_checked", "sources_disagree"),
        (("separate", WRONG), ("relayed", {}), "does_not_match", "action_does_not_match"),
    ):
        entry = _job(first, against)
        result, seen = whole._verify(entry)
        assert result.ok, seen
        assert (seen["outcome_check"]["answer_recorded"], seen["outcome_check"]["reasons"]) == (answer, [reason])
        # The check it disagrees with must be in the pack.
        other = next(item["check"]["disagrees_with"] for item in whole._items(entry["checks"][0]["record"])
                     if item["check"] and item["check"]["disagrees_with"])
        without = deepcopy(entry)
        del without["child_checks"][other["digest"]]
        result, seen = whole._verify(without)
        assert not result.ok and seen["outcome_check"]["not_supplied"] == {"child_checks": 1}


def test_a_job_that_counts_the_weaker_source_or_misnames_one_is_refused():
    assert not whole._verify(_job(("relayed", {}), ("separate", WRONG)))[0].ok

    def first(record):
        return next(item["check"] for item in whole._items(record) if item["check"])

    entry = _job(("separate", {}), ("relayed", WRONG))
    for change in (
        lambda _, record: first(record).update(source_class="connector_relayed_read"),
        lambda _, record: first(record).update(source_class="direct_provider_read"),
        lambda _, record: first(record).update(source_class=None),
        lambda _, record: first(record).pop("source_class"),
        lambda _, record: first(record).update(disagrees_with=None),
        lambda _, record: first(record)["disagrees_with"].update(source_class="separate_customer_reader"),
        lambda _, record: first(record)["disagrees_with"].update(answer="matches"),
        lambda _, record: record.update(rules_version="keel.outcome_rollup_rules.v1"),
    ):
        try:
            changed = whole._changed(entry, change)
        except KeyError:
            changed = whole._changed(entry, change, rejudge=False)
        assert not whole._verify(changed)[0].ok
    stronger = whole._changed(
        _job(), lambda _, record: record["child_sources"].update(weakest="separate_customer_reader"), rejudge=False)
    assert not whole._verify(stronger)[0].ok


def test_the_comparison_without_an_account_has_no_default(action):
    decision, attempt = _decision(action)
    record = _separate(action, decision, attempt)
    for result in ("different", "not_read", None, "other"):
        record["reader"]["account"]["result"] = result
        assert compare(record, _profile(action)[1])[0] == "cannot_be_checked"
