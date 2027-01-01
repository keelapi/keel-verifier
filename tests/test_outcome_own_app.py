"""keel.outcome_rules.v3: what a customer's own app did after Keel approved it. Keel sent nothing."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

import pytest

from keel_verifier import cli
from keel_verifier.decision_records import verify_decision_record_pack
from keel_verifier.outcome_checks import ACCOUNT_BASIS, CUSTOMER_REPORTED, SOURCE_CLASS, WITHOUT_PROFILE_OPEN, known_profiles
from keel_verifier.outcome_own_app import OWN_APP_RULE, _said_together, judge, part_of_a_rollup, what_the_app_says
from keel_verifier.outcome_rollups import ROLLUP_OWN_APP_VERSION, _OPEN_OWN_APP
from keel_verifier.verifier import _canonical_json_bytes
from standing_approval_vectors import decision_evidence, sign_payload
from test_decision_record_pack import _mixed_window, _sign_record
from test_outcome_checks import SERVER, _commit
import test_outcome_rollups as whole
from test_outcome_rollups import _signed_text

FINGERPRINT = "sha256:" + "5" * 64
PERMIT = "7b000000-0000-4000-8000-00000000000a"
SETUP = "7b000000-0000-4000-8000-000000000009"
ACTIONS = {
    "refund": ("keel.outcome.payment_refund", "payment.refund", "test",
               {"amount": 20000, "currency": "USD", "payment": _commit("a")}, {"status": "succeeded"}, {"amount": 1}),
    "merge": ("keel.outcome.repository_pull_request_merge", "repository.pull_request.merge", None,
              {"repository": _commit("a"), "pull_request": 42, "commit": "b" * 40, "base_branch": "main"},
              {"status": "merged"}, {"base_branch": "release"}),
}


class Case:
    """One Permit, the app's reports of it and the checks of them."""

    def __init__(self, name, exact_action=False):
        self.name = name
        self.profile_id, self.action, self.environment, self.approved, self.done, self.wrong = ACTIONS[name]
        self.digest, self.profile = known_profiles()[(self.profile_id, 3)]
        self.day = "2026-11-13"
        times = {"issued_at": self.day + "T10:00:00+00:00", "expires_at": self.day + "T11:00:00+00:00"}
        if exact_action:
            data = json.loads((Path(__file__).parent / "fixtures/decision_binding_v9.json").read_text())["decision"]
            self.decision = sign_payload({**data["canonical_payload"], "action_name": self.action, "permit_id": PERMIT, **times,
                                          "request_fingerprint": FINGERPRINT})
            self.decision["resource_attributes_json"] = data["resource_attributes_json"]
        else:
            self.decision = decision_evidence(
                "v6", action_name=self.action, request_fingerprint=FINGERPRINT, reason="policy.rule_allowed",
                permit_id=PERMIT, **times)
        self.payload = self.decision["canonical_payload"]
        self.reports, self.checks, self.end, self.event = [], [], None, None

    def at(self, clock):
        return f"{self.day}T{clock}Z"

    def report(self, clock="10:10:00", result="done", record="b", facts=None, **changes):
        found = {**{rule["fact"]: None for rule in self.profile["facts"]}, **(facts or {})}
        self.reports.append(_sign_record({
            "kind": "keel.outcome_report.v1", "key_id": self.payload["binding_key_id"], "project_id": self.payload["project_id"],
            "permit_id": self.payload["permit_id"], "decision_digest": "sha256:" + self.decision["binding_canonical_hash"],
            "report_sequence": len(self.reports) + 1,
            "previous_report_digest": self.reports[-1]["digest"] if self.reports else None,
            "reported_by": {"key": "client"}, "outcome_profile": {"id": self.profile_id, "version": 3, "digest": self.digest},
            "result": result, "record": _commit(record) if record else None, "done_at": None, "facts": found,
            "request_compared": "keel_kept_request", "received_at": self.at(clock), "sent_by_keel": False, **changes,
        })[0])

    def revoke(self, clock="10:20:00"):
        event = {
            "schema_version": "keel.permit.revoked.v1", "permit_id": self.payload["permit_id"],
            "project_id": self.payload["project_id"], "revoked_at": f"{self.day}T{clock}+00:00",
            "effective_at": f"{self.day}T{clock}+00:00", "reason_code": "permit.revoked.operator_requested",
        }
        self.end = event

    def check(self, clock="10:30:00", *, found=None, asks=True, blocker=None, judged=True, word=True, until=None, **changes):
        """One check. Before a reader is asked, what the app itself said is held against the approval."""

        if asks and word and self.reports:
            self.check(clock, asks=False, until=until)
        hour = clock[:-2]
        limits = {"from": self.payload["issued_at"], "until": until or self.payload["expires_at"]}
        values = {**self.approved, **self.done, "record_time": self.at("10:05:00"), **(found or {})}
        facts = [
            {"fact": rule["fact"], "operator": rule["operator"],
             "approved": limits if rule["operator"] == "within" else self.approved[rule["fact"]] if rule["operator"] != "state"
             else sorted(name for name, state in rule["states"].items() if state["means"] == "done"),
             "found": values.get(rule["fact"]) if asks else None}
            for rule in self.profile["facts"]
        ] + [{"fact": rule["fact"], "operator": "not_compared", "approved": None, "found": None}
             for rule in self.profile["not_compared"]]
        if not asks:
            for name, stated in what_the_app_says(facts, [report["record"]["facts"] for report in self.reports]).items():
                next(fact for fact in facts if fact["fact"] == name)["found"] = stated
        said = _said_together(self.reports)
        record = {
            "kind": "keel.outcome_check.v1", "key_id": self.payload["binding_key_id"], "project_id": self.payload["project_id"],
            "subject": {"type": "customer_action", "id": self.payload["permit_id"], "permit_id": self.payload["permit_id"],
                        "decision_digest": "sha256:" + self.decision["binding_canonical_hash"], "sent_by_keel": False},
            "semantic_id": self.profile["action"], "fact_profile": None,
            "outcome_profile": {"id": self.profile_id, "version": 3, "digest": self.digest},
            "rules_version": "keel.outcome_rules.v3", "started_by": {"by": "admin_request", "schedule_id": None},
            "source": {"class": SOURCE_CLASS, "reader_id": SERVER, "tool": "outcome.read"} if asks
            else {"class": CUSTOMER_REPORTED, "reader_id": None, "tool": None},
            "requested_at": self.at(hour + "00"), "received_at": self.at(hour + "02") if asks else None,
            "recorded_at": self.at(hour + ("03" if asks else "01")), "blocker": blocker,
            "approved_environment": self.profile["environment"]["allowed"][0] if asks else None,
            "lookup": {"kind": self.profile["lookup"]["kind"], "by": self.profile["lookup"]["by"], "id": _commit("b")} if asks else None,
            "read": {"result": "read", "complete": True, "read_at": self.at(hour + "01"), "environment": self.environment,
                     "account": _commit("d")} if asks
            else {"result": "not_attempted", "complete": False, "read_at": None, "environment": None, "account": None},
            "facts": facts if asks or self.reports else [], "already_linked": False, "members": None, "window": None,
            "check_sequence": len(self.checks) + 1,
            "previous_check_digest": self.checks[-1]["digest"] if self.checks else None,
            "does_not_establish": list(self.profile["does_not_establish"]),
            "approval": {"answer": "yes", **limits, "until_how": "ended_sooner" if until else "expires", "approval_event_digest": None, "end_event_digest": None},
            "report": {**said, "names_approved": True} if said else None,
            "request": {"fingerprint": FINGERPRINT, "compared": "keel_kept_request" if said else None}, "link": "free",
        }
        if asks:
            record["reader"] = {
                "setup_id": SETUP, "acting_connection_id": None, "separation_rule": OWN_APP_RULE, "environment": "test",
                "account": {"expected": _commit("d"), "basis": ACCOUNT_BASIS,
                            "result": "same", "found": _commit("d")},
                "acting_host": "not_known", "app_can_influence_it": "not_known",
            }
        record.update(changes)
        if judged:
            record["answer"], record["reasons"], results = judge(record, self.profile if record["outcome_profile"] else None)
            for entry, result in zip(record["facts"], results, strict=True):
                entry["result"] = result
        self.checks.append(_sign_record(record)[0])
        return record

    def entry(self, **changes):
        return {
            "id": self.payload["permit_id"], "kind": "outcome_checks", "subject_type": "customer_action", "decision": self.decision,
            "approval": self.event, "attempt": None, "end_event": self.end, "reports": self.reports,
            "chain_length": len(self.checks), "checks": self.checks, **changes,
        }


@pytest.fixture(params=list(ACTIONS))
def case(request):
    return Case(request.param)


def _verify(entry):
    pack, public = _sign_record(_mixed_window(deepcopy(entry)))
    result = verify_decision_record_pack(pack, public_key=public)
    return result, result.artifact["records"][1]


def test_a_match_needs_a_reader_and_says_what_nobody_knows(case):
    case.report()
    case.check()
    result, entry = _verify(case.entry())
    seen = entry["outcome_check"]
    assert result.ok, seen
    assert (seen["answer_recorded"], seen["sent_by_keel"], seen["source_class"]) == ("matches", False, SOURCE_CLASS)
    assert any("fingerprint the Permit signs" in line for line in seen["only_keels_word"])
    assert entry["grants_authority"] is False


def test_the_apps_word_alone_never_matches(case):
    stated = {**case.approved, **case.done, "record_time": case.at("10:05:00")}
    case.report(facts=stated)
    record = case.check(asks=False)
    assert (record["answer"], record["reasons"]) == ("not_confirmed_yet", ["only_your_app_says_so"])
    result, entry = _verify(case.entry())
    assert result.ok and entry["outcome_check"]["answer_recorded"] == "not_confirmed_yet"
    # Signed by Keel or not, the same record with another answer is refused.
    for answer in ("matches", "does_not_match", "cannot_be_checked"):
        case.checks = []
        case.check(asks=False, judged=False, answer=answer, reasons=[],
                   facts=[{**fact, "result": "same"} for fact in record["facts"]])
        assert not _verify(case.entry())[0].ok


def test_what_the_app_itself_says_differs(case):
    case.report(facts=case.wrong)
    case.check(asks=False)
    case.report("10:31:00", result="failed")
    case.check("10:40:00", asks=False)
    result, entry = _verify(case.entry())
    assert result.ok, entry
    assert [item["answer"] for item in entry["outcome_check"]["history"]] == ["does_not_match"] * 2


def test_what_the_app_states_cannot_be_left_out(case):
    case.report(facts=case.wrong)
    record = case.check(asks=False, facts=[])
    assert record["reasons"] == ["only_your_app_says_so"]
    assert not _verify(case.entry())[0].ok


def test_an_earlier_report_that_differs_still_counts(case):
    case.report(facts=case.wrong)
    case.report("10:12:00", facts=case.approved)
    record = case.check(asks=False)
    assert record["answer"] == "does_not_match"
    assert _verify(case.entry())[0].ok
    # The same signed reports, and a check that only names the last one.
    case.checks = []
    clean = [{**fact, "found": fact["approved"] if fact["fact"] in case.approved else None} for fact in record["facts"]]
    assert case.check(asks=False, facts=clean)["answer"] == "not_confirmed_yet"
    assert not _verify(case.entry())[0].ok


@pytest.mark.parametrize("first", ["wrong", "failed"])
def test_a_readers_match_never_stands_without_what_the_app_said(case, first):
    case.report(**({"facts": case.wrong} if first == "wrong" else {"result": "failed"}))
    case.report("10:12:00")
    assert case.check()["answer"] == "matches"
    result, entry = _verify(case.entry())
    assert result.ok and entry["outcome_check"]["sources_disagree"]
    case.checks = []
    case.check(word=False)
    result, entry = _verify(case.entry())
    assert not result.ok and "what the app itself reported" in entry["outcome_check"]["error"]


def test_an_end_only_keel_knows_can_only_be_sooner(case):
    case.report()
    sooner, later = case.at("10:15:00"), case.at("11:30:00")
    assert case.check(until=sooner)["answer"] == "matches"
    result, entry = _verify(case.entry())
    assert result.ok and any("sooner than the signed decision" in line for line in entry["outcome_check"]["only_keels_word"])
    case.checks = []
    assert case.check(until=sooner, found={"record_time": case.at("10:25:00")})["answer"] == "does_not_match"
    assert _verify(case.entry())[0].ok
    for until in (later, case.payload["expires_at"]):
        case.checks = []
        case.check(until=until)
        assert not _verify(case.entry())[0].ok


def test_an_end_only_keel_knows_never_hides_a_signed_one(case):
    case.report()
    case.revoke("10:10:00")
    case.check(until=case.at("10:15:00"))
    assert not _verify(case.entry())[0].ok


def test_a_record_from_after_keel_was_told_of_it_never_matches(case):
    case.report()
    for clock, answer in (("10:34:00", "matches"), ("10:36:00", "cannot_be_checked"), ("23:00:00", "cannot_be_checked")):
        case.checks = []
        record = case.check(found={"record_time": case.at(clock)})
        assert record["answer"] == answer, clock
        assert _verify(case.entry())[0].ok
    case.checks = []
    case.check(judged=False, answer="matches", reasons=[], facts=[{**fact, "result": "same"} for fact in record["facts"]])
    assert not _verify(case.entry())[0].ok


def test_no_report_is_an_answer(case):
    record = case.check(asks=False)
    assert (record["answer"], record["reasons"]) == ("not_confirmed_yet", ["no_report"])
    result, entry = _verify(case.entry())
    assert result.ok and entry["outcome_check"]["reports"] == 0
    # A report Keel already had cannot be left out of the answer.
    case.report("10:10:00")
    assert not _verify(case.entry())[0].ok


def test_a_report_that_came_during_or_after_the_last_check_is_only_named(case):
    case.report()
    case.check()
    case.report("10:50:00", result="failed")
    result, entry = _verify(case.entry())
    assert result.ok and entry["outcome_check"]["reports_after_the_last_check"] == 1


@pytest.mark.parametrize("change", [
    {"reader": None}, {"rules_version": "keel.outcome_rules.v1"}, {"rules_version": "keel.outcome_rules.v2"},
    {"rules_version": "keel.outcome_rules.v4"}, {"blocker": "something_new"},
])
def test_what_does_not_fit_is_never_passed(case, change):
    case.report()
    case.check(judged=False, answer="matches", reasons=[], **change)
    result, entry = _verify(case.entry())
    assert not result.ok and entry["outcome_check"]["record_intact"] is False


def test_a_reader_is_never_called_separate_from_a_machine_nobody_knows(case):
    case.report()
    case.check(source={"class": "separate_customer_reader", "reader_id": SERVER, "tool": "outcome.read"})
    assert not _verify(case.entry())[0].ok


@pytest.mark.parametrize("field, value", [("acting_host", "separate"), ("app_can_influence_it", "no"),
                                          ("acting_connection_id", SERVER)])
def test_a_record_cannot_claim_to_know_the_machine(case, field, value):
    case.report()
    record = case.check()
    case.checks = []
    case.check(**{"reader": {**record["reader"], field: value}})
    assert not _verify(case.entry())[0].ok


def test_a_dispatch_attempt_and_an_exact_action_are_refused(case):
    case.report()
    case.check()
    assert not _verify(case.entry(attempt={"record": {}, "digest": "x", "signature": "y"}))[0].ok
    other = Case(case.name, exact_action=True)
    other.report()
    other.check()
    assert not _verify(other.entry())[0].ok


@pytest.mark.parametrize("payload, reason", [
    ({"action_name": "something.else"}, "another action"), ({"request_fingerprint": "sha256:" + "6" * 64}, "another Permit"),
    ({"decision": "deny"}, "another approval"),
])
def test_it_belongs_to_the_permit_that_was_signed(case, payload, reason):
    other = Case.__new__(Case)
    other.__dict__.update(deepcopy(case.__dict__))
    other.decision = sign_payload({**case.payload, **payload})
    other.payload = other.decision["canonical_payload"]
    other.report()
    other.check()
    result, entry = _verify(other.entry())
    assert not result.ok and reason in entry["outcome_check"]["error"], entry


def test_the_time_of_the_record_counts(case):
    case.report()
    for clock, answer in (("10:05:00", "matches"), ("09:58:00", "cannot_be_checked"), ("09:50:00", "does_not_match"),
                          ("11:20:00", "does_not_match")):
        case.checks = []
        when = "10:30:00" if clock < "11" else "11:30:00"
        assert case.check(when, found={"record_time": case.at(clock)})["answer"] == answer
        assert _verify(case.entry())[0].ok


def test_an_action_without_rules_can_only_be_uncheckable(case):
    case.report(outcome_profile=None)
    case.check(asks=False, blocker="no_outcome_profile", outcome_profile=None, semantic_id=None, facts=[],
               does_not_establish=list(WITHOUT_PROFILE_OPEN))
    result, entry = _verify(case.entry())
    assert result.ok and entry["outcome_check"]["reasons"] == ["no_outcome_profile"], entry


@pytest.mark.parametrize("break_it", [
    lambda entry: entry["reports"].pop(0),
    lambda entry: entry["reports"].reverse(),
    lambda entry: entry["reports"][0]["record"].update(result="failed"),
    lambda entry: entry["reports"][0].update(signature="A" * 86 + "=="),
    lambda entry: entry.update(reports=None),
    lambda entry: entry["checks"].pop(0),
    lambda entry: entry.update(chain_length=3),
    lambda entry: entry.update(id=SETUP),
    lambda entry: entry.update(end_event={"revocation_event": {}}),
    lambda entry: entry.update(approval={"signed_event": {}}),
    lambda entry: entry.update(subject_type="action"),
    lambda entry: entry.update(decision=None),
])
def test_a_broken_bundle_is_refused(case, break_it):
    case.report()
    case.check()
    case.report("10:35:00")
    case.check("10:40:00")
    entry = deepcopy(case.entry())
    assert _verify(entry)[0].ok
    break_it(entry)
    result, seen = _verify(entry)
    assert not result.ok and seen["outcome_check"]["record_intact"] is False


def _leaves(value, path=()):
    items = list(value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ())
    if not items:
        yield path
    for key, item in items:
        yield from _leaves(item, (*path, key))


def test_nothing_malformed_passes_or_raises(case):
    case.report()
    record = case.check()
    before = case.checks[:-1]
    for path in _leaves({name: value for name, value in record.items() if name != "key_id"}):
        for value in (None, [], {}, "x", -1, True):
            changed = deepcopy(record)
            target = changed
            for key in path[:-1]:
                target = target[key]
            if type(target[path[-1]]) is type(value) and target[path[-1]] == value:
                continue
            target[path[-1]] = value
            case.checks = [*before, _sign_record(changed)[0]]
            assert not _verify(case.entry())[0].ok, (path, value)


def _tree_with(said_at, ran_at="2026-11-13T10:01:00Z"):
    """An agent tree in which one line says that the app itself acted at ``ran_at``."""

    def change(entry, record):
        record["rules_version"] = ROLLUP_OWN_APP_VERSION
        record["child_sources"] = {}
        record["does_not_establish"] = [*record["does_not_establish"], *_OPEN_OWN_APP]
        for grant in (record["members"]["top"], *record["members"]["items"]):
            grant["app_actions"] = 0
        for item in record["members"]["actions"]["items"]:
            item["own_app"] = {**part_of_a_rollup(None), "check": None}
            item["check"].update(source_class=SOURCE_CLASS, disagrees_with=None)
        item["own_app"].update(
            report_count=1, said_done=True, ran_at=ran_at, ran_at_from="app", said_at=said_at,
            check={"digest": "sha256:" + "1" * 64, "answer": "not_confirmed_yet", "check_sequence": 1,
                   "read_at": None, "source_class": CUSTOMER_REPORTED, "disagrees_with": None})

    return whole._changed(whole._tree(), change, rejudge=False)


@pytest.mark.parametrize("said_at", [[], ["zz"], [None], [5], "x", None, [[]], {}, ["2026-11-13T10:02:00Z"]])
def test_times_of_the_app_that_cannot_be_are_refused_in_a_tree(said_at):
    result, seen = whole._verify(_tree_with(said_at))
    assert not result.ok and seen["coverage"] == "invalid"
    assert "states a report this verifier cannot read" in seen["outcome_check"]["error"]


def test_a_tree_with_a_time_of_the_app_is_read_this_far():
    """The same tree with a time that fits passes the check of its shape. Its answer was not worked out again."""

    _, seen = whole._verify(_tree_with(["2026-11-13T10:01:00Z"]))
    assert "does not follow from its own values" in seen["outcome_check"]["error"]


@pytest.mark.parametrize("names, value", [
    (("requested_at",), "0001-01-01T00:00:00Z"), (("received_at", "recorded_at"), "9999-12-31T23:59:59Z"),
    (("requested_at", "received_at", "recorded_at"), "0001-01-01T00:00:00Z"),
    (("requested_at", "received_at", "recorded_at"), "9999-12-31T23:59:59Z"),
])
def test_times_at_the_ends_of_the_calendar_are_refused(case, names, value):
    case.report()
    case.check(**dict.fromkeys(names, value))
    result, entry = _verify(case.entry())
    assert not result.ok and entry["outcome_check"]["record_intact"] is False


def test_a_person_must_have_approved_what_was_held(case):
    held = Case(case.name)
    held.decision = sign_payload({**case.payload, "decision": "challenge"})
    held.payload = held.decision["canonical_payload"]
    held.report()
    held.check()
    assert not _verify(held.entry())[0].ok
    nothing = {"from": None, "until": None, "until_how": None, "approval_event_digest": None, "end_event_digest": None}
    held.checks = []
    facts = [{**fact, "approved": {"from": None, "until": None}} if fact["operator"] == "within" else fact
             for fact in deepcopy(held.check(asks=False)["facts"])]
    held.checks = []
    record = held.check(asks=False, approval={"answer": "open", **nothing}, facts=facts)
    assert (record["answer"], record["reasons"]) == ("does_not_match", ["done_without_approval"])
    assert _verify(held.entry())[0].ok
    event = {"permit_id": held.payload["permit_id"], "project_id": held.payload["project_id"],
             "event_type": "permit.challenge_approved", "from_decision": "challenge", "to_decision": "allow",
             "decision_at": f"{held.day}T10:02:00+00:00"}
    held.event = {"signed_event": {**event, "signature": _signed_text(hashlib.sha256(_canonical_json_bytes(event)).hexdigest())}}
    # The approval was there before the check, so "open" was not true.
    assert not _verify(held.entry())[0].ok


def test_it_is_printed_in_plain_words(case, capsys):
    case.report()
    case.check(asks=False)
    cli._print_human(_verify(case.entry())[0], "pack.json", sys.stdout)
    shown = capsys.readouterr().out
    assert "only what the customer's own app told Keel" in shown and "Keel sent nothing" in shown


def test_the_rules_name_no_action_or_provider():
    text = (Path(__file__).parents[1] / "keel_verifier/outcome_own_app.py").read_text().lower()
    for word in ("refund", "merge", "stripe", "github", "payment", "repository"):
        assert word not in text
