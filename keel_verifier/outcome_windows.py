"""Offline checks of Keel's lists of what happened without a Permit.

The record is ``keel.outcome_check.v1`` with the subject ``system_window``: Keel read an
outside system's list for one time window and matched every entry with the Permits,
refusals and sends it held.

As with checks of one action, two things are reported apart: that the record is intact,
and the answer it recorded. This file recomputes everything the pack lets it recompute:

* the scope and the environment come from a signed Permit, or the record says that an
  admin named the scope, and then nothing signed states either;
* every named Permit, approval, rejection and attempt verifies, holds the facts the
  entry shows, and fits the entry's time;
* no send and no single use is given to two entries;
* the counts and the answer follow from the entries.

Not shown by any of this, and only Keel's signed statement: that the reader's list was
true and whole, that the reader really was separate, and that Keel held no Permit for an
entry it reports as having none. A list, rule or result this version does not know is
unsupported. It is never passed.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from functools import lru_cache
import hashlib
import json
from importlib.resources import files
from typing import Any

import rfc8785

from keel_verifier.outcome_checks import (
    ACCOUNT_BASIS,
    INCOMPLETE_READS,
    READ_TIME_TOLERANCE,
    READER_BLOCKERS,
    RECORD_KIND,
    SEPARATE_READER,
    SEPARATION_RULE,
    Unsupported,
    _FIELDS,
    _UUID,
    _approved,
    _applies,
    _attributes,
    _commitment,
    _found_is_valid,
    _identical,
    _signed_facts,
    known_profiles,
    started_by,
)

SUBJECT_WINDOW = "system_window"
WINDOW_RULES_VERSION = "keel.outcome_window_rules.v1"
#: For a list from a reader an admin set up, with a fixed account.
WINDOW_READER_RULES_VERSION = "keel.outcome_window_rules.v2"
LIST_TOOL = "outcome.list"
SOURCE_CLASSES = (SEPARATE_READER, "connector_relayed_read")

ALL_HAVE_PERMITS = "all_have_permits"
SOME_HAVE_NO_PERMIT = "some_have_no_permit"
NOT_FINISHED = "not_finished"
CANNOT_BE_CHECKED = "cannot_be_checked"
ANSWER_LABELS = {
    ALL_HAVE_PERMITS: "everything listed has a Permit",
    SOME_HAVE_NO_PERMIT: "some have no Permit",
    NOT_FINISHED: "not finished",
    CANNOT_BE_CHECKED: "can't be checked",
}
COVERED = "covered"
DIFFERENT = "covered_but_different"
NOT_SENT = "permit_exists_not_sent_by_keel"
REFUSED = "refused_but_happened"
POSSIBLE = "possible_match"
WAITING = "waiting"
NO_PERMIT = "no_permit_found"
#: Every result with the reasons it may carry.
RESULTS: dict[str, frozenset[str]] = {
    COVERED: frozenset(),
    DIFFERENT: frozenset({"facts_differ"}),
    NOT_SENT: frozenset(),
    REFUSED: frozenset(),
    POSSIBLE: frozenset({
        "several_permits_fit", "outside_approved_time", "send_result_unknown", "send_names_another_record",
        "some_facts_differ", "another_environment", "facts_not_stated", "facts_cannot_be_compared",
        "permit_without_exact_facts", "offline_site_may_have_done_it",
    }),
    WAITING: frozenset({"send_in_progress", "not_settled", "offline_site_not_uploaded"}),
    NO_PERMIT: frozenset({"same_facts_as_a_used_permit", "asked_but_not_approved"}),
}
_NEED_A_REASON = {DIFFERENT, POSSIBLE, WAITING}
FINDINGS = (REFUSED, NO_PERMIT)
BLOCKERS = frozenset({"reader_has_no_secret"})
_READER_BLOCKERS = READER_BLOCKERS | {"reader_set_up_for_live"}
#: Who said which place to list, and what a reader is told about it.
SIGNED_PERMIT, NAMED_BY_ADMIN = "signed_permit", "named_by_admin"
#: A repeat check of a named place: an earlier signed check found it, and the name was not kept.
EARLIER_NAMED_CHECK = "earlier_named_check"
SCOPE_SOURCES = {
    SIGNED_PERMIT: "stated by a signed Permit",
    NAMED_BY_ADMIN: "named by a project admin, not stated by any signed Permit",
    EARLIER_NAMED_CHECK: "found by an earlier signed check, where a project admin named it, not stated by any signed Permit",
}
_SUBJECT_FIELDS = {"type", "id", "system", "scope", "scope_from", "scope_decision_digest", "scope_permit_id", "scope_name"}
_WINDOW_FIELDS = {
    "from", "to", "complete", "settled_until", "history_starts_at", "pages_read", "stopped_by", "limits",
    "permits_compared", "used_outside_window", "earlier_uses_read", "earlier_uses_unclear", "sent_but_not_listed",
    "offline_sites_not_uploaded",
}
_ITEM_FIELDS = {"entry", "happened_at", "account", "found", "result", "reasons", "different", "matched"}
_MATCHED_FIELDS = {"permit_id", "decision_digest", "transition_digest", "attempt_digest", "by"}


@lru_cache(maxsize=1)
def known_lists() -> dict[tuple[str, int], tuple[str, dict[str, Any]]]:
    """``(id, version)`` to ``(digest, list profile)``."""

    text = files("keel_verifier").joinpath("data/outcome_lists.v1.json").read_text(encoding="utf-8")
    return {(item["id"], item["version"]): (_digest(item), item) for item in json.loads(text)["lists"]}


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def _need(condition: Any, problem: str) -> None:
    if not condition:
        raise ValueError(problem)


def _profiles_of(record: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """The list profile this record pins, and the outcome profile that one pins."""

    pinned = record["outcome_profile"]
    known = known_lists().get((pinned.get("id"), pinned.get("version")))
    if known is None:
        raise Unsupported("a list this version does not carry")
    _need(set(pinned) == {"id", "version", "digest"} and pinned["digest"] == known[0], "states another list than the known one")
    reference = known[1]["outcome_profile"]
    outcome = known_profiles().get((reference["id"], reference["version"]))
    if outcome is None or outcome[0] != reference["digest"]:
        raise Unsupported("an outcome profile this version does not carry")
    return known[1], outcome[1]


def _accounts(record: dict[str, Any]) -> set[str]:
    return {item["result"] for item in record["reader"]["accounts"]} if "reader" in record else {"same"}


def _check_reader(record: dict[str, Any]) -> None:
    """The ``reader`` part: who was asked, and the account it read against each fixed one."""

    reader, source, read = record["reader"], record["source"], record["read"]
    if reader["separation_rule"] != SEPARATION_RULE:
        raise Unsupported("a rule for separate readers that this version does not know")
    _need(set(reader) == {"separation_rule", "accounts"} and isinstance(reader["accounts"], list) and reader["accounts"],
          "names no set-up for its reader")
    for item in reader["accounts"]:
        found, same = item["found"], item["result"] == "same"
        _need(
            set(item) == {"setup_id", "acting_connection_id", "environment", "expected", "found", "basis", "result"}
            and _UUID.fullmatch(item["setup_id"]) and item["acting_connection_id"] != source["reader_id"]
            and item["environment"] in ("test", "live") and item["basis"] == ACCOUNT_BASIS and _commitment(item["expected"])
            and item["result"] in ("same", "different", "not_read")
            and (found is None) == (item["result"] == "not_read") == (read["result"] not in ("read", "not_found"))
            and (found is None or (_commitment(found) and (found == item["expected"]) == same))
            # Lists of live accounts are not supported.
            and (record["blocker"] is not None or item["environment"] == "test"),
            "contradicts itself about its reader",
        )
    names = [item["setup_id"] for item in reader["accounts"]]
    _need(len(set(names)) == len(names), "names one set-up twice")


def answer_of(record: dict[str, Any], listed: dict[str, Any], times: Any) -> tuple[str, list[str]]:
    """The answer and every open point, from the record's own values."""

    if record["blocker"] is not None:
        return CANNOT_BE_CHECKED, [record["blocker"]]
    read, window = record["read"], record["window"]
    accounts = _accounts(record)
    if "different" in accounts or (read["result"] == "read" and accounts != {"same"}):
        return CANNOT_BE_CHECKED, ["account_differs"]
    if read["result"] != "read":
        return NOT_FINISHED, [read["result"]]
    if listed["environment"]["provider_states_it"] and read["environment"] != record["approved_environment"]:
        return CANNOT_BE_CHECKED, ["environment_differs"]
    start, end = times(window["from"]), times(window["to"])
    history = window["history_starts_at"] and times(window["history_starts_at"])
    settled = window["settled_until"] and times(window["settled_until"])
    if history and history >= end:
        return CANNOT_BE_CHECKED, ["history_does_not_reach"]
    counts = record["members"]["counts"]
    reasons = [name for name in FINDINGS if counts[name]]
    found = bool(reasons)
    if not window["complete"]:
        reasons.append("list_not_complete")
    if not history:
        reasons.append("history_not_stated")
    elif history > start:
        reasons.append("history_starts_inside_window")
    if not settled or settled < end:
        reasons.append("not_settled")
    if record["source"]["class"] != SEPARATE_READER:
        reasons.append("reader_is_not_separate")
    if record["subject"]["scope_from"] != SIGNED_PERMIT and not record["members"]["items"]:
        # An empty list of a mistyped place looks the same as one of the right place.
        reasons.append("nothing_listed")
    if window["sent_but_not_listed"]:
        reasons.append("sent_actions_not_in_list")
    # A Permit an entry relies on may already have been used for another one.
    if not window["earlier_uses_read"] and counts[COVERED] + counts[NOT_SENT]:
        reasons.append("earlier_uses_not_read")
    if window["earlier_uses_unclear"]:
        reasons.append("earlier_uses_unclear")
    reasons += [name for name in (DIFFERENT, POSSIBLE, WAITING) if counts[name]]
    if found:
        return SOME_HAVE_NO_PERMIT, reasons
    return (NOT_FINISHED if reasons else ALL_HAVE_PERMITS), reasons


def _check_shape(record: dict[str, Any], listed: dict[str, Any], times: Any) -> None:
    """Every part is present, known and consistent with the rest."""

    source, read, window, members = (record[name] for name in ("source", "read", "window", "members"))
    blocked, was_read = record["blocker"] is not None, read["result"] == "read"
    if record["subject"].get("scope_from") not in SCOPE_SOURCES:
        raise Unsupported("a way to choose what to list that this version does not know")
    scope_from, origin = record["subject"]["scope_from"], started_by(record)
    named = listed["named_scope"] if scope_from != SIGNED_PERMIT else None
    earlier = {"scope_check_digest"} if scope_from == EARLIER_NAMED_CHECK else set()
    separate = record["rules_version"] == WINDOW_READER_RULES_VERSION
    _need(set(record) - {"started_by"} == _FIELDS | ({"reader"} if separate else set()) and set(record["subject"]) == _SUBJECT_FIELDS | earlier,
          "has other fields than this record kind")
    _need(not earlier or (named is not None and origin == "schedule"), "takes its scope from an earlier check without a schedule")
    _need(set(source) == {"class", "reader_id", "tool"} and source["tool"] == LIST_TOOL, "names no list reader")
    if source["class"] not in (SEPARATE_READER, None) if separate else source["class"] not in SOURCE_CLASSES:
        raise Unsupported("a kind of reader this version does not know")
    if blocked and record["blocker"] not in BLOCKERS | (_READER_BLOCKERS if separate else frozenset()):
        raise Unsupported("a reason this version does not know")
    if separate:
        _check_reader(record)
        _need((source["class"] is not None or blocked)
              and (record["blocker"] not in _READER_BLOCKERS or source["class"] is None),
              "contradicts itself about its reader")
    _need(
        record["semantic_id"] is None and record["fact_profile"] is None and record["facts"] == []
        and record["already_linked"] is False and record["does_not_establish"]
        == listed["does_not_establish"] + (named["does_not_establish"] if named else [])
        and record["subject"]["system"] == listed["system"]
        and _identical(record["lookup"], {"kind": listed["lookup"]["kind"], "by": (named if scope_from == NAMED_BY_ADMIN else listed["lookup"])["by"],
                                          "id": record["subject"]["scope"]})
        and type(record["check_sequence"]) is int and record["check_sequence"] >= 1
        and (record["previous_check_digest"] is None) == (record["check_sequence"] == 1),
        "contradicts itself",
    )
    _need(set(read) == {"result", "complete", "read_at", "environment", "account"}, "has other read fields")
    _need(read["result"] == "not_attempted" if blocked else was_read or read["result"] in INCOMPLETE_READS,
          "states an unknown read result")
    other_account = was_read and "different" in _accounts(record)
    _need(other_account or (window is None) == (members is None) == (record["received_at"] is None) == blocked
          or not blocked and None not in (window, members, record["received_at"]), "contradicts itself")
    if blocked:
        _need(window is None and members is None and record["received_at"] is None, "contradicts itself")
    if not was_read:
        _need(read["complete"] is False and read["read_at"] is None and read["environment"] is None
              and read["account"] is None, "states a read it did not make")
    if blocked:
        return
    if other_account:
        # Another account's list: nothing of it is kept.
        _need(window is None and members is None and read["complete"] is False and _commitment(read["account"])
              and record["received_at"] is not None, "uses a list of another account")
        return
    start, end = times(window["from"]), times(window["to"])
    _need(set(window) == _WINDOW_FIELDS and start and end and start < end <= times(record["requested_at"])
          and end - start <= timedelta(days=listed["max_window_days"]), "states an impossible window")
    _need(
        type(window["complete"]) is bool and type(window["pages_read"]) is int
        and (window["pages_read"] > 0) == was_read
        and isinstance(window["limits"], list) and all(isinstance(name, str) for name in window["limits"])
        and (window["stopped_by"] is None or isinstance(window["stopped_by"], str))
        and all(type(window[name]) is int and window[name] >= 0
                for name in ("permits_compared", "sent_but_not_listed", "offline_sites_not_uploaded"))
        and isinstance(window["used_outside_window"], dict)
        and all(type(count) is int and count > 0 for count in window["used_outside_window"].values())
        and type(window["earlier_uses_read"]) is bool and isinstance(window["earlier_uses_unclear"], list)
        and window["earlier_uses_unclear"] == sorted(set(window["earlier_uses_unclear"])),
        "states an impossible window",
    )
    # A list that stopped early or names a limit is not complete, whatever else it says.
    _need(not window["complete"] or (was_read and window["stopped_by"] is None and window["limits"] == []),
          "calls a cut-off list complete")
    settled = window["settled_until"]
    if settled is not None:
        latest = times(record["requested_at"]) - timedelta(seconds=listed["late_entry_seconds"])
        _need(times(settled) and times(settled) <= latest, "calls entries settled too early")
    _need(window["history_starts_at"] is None or times(window["history_starts_at"]), "states an unreadable time")
    _need(set(members) == {"complete", "total", "counts", "items"} and members["complete"] is window["complete"],
          "contradicts itself about its entries")
    results = [item["result"] for item in members["items"]]
    if set(results) - set(RESULTS):
        raise Unsupported("a result this version does not know")
    _need(was_read or not results, "has entries without a read")
    _need(type(members["total"]) is int and members["total"] == len(results)
          and _identical(members["counts"], {name: results.count(name) for name in RESULTS}),
          "states other counts than its entries")
    if was_read:
        _need(read["complete"] is window["complete"] and _commitment(read["account"])
              and (read["environment"] in ("test", "live") if listed["environment"]["provider_states_it"]
                   else read["environment"] is None), "states an incomplete read")


def _facts_of(outcome: dict[str, Any], facts: dict[str, Any]) -> dict[str, Any] | None:
    entries = _approved({**outcome, "not_compared": []}, facts)
    return None if entries is None else {e["fact"]: e["approved"] for e in entries if e["operator"] != "state"}


class _Evidence:
    """The signed decisions, answers of people and attempts in the pack, each verified once."""

    def __init__(self, entry, listed, outcome, verify_decision, times):
        from keel_verifier.verifier import verify_dispatch_attempt

        self.listed, self.outcome, self.times = listed, outcome, times
        self.decisions, self.transitions, self.attempts = entry["decisions"], entry["transitions"], entry["attempts"]
        _need(all(isinstance(part, dict) for part in (self.decisions, self.transitions, self.attempts)),
              "comes without its signed decisions")
        keys = {}
        for permit_id, decision in self.decisions.items():
            keys[permit_id] = verify_decision(decision)
            _need(keys[permit_id] and decision["canonical_payload"]["permit_id"] == permit_id,
                  "names a decision that did not verify")
        for permit_id, event in self.transitions.items():
            _need(permit_id in keys and self._answered(event, permit_id, keys[permit_id]),
                  "names an approval or rejection that did not verify")
        for digest, attempt in self.attempts.items():
            decision = self.decisions.get(attempt["record"]["permit_id"])
            event = self.transitions.get(attempt["record"]["permit_id"])
            _need(
                decision is not None and attempt["digest"] == digest
                and verify_dispatch_attempt(
                    attempt, decision=decision, public_key=keys[attempt["record"]["permit_id"]],
                    approval={"signed_event": event} if event else None,
                ).ok,
                "names a dispatch attempt that did not verify",
            )

    def _answered(self, event: dict[str, Any], permit_id: str, key: str) -> bool:
        from keel_verifier.verifier import _canonical_json_bytes, _verify_ed25519

        payload = self.decisions[permit_id]["canonical_payload"]
        unsigned = {name: value for name, value in event.items() if name != "signature"}
        digest = hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest()
        at, issued = self.times(event["decision_at"]), self.times(payload["issued_at"])
        return bool(
            payload["decision"] == "challenge" and event["permit_id"] == permit_id
            and event["project_id"] == payload["project_id"] and event["from_decision"] == "challenge"
            and (event["event_type"], event["to_decision"])
            in (("permit.challenge_approved", "allow"), ("permit.challenge_rejected", "deny"))
            and at and issued and issued <= at
            and _verify_ed25519(key, digest.encode("ascii"), event["signature"])
        )

    def known(self, matched: dict[str, Any]) -> dict[str, Any]:
        """What the signed evidence says about the Permit an entry names."""

        decision = self.decisions.get(matched["permit_id"])
        _need(decision is not None and matched["decision_digest"] == "sha256:" + decision["binding_canonical_hash"],
              "names a decision that is not in the pack")
        event = self.transitions.get(matched["permit_id"])
        _need(matched["transition_digest"] == (_digest(event) if event else None),
              "names another approval or rejection than the pack holds")
        payload, facts = decision["canonical_payload"], _signed_facts(decision)
        tool = (payload.get("exact_action") or {}).get("tool")
        kind = {"allow": "approved", "challenge": "held"}.get(payload["decision"], "refused")
        if event:
            kind = "approved" if event["event_type"] == "permit.challenge_approved" else "refused"
        uses = facts.get(self.listed["uses"])
        applies = {k: v for k, v in self.outcome["applies_when"].items() if k != self.listed["uses"]}
        exact = _facts_of(self.outcome, facts) if _applies({**self.outcome, "applies_when": applies}, facts, tool) else None
        if kind != "approved" and exact is None and tool in self.outcome["tools"]:
            facts = _attributes(decision)
            for name in self.listed["refusal_facts"]:
                facts = facts.get(name) if isinstance(facts, dict) else None
            exact = _facts_of(self.outcome, facts) if isinstance(facts, dict) else None
        _need(exact is not None, "matches a Permit that does not state these facts")
        return {
            "kind": kind, "facts": exact, "uses": uses,
            "environment_fits": facts.get("provider_environment") in self.listed["environment"]["allowed"],
            "start": self.times(event["decision_at"] if event else payload["issued_at"]),
            "end": self.times(payload["expires_at"]) if payload.get("expires_at") else None,
        }


def _check_item(item: dict[str, Any], record: dict[str, Any], evidence: _Evidence) -> None:
    """One entry, against the evidence it names."""

    listed, outcome, times = evidence.listed, evidence.outcome, evidence.times
    window, result, matched = record["window"], item["result"], item["matched"]
    at = times(item["happened_at"])
    rules = {rule["fact"]: rule for rule in outcome["facts"] if rule["operator"] != "state"}
    if set(item["reasons"]) - RESULTS[result]:
        raise Unsupported("a reason this version does not know")
    _need(
        set(item) == _ITEM_FIELDS and _commitment(item["entry"]) and (item["account"] is None or _commitment(item["account"]))
        and set(item["found"]) == set(rules)
        and all(_found_is_valid(rules[name], value) for name, value in item["found"].items())
        and len(item["reasons"]) <= 1 and (bool(item["reasons"]) or result not in _NEED_A_REASON)
        and isinstance(item["different"], list),
        "has an entry this verifier cannot read",
    )
    _need(at and times(window["from"]) <= at < times(window["to"]), "has an entry from outside its window")
    if listed["scope_fact"] is not None:
        _need(_identical(item["found"][listed["scope_fact"]], record["subject"]["scope"]), "has an entry from another place")
    if result in FINDINGS:
        # What is too new, or could still be explained by an offline site, is no finding.
        _need(window["settled_until"] is not None and at < times(window["settled_until"])
              and window["offline_sites_not_uploaded"] == 0 and None not in item["found"].values(),
              "reports an entry too early")
    if matched is None:
        _need(result in (POSSIBLE, WAITING, NO_PERMIT) and item["different"] == []
              and item["reasons"] not in (["same_facts_as_a_used_permit"], ["asked_but_not_approved"]),
              "names no Permit for an entry that needs one")
        return
    _need(set(matched) == _MATCHED_FIELDS, "has an entry this verifier cannot read")
    known = evidence.known(matched)
    different = [name for name in item["found"] if item["found"][name] is not None
                 and not _identical(item["found"][name], known["facts"][name])]
    _need(sorted(item["different"]) == (sorted(different) if result in (DIFFERENT, POSSIBLE) else []) or
          (result == POSSIBLE and item["different"] == []), "states other differences than its facts show")
    same = not different and None not in item["found"].values() and known["environment_fits"]
    slack = timedelta(seconds=listed["clock_tolerance_seconds"])
    if result in (COVERED, DIFFERENT):
        attempt = evidence.attempts.get(matched["attempt_digest"])
        _need(attempt is not None and attempt["record"]["permit_id"] == matched["permit_id"]
              and known["kind"] == "approved" and matched["by"] in ("reference", "facts"),
              "says Keel sent an entry without a signed attempt")
        sent = times(attempt["record"]["signed_at"])
        _need(sent - slack <= at <= sent + timedelta(seconds=listed["done_within_seconds"]) + slack,
              "matches an entry with a send from another time")
        _need(same if result == COVERED else different and known["environment_fits"]
              and listed["scope_fact"] not in different and matched["by"] == "reference",
              "matches an entry with a Permit for something else")
        return
    _need(matched["attempt_digest"] is None, "names a send it does not explain")
    if result == NOT_SENT:
        _need(known["kind"] == "approved" and same and known["start"] - slack <= at
              and (known["end"] is None or at <= known["end"] + slack),
              "matches an entry with a Permit that does not cover it")
    elif result == REFUSED:
        _need(known["kind"] == "refused" and same and known["start"] <= at, "names a refusal of something else")
    elif item["reasons"] == ["asked_but_not_approved"]:
        _need(known["kind"] == "held" and same and known["start"] <= at, "names a request for something else")
    elif item["reasons"] == ["same_facts_as_a_used_permit"]:
        _need(known["kind"] == "approved" and same, "names a used Permit for something else")


def _check_uses(record: dict[str, Any], evidence: _Evidence) -> None:
    """No send and no use counts for two entries, and "already used" is true."""

    items, outside = record["members"]["items"], record["window"]["used_outside_window"]
    digests = [item["entry"]["digest"] for item in items]
    _need(len(set(digests)) == len(digests), "lists one entry twice")
    sends = [item["matched"]["attempt_digest"] for item in items if item["result"] in (COVERED, DIFFERENT)]
    _need(len(set(sends)) == len(sends), "gives one send to two entries")
    taken: Counter = Counter(item["matched"]["permit_id"] for item in items if item["result"] in (COVERED, NOT_SENT))
    _need(set(record["window"]["earlier_uses_unclear"]) <= set(taken), "doubts a Permit that no entry relies on")
    for item in items:
        if item["result"] not in (COVERED, NOT_SENT) and item["reasons"] != ["same_facts_as_a_used_permit"]:
            continue
        permit_id = item["matched"]["permit_id"]
        uses, used = evidence.known(item["matched"])["uses"], taken[permit_id] + outside.get(permit_id, 0)
        _need(type(uses) is int and uses >= 1, "matches a Permit that does not say how often it may be used")
        if item["result"] in (COVERED, NOT_SENT):
            _need(used <= uses, "gives one Permit to more entries than it allows")
        else:
            _need(used >= uses, "calls a Permit used that was not")


def _earlier_check(entry: dict[str, Any], signed: Any, key_for: Any, times: Any) -> dict[str, Any] | None:
    """The signed check that a repeat check took its place from, if the pack holds one."""

    envelope = entry.get("scope_check")
    if envelope is None:
        return None
    first = envelope["record"]
    _need(signed(envelope, key_for(first["key_id"], first["recorded_at"])), "names an earlier check that did not verify")
    if first["kind"] != RECORD_KIND or first["rules_version"] not in (WINDOW_RULES_VERSION, WINDOW_READER_RULES_VERSION):
        raise Unsupported("an earlier check of a kind this version cannot judge")
    _need(first["subject"]["type"] == SUBJECT_WINDOW, "names an earlier check of something else")
    listed, outcome = _profiles_of(first)
    _check_shape(first, listed, times)
    _check_scope(first, listed, outcome, None, None)
    return envelope


def _check_scope(
    record: dict[str, Any], listed: dict[str, Any], outcome: dict[str, Any], evidence: _Evidence | None,
    earlier: dict[str, Any] | None,
) -> None:
    """Where the scope and the environment come from, and that the record does not say more than that."""

    subject, fact = record["subject"], listed["scope_fact"]
    if subject["scope_from"] == NAMED_BY_ADMIN:
        rule = listed["named_scope"]
        _need(
            rule is not None and subject["scope_decision_digest"] is None and subject["scope_permit_id"] is None
            and _commitment(subject["scope_name"]) and record["blocker"] is None
            and record["approved_environment"] in rule["environment"].values(),
            "says an admin named its scope and contradicts that",
        )
        # The reader says which place a name is. Without an answer there is no scope.
        _need(_commitment(subject["scope"]) if record["read"]["result"] == "read" and record["members"] is not None
              else subject["scope"] is None,
              "states a scope that no reader gave")
        return
    _need(evidence is not None, "names an earlier check that no admin named a place for")
    if subject["scope_from"] == EARLIER_NAMED_CHECK:
        _need(earlier is not None and earlier["digest"] == subject["scope_check_digest"],
              "names an earlier check that is not in the pack")
        first = earlier["record"]
        _need(
            first["project_id"] == record["project_id"] and first["subject"]["scope_from"] == NAMED_BY_ADMIN
            and first["subject"]["scope"] is not None and _identical(first["subject"]["scope"], subject["scope"])
            and first["outcome_profile"]["id"] == listed["id"]
            and first["source"]["reader_id"] == record["source"]["reader_id"]
            and first["approved_environment"] == record["approved_environment"]
            and evidence.times(first["recorded_at"]) <= evidence.times(record["requested_at"])
            and subject["scope_name"] is None and subject["scope_decision_digest"] is None
            and subject["scope_permit_id"] is None and record["blocker"] is None,
            "states another scope or environment than the earlier check found",
        )
        return
    named = evidence.decisions.get(subject["scope_permit_id"])
    _need(named is not None and subject["scope_name"] is None
          and subject["scope_decision_digest"] == "sha256:" + named["binding_canonical_hash"],
          "names no signed Permit for its scope")
    facts = _signed_facts(named)
    exact = _facts_of(outcome, facts)
    _need(
        exact is not None and facts.get("fact_profile_id") in outcome["fact_profiles"]
        and (named["canonical_payload"].get("exact_action") or {}).get("tool") in outcome["tools"]
        and record["approved_environment"] == facts.get("provider_environment")
        and record["approved_environment"] in listed["environment"]["allowed"]
        and _identical(subject["scope"], exact[fact] if fact is not None else None),
        "states another scope or environment than its Permit does",
    )


def verify_window_check(
    entry: dict[str, Any], *, project_id: str, key_for: Any, verify_decision: Any, signed: Any, times: Any,
) -> tuple[str, dict[str, Any]]:
    """Check one ``system_window`` pack entry.

    Returns ``("signed" | "unsupported" | "invalid", summary)``.
    """

    summary: dict[str, Any] = {"record_intact": False, "answer_recorded": None, "checks": 0, "subject": SUBJECT_WINDOW}

    def failed(reason: str, coverage: str = "invalid") -> tuple[str, dict[str, Any]]:
        return coverage, {**summary, "error": reason}

    checks, length = entry.get("checks"), entry.get("chain_length")
    if not isinstance(checks, list) or len(checks) != 1:
        return failed("The entry does not hold exactly one check.")
    envelope = checks[0]
    record = envelope.get("record") if isinstance(envelope, dict) else None
    if not isinstance(record, dict) or not signed(envelope, key_for(record.get("key_id"), record.get("recorded_at"))):
        return failed("The check has no valid Keel signature.")
    subject = record.get("subject")
    if (
        record.get("kind") != RECORD_KIND or record.get("rules_version") not in (WINDOW_RULES_VERSION, WINDOW_READER_RULES_VERSION)
        or not isinstance(subject, dict) or subject.get("type") != SUBJECT_WINDOW
    ):
        return failed("The check is of a kind this version cannot judge.", "unsupported")
    try:
        listed, outcome = _profiles_of(record)
        moments = [times(record[name]) for name in ("requested_at", "received_at", "recorded_at") if record[name] is not None]
        _need(None not in moments and len(moments) >= 2 and moments == sorted(moments), "has impossible times")
        _check_shape(record, listed, times)
        _need(type(length) is int and length >= record["check_sequence"], "has a place its chain does not have")
        _need(record["project_id"] == project_id and subject["id"] == entry.get("id"), "belongs to another project or list")
        evidence = _Evidence(entry, listed, outcome, verify_decision, times)
        _check_scope(record, listed, outcome, evidence, _earlier_check(entry, signed, key_for, times))
        _need(subject["id"] == _digest({"list": listed["id"], "reader_id": record["source"]["reader_id"],
                                        "scope": subject["scope"]}), "has another subject than its list, reader and scope")
        if record["read"]["result"] == "read":
            read_at = times(record["read"]["read_at"])
            _need(read_at and moments[0] - READ_TIME_TOLERANCE <= read_at <= moments[1] + READ_TIME_TOLERANCE,
                  "does not say when the list was read, or states an old read")
        for item in (record["members"] or {"items": []})["items"]:
            _check_item(item, record, evidence)
        if record["members"]:
            _check_uses(record, evidence)
        _need((record["answer"], record["reasons"]) == answer_of(record, listed, times),
              "has an answer that does not follow from its own entries")
    except Unsupported as exc:
        return failed(f"The check uses {exc}.", "unsupported")
    except ValueError as exc:
        return failed(f"The check {exc}." if exc.args else "The check is not one this verifier can read.")
    except (ArithmeticError, AttributeError, KeyError, TypeError):
        return failed("The check is not one this verifier can read.")
    by_name = subject["scope_from"] != SIGNED_PERMIT
    window, separate = record["window"], record["source"]["class"] == SEPARATE_READER
    summary.update(
        record_intact=True, checks=1, answer_recorded=record["answer"], answer_label=ANSWER_LABELS[record["answer"]],
        reasons=record["reasons"], system=listed["system"], list=dict(record["outcome_profile"]),
        window={name: window[name] for name in ("from", "to", "complete", "settled_until")} if window else None,
        counts=dict(record["members"]["counts"]) if record["members"] else None,
        started_by=started_by(record) or "not_stated",
        scope_from=subject["scope_from"], scope_source=SCOPE_SOURCES[subject["scope_from"]],
        read_through="a reader Keel registered as separate" if separate else "a connection that is not separate",
        account_fixed="reader" in record,
        read_at=record["read"]["read_at"], recorded_at=record["recorded_at"],
        place={"check": record["check_sequence"], "of": length},
        does_not_establish=list(record["does_not_establish"]),
        only_keels_word=[
            "that the reader's list was true and whole", "that the reader was separate from what it lists",
            "that Keel held no Permit for an entry reported as having none",
            "how often a Permit was used outside this window, and whether every earlier use was found",
            *(["that the connections that acted use the account the admin fixed"] if "reader" in record else
              ["which account the reader read"]),
            *(["that the reader listed the place the admin named", "that this place is a test one"] if by_name else []),
        ],
    )
    return "signed", summary
