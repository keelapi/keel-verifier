"""Offline checks of Keel's roll-ups: a whole job, or an agent and everything it delegated.

The record is ``keel.outcome_check.v1`` with the subject ``job`` or ``agent_tree``. Keel put
together its own signed decisions, sends, grants and earlier checks, and signed one answer.

As with every outcome check, two things are reported apart: that the record is intact, and
the answer it recorded. This file does two jobs of its own:

* it works out every result, count, fact, reason and the answer again from the record's
  plain values, with rules written here and not taken from Keel;
* it holds each named child against the signed records in the pack: the decision, a
  person's approval, the send, the child's own check, the limits of the job, the grants.

A child that is swapped, altered, listed twice, from another project or not named by the
record makes the check invalid. A signed record that the pack does not hold makes it *not
passed*: the summary says which kind is missing and how many.

What stays Keel's word is listed in ``only_keels_word`` and never called verified.
"""

from __future__ import annotations

from datetime import timedelta
import hashlib
import re
from typing import Any

import rfc8785

from keel_verifier.outcome_checks import (
    ANSWER_LABELS,
    ANSWERS,
    CANNOT_BE_CHECKED,
    DOES_NOT_MATCH,
    MATCHES,
    NOT_CONFIRMED_YET,
    RECORD_KIND,
    Unsupported,
    _FIELDS,
    _Refused,
    _attributes,
    _identical,
    _one_check,
    started_by,
)

JOB, AGENT_TREE = "job", "agent_tree"
SUBJECTS = (JOB, AGENT_TREE)
ROLLUP_RULES_VERSION = "keel.outcome_rollup_rules.v1"
CLOCK_TOLERANCE = timedelta(seconds=5)
TREE_COVERS = "Covers agents started through Keel. An agent started another way is not in this list."

_ALWAYS_OPEN = [
    "whether anything happened that Keel did not send",
    "whether the outside records changed after the checks named here",
]
_OPEN = {
    JOB: [*_ALWAYS_OPEN, "whether the job had the result you wanted"],
    AGENT_TREE: [
        *_ALWAYS_OPEN,
        "what an agent did that was started without Keel",
        "whether access an agent made for itself outside Keel has ended",
        "why Keel sent something after an end, if it did",
        "anything about a time when the person or system that gave the first grant was suspended",
    ],
}
_LIMITS_NOTE = "whether these limits were kept, which Keel applied when it gave each Permit: "

#: Every reason, in the order the record lists them, with the answer its group leads to.
_ORDER: tuple[tuple[str, tuple[str, ...]], ...] = (
    (DOES_NOT_MATCH, (
        "active_after_parent_ended", "active_after_own_end", "delegated_after_parent_ended", "sent_before_start",
        "outside_scope", "over_shared_limit", "over_job_limit", "sent_without_approval", "action_does_not_match",
    )),
    (CANNOT_BE_CHECKED, ("list_cut_off", "children_missing")),
    (NOT_CONFIRMED_YET, (
        "job_not_closed", "reservation_open", "tree_still_running", "credential_still_active", "send_in_progress",
        "waiting_for_a_person", "may_still_be_sent", "send_result_unknown", "action_not_confirmed_yet",
        "action_never_checked",
    )),
    (CANNOT_BE_CHECKED, (
        "decision_not_verified", "approval_not_verified", "grant_not_verified", "grant_not_recorded",
        "holder_is_not_an_agent", "scope_not_known", "send_time_not_known", "sent_close_to_end",
        "delegated_close_to_end", "use_not_recorded", "no_signed_attempt", "send_was_settled", "send_failed",
        "action_cannot_be_checked", "nothing_was_sent",
    )),
)
REASONS = tuple(code for _, codes in _ORDER for code in codes)
_WRONG, _UNCLEAR = set(_ORDER[0][1]), set(_ORDER[3][1])

RESULTS = (MATCHES, DOES_NOT_MATCH, NOT_CONFIRMED_YET, CANNOT_BE_CHECKED, "never_checked", "failed", "waiting", "denied", "unused")
GRANT_RESULTS = ("inside", "not_inside", "unclear", "running")
_STATES = ("open", "not_sent", "in_progress", "done", "failed", "unknown", "settled")
_NOT_SENT = ("open", "not_sent")

_SUBJECT_FIELDS = {
    JOB: {"type", "id", "permit_id", "decision_digest", "work_authority_digests"},
    AGENT_TREE: {"type", "id", "grant_digest", "agent_id"},
}
_ITEM = {
    "permit_id", "answered_permit_id", "decision_digest", "decision", "approved", "approval_digest", "request_id",
    "execution_id", "attempt_digest", "sent_at", "state", "check", "check_problem", "result", "reason",
}
_ITEM_FIELDS = {JOB: _ITEM | {"authority_id"}, AGENT_TREE: _ITEM | {"agent_id", "grant_digest", "scope", "timing"}}
_CHECK_FIELDS = {"digest", "answer", "check_sequence", "read_at"}
_LINK_FIELDS = {
    "grant_digest", "parent_digest", "agent_id", "depth", "verified", "recorded_at", "starts_at", "expires_at",
    "revoked_at", "key_ended_at",
}
_GRANT_FIELDS = _LINK_FIELDS | {
    "limits", "used", "credentials_active", "other_grants", "other_live_grant", "ended_at", "ended_how", "ended_by",
    "sends", "last_sent_at", "used_with_below", "reasons", "result",
}
_JOB_FIELDS = {"ended_how", "expires_at", "ended_at", "close_event_digest", "value_pool", "authorities"}
_LANE_FIELDS = {
    "authority_id", "digest", "max_uses", "reserved_uses", "consumed_uses", "released_uses", "value_max_minor",
    "reserved_value_minor", "consumed_value_minor", "currency",
}
_SHA = re.compile(r"sha256:[0-9a-f]{64}")
_HEX = re.compile(r"[0-9a-f]{64}")


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def _need(condition: Any, problem: str) -> None:
    if not condition:
        raise ValueError(problem)


def _whole(value: Any) -> bool:
    return type(value) is int and value >= 0


# ── The answer, worked out again ────────────────────────────────────────────


def _sent(item: dict[str, Any]) -> bool:
    return item["state"] not in _NOT_SENT


def _result_of(item: dict[str, Any]) -> tuple[str, str | None]:
    if item["decision_digest"] is None:
        return CANNOT_BE_CHECKED, "decision_not_verified"
    if item["approved"] == "not_proven":
        return CANNOT_BE_CHECKED, "approval_not_verified"
    approved, state = item["approved"] == "yes", item["state"]
    if state == "open":
        return "waiting", "may_still_be_sent" if approved else "waiting_for_a_person"
    if state == "not_sent":
        return ("unused" if approved else "denied"), None
    if not approved:
        return DOES_NOT_MATCH, "sent_without_approval"
    if state != "done":
        return {
            "failed": ("failed", "send_failed"),
            "in_progress": (NOT_CONFIRMED_YET, "send_in_progress"),
            "unknown": (NOT_CONFIRMED_YET, "send_result_unknown"),
            "settled": (CANNOT_BE_CHECKED, "send_was_settled"),
        }[state]
    if item["attempt_digest"] is None:
        return CANNOT_BE_CHECKED, "no_signed_attempt"
    if item["check"] is None:
        return "never_checked", "action_never_checked"
    answer = item["check"]["answer"]
    return answer, None if answer == MATCHES else "action_" + answer


def _fact(fact: str, limit: int, found: int, unit: str, *, about: str | None = None, doubt: str | None = None) -> dict[str, Any]:
    return {"fact": fact, "operator": "at_most", "about": about, "approved": limit, "found": found, "unit": unit,
            "result": "different" if found > limit else doubt or "same"}


def _doubted(facts: list[dict[str, Any]], result: str) -> None:
    for fact in facts:
        if fact["result"] == "same":
            fact["result"] = result


def _judge_job(members: dict[str, Any], times: Any) -> tuple[set[str], list[dict[str, Any]]]:
    job, items, reasons, facts, spent = members["job"], members["items"], set(), [], 0
    if job["ended_how"] is None:
        reasons.add("job_not_closed")
    lanes = {lane["authority_id"]: lane for lane in job["authorities"]}
    for name, lane in lanes.items():
        inside = [item for item in items if item["authority_id"] == name]
        admitted = len({item["permit_id"] for item in inside if item["approved"] == "yes"})
        went_out = len({item["permit_id"] for item in inside if _sent(item)})
        if lane["reserved_uses"] > 0 or lane["reserved_value_minor"] > 0:
            reasons.add("reservation_open")
        taken = lane["reserved_uses"] + lane["consumed_uses"]
        if taken + lane["released_uses"] > admitted:
            reasons.add("children_missing")
        if went_out > taken + lane["released_uses"]:
            reasons.add("use_not_recorded")
        facts.append(_fact("uses", lane["max_uses"], taken, "uses", about=name))
        value = lane["reserved_value_minor"] + lane["consumed_value_minor"]
        spent += value
        if lane["value_max_minor"] is not None:
            facts.append(_fact("value", lane["value_max_minor"], value, lane["currency"], about=name))
    if any(item["authority_id"] not in lanes and (_sent(item) or item["approved"] == "yes") for item in items):
        reasons.add("use_not_recorded")
    ends = [times(job[name]) for name in ("ended_at", "expires_at") if job[name] is not None]
    late, near, unknown = 0, 0, 0
    if ends:
        end = min(ends)
        for item in filter(_sent, items):
            at = times(item["sent_at"]) if item["sent_at"] is not None else None
            if at is None:
                unknown += 1
            elif at > end + CLOCK_TOLERANCE:
                late += 1
            elif at > end:
                near += 1
    reasons |= {code for count, code in (
        (late, "active_after_parent_ended"), (near, "sent_close_to_end"), (unknown, "send_time_not_known")) if count}
    pool = job["value_pool"]
    total = [_fact("job_value", pool["value_max_minor"], spent, pool["currency"])] if pool is not None else []
    if any(fact["result"] == "different" for fact in facts + total):
        reasons.add("over_job_limit")
    facts += [_fact("stopped_on_time", 0, late, "sends", doubt="not_checked" if near or unknown else None), *total]
    if reasons & {"reservation_open", "job_not_closed"}:
        _doubted(facts, "not_final")
    elif reasons & {"children_missing", "use_not_recorded"} or not members["complete"]:
        _doubted(facts, "not_checked")
    return reasons, facts


class _Tree:
    """The grants of one tree with the links above it, and when each stopped allowing anything."""

    def __init__(self, members: dict[str, Any], times: Any) -> None:
        self.times = times
        self.grants = [members["top"], *members["items"]]
        self.links = {link["grant_digest"]: link for link in (*members["above"], *self.grants)}

    def path(self, digest: str) -> tuple[list[dict[str, Any]], bool]:
        """From the first grant down to this one, and whether no link is missing."""

        found: list[dict[str, Any]] = []
        while digest is not None:
            link = self.links.get(digest)
            if link is None or link in found:
                return found[::-1], False
            found.append(link)
            digest = link["parent_digest"]
        return found[::-1], True

    def end(self, digest: str) -> tuple[Any, str, str] | None:
        path, whole = self.path(digest)
        first = None
        for link in path if whole else ():
            for name, how in (("expires_at", "expired"), ("revoked_at", "revoked"), ("key_ended_at", "signing_key_ended")):
                if link[name] is not None and (first is None or self.times(link[name]) < first[0]):
                    first = (self.times(link[name]), how, link["grant_digest"])
        return first


def _when(item: dict[str, Any], start: Any, end: Any, times: Any) -> str:
    if item["sent_at"] is None:
        return "not_known"
    at = times(item["sent_at"])
    if at >= end - CLOCK_TOLERANCE:
        return "after_end" if at > end + CLOCK_TOLERANCE else "close_to_end"
    return "before_start" if at < start - CLOCK_TOLERANCE else "in_time"


def _judge_tree(members: dict[str, Any], as_of: Any, times: Any) -> tuple[set[str], list[dict[str, Any]]]:
    tree, items = _Tree(members, times), members["actions"]["items"]
    ends = {grant["grant_digest"]: tree.end(grant["grant_digest"]) for grant in tree.grants}
    why: dict[str, set[str]] = {digest: set() for digest in ends}
    sent: dict[str, list[dict[str, Any]]] = {digest: [] for digest in ends}
    unplaced = False

    def past(digest: str) -> str:
        return "active_after_own_end" if ends[digest][2] == digest else "active_after_parent_ended"

    for item in items:
        item["timing"] = None
        if not _sent(item):
            continue
        digest = item["grant_digest"]
        if digest is not None:
            sent[digest].append(item)
            if item["scope"] != "inside":
                why[digest].add("outside_scope" if item["scope"] == "not_inside" else "scope_not_known")
            if ends[digest] is not None:
                item["timing"] = _when(item, times(tree.links[digest]["starts_at"]), ends[digest][0], times)
                if item["timing"] != "in_time":
                    why[digest].add({
                        "after_end": past(digest), "close_to_end": "sent_close_to_end",
                        "before_start": "sent_before_start", "not_known": "send_time_not_known",
                    }[item["timing"]])
            continue
        # No grant is named. Only an agent whose every grant is in this tree and over is certain.
        held = [grant for grant in tree.grants if grant["agent_id"] == item["agent_id"]]
        if held and all(ends[grant["grant_digest"]] and not grant["other_grants"] for grant in held):
            last = max(held, key=lambda grant: ends[grant["grant_digest"]][0])
            item["timing"] = _when(item, times(last["starts_at"]), ends[last["grant_digest"]][0], times)
            if item["timing"] == "after_end":
                why[last["grant_digest"]].add(past(last["grant_digest"]))
                continue
        unplaced = True

    def with_below(grant: dict[str, Any]) -> dict[str, Any]:
        own = grant["used"]
        parts = [below[child["grant_digest"]] for child in tree.grants if child["parent_digest"] == grant["grant_digest"]]
        return {
            "usd_micros": (own["usd_micros"] if own else 0) + sum(part["usd_micros"] for part in parts),
            "calls": (own["calls"] if own else 0) + sum(part["calls"] for part in parts),
            "complete": (own is not None or (grant["limits"] is None and not sent[grant["grant_digest"]]))
            and all(part["complete"] for part in parts),
        }

    below: dict[str, dict[str, Any]] = {}
    for grant in sorted(tree.grants, key=lambda grant: grant["depth"], reverse=True):
        below[grant["grant_digest"]] = with_below(grant)

    for grant in tree.grants:
        digest = grant["grant_digest"]
        reasons, end, used, limits = why[digest], ends[digest], below[digest], grant["limits"]
        if end is None or not grant["verified"]:
            reasons.add("grant_not_verified")
        if grant["agent_id"] is None:
            reasons.add("holder_is_not_an_agent")
        above = tree.end(grant["parent_digest"]) if grant["parent_digest"] in tree.links else None
        if above is not None:
            made = times(grant["recorded_at"])
            if made > above[0] + CLOCK_TOLERANCE:
                reasons.add("delegated_after_parent_ended")
            elif made >= above[0] - CLOCK_TOLERANCE:
                reasons.add("delegated_close_to_end")
        if limits is not None:
            if used["usd_micros"] > limits["usd_micros"] or (limits["calls"] is not None and used["calls"] > limits["calls"]):
                reasons.add("over_shared_limit")
            elif not used["complete"]:
                reasons.add("use_not_recorded")
        if end is not None and end[0] > as_of:
            reasons.add("tree_still_running")
        elif grant["credentials_active"] and not grant["other_live_grant"]:
            reasons.add("credential_still_active")
        out = [item for item in sent[digest] if item["sent_at"] is not None]
        grant.update(
            ended_at=end[0].isoformat().replace("+00:00", "Z") if end else None,
            ended_how=end[1] if end else None, ended_by=end[2] if end else None,
            sends=len(sent[digest]),
            last_sent_at=max(out, key=lambda item: times(item["sent_at"]))["sent_at"] if out else None,
            used_with_below=used,
            reasons=[code for code in REASONS if code in reasons],
            result="not_inside" if reasons & _WRONG else "unclear" if reasons & _UNCLEAR else "running" if reasons else "inside",
        )
    members["total"] = len(members["items"])
    members["counts"] = {name: sum(grant["result"] == name for grant in members["items"]) for name in GRANT_RESULTS}

    def grants_with(*codes: str) -> int:
        return sum(bool(reasons & set(codes)) for reasons in why.values())

    def none_may(fact: str, wrong: tuple[str, ...], doubt: tuple[str, ...]) -> dict[str, Any]:
        unsure = grants_with(*doubt, "grant_not_verified", "holder_is_not_an_agent") or unplaced
        return _fact(fact, 0, grants_with(*wrong), "grants", doubt="not_checked" if unsure else None)

    facts = [
        none_may("within_scope", ("outside_scope",), ("scope_not_known",)),
        none_may("stopped_on_time",
                 ("active_after_parent_ended", "active_after_own_end", "delegated_after_parent_ended", "sent_before_start"),
                 ("sent_close_to_end", "delegated_close_to_end", "send_time_not_known")),
        none_may("within_own_limits", ("over_shared_limit",), ("use_not_recorded",)),
    ]
    top = members["top"]
    if top["limits"] is not None:
        used, doubt = top["used_with_below"], None if top["used_with_below"]["complete"] else "not_checked"
        facts.append(_fact("shared_spend", top["limits"]["usd_micros"], used["usd_micros"], "usd_micros", doubt=doubt))
        if top["limits"]["calls"] is not None:
            facts.append(_fact("shared_calls", top["limits"]["calls"], used["calls"], "calls", doubt=doubt))
    working = grants_with("credential_still_active")
    facts.append({**_fact("credentials_ended", 0, 0, "grants"), "found": working,
                  "result": "not_final" if working or grants_with("tree_still_running") else "same"})
    if not (members["complete"] and members["actions"]["complete"]):
        _doubted(facts, "not_checked")
    return set().union(*why.values()) | ({"grant_not_recorded"} if unplaced else set()), facts


def judge(record: dict[str, Any], times: Any) -> None:
    """Write every result, count, fact, reason and the answer into ``record``, from its other values."""

    members = record["members"]
    actions = members if record["subject"]["type"] == JOB else members["actions"]
    for item in actions["items"]:
        item["result"], item["reason"] = _result_of(item)
    actions["total"] = len(actions["items"])
    actions["counts"] = {name: sum(item["result"] == name for item in actions["items"]) for name in RESULTS}
    if actions is members:
        reasons, record["facts"] = _judge_job(members, times)
    else:
        reasons, record["facts"] = _judge_tree(members, times(record["read"]["read_at"]), times)
    reasons |= {item["reason"] for item in actions["items"]} - {None}
    whole = members["complete"] and actions["complete"]
    if not whole:
        reasons.add("list_cut_off")
    if not any(map(_sent, actions["items"])):
        reasons.add("nothing_was_sent")
    record["read"]["complete"] = whole and "children_missing" not in reasons
    record["reasons"] = [code for code in REASONS if code in reasons]
    record["answer"] = next((answer for answer, codes in _ORDER if reasons & set(codes)), MATCHES)


# ── The shape of a record ───────────────────────────────────────────────────


def _check_shape(record: dict[str, Any], times: Any) -> None:
    kind, members, read = record["subject"]["type"], record["members"], record["read"]
    started_by(record)
    extra = {"covers"} if kind == AGENT_TREE else set()
    _need(set(record) - {"started_by"} == _FIELDS | extra and set(record["subject"]) == _SUBJECT_FIELDS[kind],
          "has other fields than this record kind")
    if kind == AGENT_TREE:
        _need(record["covers"] == TREE_COVERS, "does not say which agents it covers")
    _need(
        _identical(record["source"], {"class": "keel_records", "reader_id": None, "tool": None})
        and all(record[name] is None for name in (
            "semantic_id", "fact_profile", "outcome_profile", "blocker", "approved_environment", "lookup", "window"))
        and record["already_linked"] is False
        and set(read) == {"result", "complete", "read_at", "environment", "account"} and read["result"] == "read"
        and read["environment"] is None and read["account"] is None and read["read_at"] == record["received_at"]
        and type(record["check_sequence"]) is int and record["check_sequence"] >= 1
        and (record["previous_check_digest"] is None) == (record["check_sequence"] == 1),
        "contradicts itself",
    )
    moments = [times(record[name]) for name in ("requested_at", "received_at", "recorded_at")]
    _need(None not in moments and moments == sorted(moments), "has impossible times")
    limits = members["limits_not_rechecked"] if kind == AGENT_TREE else []
    _need(isinstance(limits, list) and limits == sorted(set(limits))
          and record["does_not_establish"] == _OPEN[kind] + ([_LIMITS_NOTE + ", ".join(limits)] if limits else []),
          "leaves out what it does not show")
    if kind == JOB:
        _need(set(members) == {"job", "complete", "items", "total", "counts"}, "has other fields than this record kind")
        _check_job_values(members["job"], times)
        actions = members
    else:
        _need(set(members) == {"complete", "above", "top", "items", "actions", "actions_under_other_grants",
                               "limits_not_rechecked", "counts", "total"}
              and set(members["actions"]) == {"complete", "items", "total", "counts"}
              and _whole(members["actions_under_other_grants"]), "has other fields than this record kind")
        _check_grant_values(record, times)
        actions = members["actions"]
    _need(type(members["complete"]) is bool and type(actions["complete"]) is bool, "contradicts itself")
    for item in actions["items"]:
        _check_item_values(item, kind, moments[1], times)
    items = actions["items"]
    for name in ("request_id", "attempt_digest"):
        listed = [item[name] for item in items if item[name] is not None]
        _need(len(set(listed)) == len(listed), "lists one send twice")
    unsent = [item["permit_id"] for item in items if item["request_id"] is None]
    _need(len(set(unsent)) == len(unsent)
          and not set(unsent) & {item["permit_id"] for item in items if item["request_id"] is not None},
          "lists one action twice")


def _time_or_none(value: Any, times: Any) -> bool:
    return value is None or times(value) is not None


def _check_item_values(item: dict[str, Any], kind: str, read_at: Any, times: Any) -> None:
    check = item["check"]
    _need(
        set(item) == _ITEM_FIELDS[kind] and item["state"] in _STATES and item["approved"] in ("yes", "no", "not_proven")
        and isinstance(item["permit_id"], str) and isinstance(item["decision"], str)
        and _time_or_none(item["sent_at"], times)
        and (item["request_id"] is None) == (item["execution_id"] is None)
        and (item["request_id"] is None or _sent(item))
        and (item["request_id"] is not None or (item["sent_at"] is None and item["attempt_digest"] is None))
        and (item["attempt_digest"] is None or (item["sent_at"] is not None and item["decision_digest"] is not None))
        and (item["approval_digest"] is None or item["approved"] == "yes")
        and item["check_problem"] in (None, "check_not_verified") and (check is None or item["check_problem"] is None),
        "has an action this verifier cannot read",
    )
    _need(item["sent_at"] is None or times(item["sent_at"]) <= read_at + CLOCK_TOLERANCE, "lists a send from after it was made")
    if check is not None:
        _need(set(check) == _CHECK_FIELDS and check["answer"] in ANSWERS and item["attempt_digest"] is not None
              and _SHA.fullmatch(check["digest"]), "names a check it cannot name")


def _check_job_values(job: dict[str, Any], times: Any) -> None:
    lanes, pool = job["authorities"], job["value_pool"]
    _need(set(job) == _JOB_FIELDS and job["ended_how"] in (None, "closed", "revoked")
          and (job["ended_at"] is None) == (job["ended_how"] is None)
          and (job["close_event_digest"] is not None) == (job["ended_how"] == "closed")
          and _time_or_none(job["ended_at"], times) and _time_or_none(job["expires_at"], times)
          and (pool is None or (set(pool) == {"value_max_minor", "currency"} and _whole(pool["value_max_minor"]))),
          "states a job this verifier cannot read")
    _need(lanes and len({lane["authority_id"] for lane in lanes}) == len(lanes) and all(
        set(lane) == _LANE_FIELDS
        and all(_whole(lane[name]) for name in (
            "max_uses", "reserved_uses", "consumed_uses", "released_uses", "reserved_value_minor", "consumed_value_minor"))
        and (lane["value_max_minor"] is None or _whole(lane["value_max_minor"])) for lane in lanes
    ), "states limits this verifier cannot read")


def _check_grant_values(record: dict[str, Any], times: Any) -> None:
    members, subject = record["members"], record["subject"]
    above, top, items = members["above"], members["top"], members["items"]
    everything = [*above, top, *items]
    digests = [link["grant_digest"] for link in everything]
    _need(all(_HEX.fullmatch(digest) for digest in digests) and len(set(digests)) == len(digests), "lists one grant twice")
    _need(subject["id"] == subject["grant_digest"] == top["grant_digest"] and subject["agent_id"] == top["agent_id"],
          "is about another grant than it says")
    _need(all(set(link) == _LINK_FIELDS for link in above)
          and all(set(grant) == _GRANT_FIELDS for grant in (top, *items)), "has a grant this verifier cannot read")
    for link in everything:
        _need(type(link["verified"]) is bool and type(link["depth"]) is int
              and all(times(link[name]) for name in ("recorded_at", "starts_at", "expires_at"))
              and _time_or_none(link["revoked_at"], times) and _time_or_none(link["key_ended_at"], times),
              "has a grant this verifier cannot read")
    for grant in (top, *items):
        limits, used = grant["limits"], grant["used"]
        _need((limits is None or (set(limits) == {"usd_micros", "calls"} and _whole(limits["usd_micros"])
                                  and (limits["calls"] is None or _whole(limits["calls"]))))
              and (used is None or (set(used) == {"usd_micros", "calls"} and _whole(used["usd_micros"]) and _whole(used["calls"])))
              and _whole(grant["credentials_active"])
              and type(grant["other_grants"]) is bool and type(grant["other_live_grant"]) is bool,
              "has a grant this verifier cannot read")
    # Every grant hangs in this one tree, one step below the grant that made it.
    below = top
    for position, link in enumerate(above, start=1):
        _need(link["depth"] == -position and below["parent_digest"] == link["grant_digest"], "lists a grant from another tree")
        below = link
    depths = {grant["grant_digest"]: grant["depth"] for grant in (top, *items)}
    _need(top["depth"] == 0 and all(
        grant["parent_digest"] in depths and grant["depth"] == depths[grant["parent_digest"]] + 1 for grant in items
    ), "lists a grant from another tree")
    agents = {grant["agent_id"] for grant in (top, *items)} - {None}
    for item in members["actions"]["items"]:
        digest = item["grant_digest"]
        _need(item["agent_id"] in agents and (digest is None or digest in depths)
              and item["scope"] in (None, "inside", "not_inside", "not_known"), "lists an action of another agent")


# ── The signed records it names ─────────────────────────────────────────────


class _Pack:
    """The signed records of the pack, each verified once, and which named ones are not there."""

    KINDS = ("decisions", "transitions", "attempts", "child_checks")

    def __init__(self, entry: dict[str, Any], *, project_id: str, key_for: Any, verify_decision: Any, signed: Any, times: Any):
        self.project_id, self.key_for, self.signed, self.times = project_id, key_for, signed, times
        self.verify_decision = verify_decision
        self.held = {kind: entry.get(kind) or {} for kind in self.KINDS}
        _need(all(isinstance(part, dict) for part in self.held.values()), "comes with evidence this verifier cannot read")
        self.used: dict[str, set[str]] = {kind: set() for kind in self.KINDS}
        self.missing: dict[str, int] = {}
        self.keys: dict[str, str] = {}

    def absent(self, kind: str) -> None:
        self.missing[kind] = self.missing.get(kind, 0) + 1

    def take(self, kind: str, name: str) -> dict[str, Any] | None:
        self.used[kind].add(name)
        found = self.held[kind].get(name)
        if found is None:
            self.absent(kind)
        return found

    def decision(self, permit_id: str, digest: str) -> dict[str, Any] | None:
        found = self.take("decisions", permit_id)
        if found is None:
            return None
        self.keys[permit_id] = self.verified(found, permit_id, digest)
        return found

    def verified(self, decision: dict[str, Any], permit_id: str, digest: str) -> str:
        key = self.verify_decision(decision)
        payload = decision["canonical_payload"]
        _need(key and payload["permit_id"] == permit_id and digest == "sha256:" + decision["binding_canonical_hash"]
              and payload["is_dry_run"] is False, "names a decision that did not verify")
        return key

    def nothing_extra(self) -> None:
        for kind in self.KINDS:
            _need(not set(self.held[kind]) - self.used[kind], "comes with a child it does not name")

    def item(self, item: dict[str, Any]) -> dict[str, Any] | None:
        """One action against its decision, approval, send and check. The decision, if the pack holds it."""

        from keel_verifier.verifier import verify_dispatch_attempt

        permit_id = item["permit_id"]
        if item["decision_digest"] is None:
            _need(item["approval_digest"] is None, "names an approval without a decision")
            return None
        # A Permit used for several sends is listed for each of them, with one decision.
        known = permit_id in self.used["decisions"] and permit_id in self.held["decisions"]
        decision = self.held["decisions"][permit_id] if known else self.decision(permit_id, item["decision_digest"])
        event = self.take("transitions", permit_id) if item["approval_digest"] is not None else None
        if decision is not None:
            payload = decision["canonical_payload"]
            _need(item["decision_digest"] == "sha256:" + decision["binding_canonical_hash"]
                  and item["decision"] == payload["decision"], "states another decision than the signed one")
            answered = (_attributes(decision).get("mcp_review_resume_v1")
                        or (payload.get("constraints") or {}).get("mcp_review_resume_v1") or {}).get("reviewed_permit_id")
            _need(item["answered_permit_id"] == answered, "names another answered Permit than the signed one")
            if payload["decision"] == "allow":
                fits = item["approved"] == "yes" and item["approval_digest"] is None
            elif payload["decision"] == "challenge":
                fits = (item["approved"] == "yes") == (item["approval_digest"] is not None)
            else:
                fits = item["approved"] == "no"
            _need(fits, "states another approval than the signed records")
            if event is not None:
                _need(_digest(event) == item["approval_digest"] and self.approved(event, payload, self.keys[permit_id]),
                      "names an approval that did not verify")
        attempt = self.take("attempts", item["attempt_digest"]) if item["attempt_digest"] is not None else None
        # A send can only be held against its own decision and approval.
        provable = decision is not None and (event is not None or item["approval_digest"] is None)
        if attempt is not None and provable:
            _need(
                attempt["digest"] == item["attempt_digest"]
                and verify_dispatch_attempt(
                    attempt, decision=decision, public_key=self.keys[permit_id],
                    approval={"signed_event": event} if event else None,
                ).ok
                and self.times(attempt["record"]["signed_at"]) == self.times(item["sent_at"]),
                "names a send that did not verify",
            )
        if item["check"] is not None:
            self.child_check(item, decision, attempt if provable else None)
        return decision

    def approved(self, event: dict[str, Any], payload: dict[str, Any], key: str) -> bool:
        from keel_verifier.verifier import _canonical_json_bytes, _verify_ed25519

        digest = hashlib.sha256(_canonical_json_bytes({k: v for k, v in event.items() if k != "signature"})).hexdigest()
        at, issued = self.times(event["decision_at"]), self.times(payload["issued_at"])
        return bool(
            event["permit_id"] == payload["permit_id"] and event["project_id"] == payload["project_id"]
            and (event["event_type"], event["from_decision"], event["to_decision"])
            == ("permit.challenge_approved", "challenge", "allow")
            and at and issued and issued <= at and _verify_ed25519(key, digest.encode("ascii"), event["signature"])
        )

    def child_check(self, item: dict[str, Any], decision: dict[str, Any] | None, attempt: dict[str, Any] | None) -> None:
        named = item["check"]
        envelope = self.take("child_checks", named["digest"])
        if envelope is None or decision is None or attempt is None:
            return
        _need(envelope.get("digest") == named["digest"], "names another child check than the pack holds")
        try:
            record = _one_check(
                envelope, "The check of one of its actions", project_id=self.project_id, subject_id=item["request_id"],
                decision=decision, attempt=attempt, key_for=self.key_for, signed=self.signed, times=self.times, place=None,
            )
        except _Refused as exc:
            if exc.coverage == "unsupported":
                raise Unsupported("a check of one of its actions that this version cannot judge") from exc
            raise ValueError("names a child that does not hold. " + exc.reason.rstrip(".")) from exc
        _need((record["answer"], record["check_sequence"], record["read"]["read_at"])
              == (named["answer"], named["check_sequence"], named["read_at"]), "states another answer than the check of an action")
        _need(self.times(record["recorded_at"]) <= self.as_of + CLOCK_TOLERANCE, "names a check from after it was made")

    as_of: Any = None


def _check_job(record: dict[str, Any], entry: dict[str, Any], pack: _Pack) -> None:
    from keel_verifier.verifier import _canonical_json_bytes, _verify_ed25519

    subject, members, times = record["subject"], record["members"], pack.times
    job = members["job"]
    _need(subject["id"] == subject["permit_id"], "is about another job than it says")
    _need([lane["digest"] for lane in job["authorities"]] == subject["work_authority_digests"], "states other limits than it names")
    root, contracts, close = entry.get("decision"), entry.get("work_authorities") or {}, entry.get("close_event")
    if root is None:
        pack.absent("job_decision")
    else:
        pack.verified(root, subject["id"], subject["decision_digest"])
        payload, attributes = root["canonical_payload"], _attributes(root)
        package = attributes.get("work_package_v2") or attributes.get("work_package_v1") or {}
        _need(payload.get("permit_chain_role") == "work_root", "is about a Permit that is not a job")
        _need(sorted(item["authority_canonical_hash"] for item in package["issued_authorities"])
              == sorted(subject["work_authority_digests"]), "states other limits than the signed job")
        _need(_identical(package.get("customer_value_pool"), job["value_pool"])
              if job["value_pool"] is None or package.get("customer_value_pool") is None
              else all(_identical(package["customer_value_pool"][name], job["value_pool"][name]) for name in job["value_pool"]),
              "states another total than the signed job")
        _need((payload.get("expires_at") and times(payload["expires_at"])) == (job["expires_at"] and times(job["expires_at"])),
              "states another end than the signed job")
    _need(not set(contracts) - set(subject["work_authority_digests"]), "comes with limits it does not name")
    for lane in job["authorities"]:
        contract = contracts.get(lane["digest"])
        if contract is None:
            pack.absent("work_authorities")
            continue
        _need(
            _digest(contract) == lane["digest"] and contract["authority_id"] == lane["authority_id"]
            and contract["project_id"] == record["project_id"] and contract["root_permit_id"] == subject["id"]
            and all(_identical(contract.get(name), lane[name]) for name in ("max_uses", "value_max_minor", "currency")),
            "states other limits than the signed job",
        )
    if job["close_event_digest"] is None:
        _need(close is None, "comes with an end it does not name")
    elif close is None:
        pack.absent("close_event")
    else:
        unsigned = {name: value for name, value in close.items() if name not in ("canonical_hash", "signature")}
        digest = hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest()
        key = pack.key_for(close["binding_key_id"], close["ended_at"])
        _need(
            close["canonical_hash"].removeprefix("sha256:") == digest and job["close_event_digest"] == "sha256:" + digest
            and close["root_permit_id"] == subject["id"] and close["project_id"] == record["project_id"]
            and times(close["ended_at"]) == times(job["ended_at"])
            and key and _verify_ed25519(key, close["canonical_hash"].encode("ascii"), close["signature"]),
            "names an end of the job that did not verify",
        )
    parents = {subject["id"], *(item["permit_id"] for item in members["items"])}
    for item in members["items"]:
        _need(item["permit_id"] != subject["id"], "lists the job as one of its own actions")
        decision = pack.item(item)
        if decision is None:
            continue
        attributes = _attributes(decision)
        binding = attributes.get("work_binding_v2") or attributes.get("work_binding_v1") or {}
        parent = decision["canonical_payload"].get("parent_permit_id")
        _need(parent in parents or (parent is not None and not members["complete"]), "lists an action of another job")
        _need(item["authority_id"] == binding.get("authority_id") and (not binding or (
            binding["root_permit_id"] == subject["id"]
            and binding["authority_canonical_hash"] in subject["work_authority_digests"])), "lists an action of another job")


def _check_tree(record: dict[str, Any], entry: dict[str, Any], pack: _Pack, authority_keys: dict[str, Any] | None) -> dict[str, Any]:
    from keel_verifier import verifier
    from keel_verifier.authority_proof import _edge_failure

    members, times, held = record["members"], pack.times, entry.get("grants") or {}
    tree = _Tree(members, times)
    _need(not set(held) - {digest for digest, link in tree.links.items() if link["verified"]}, "comes with a grant it does not name")
    edges = []
    for digest, link in tree.links.items():
        if not link["verified"]:
            continue
        grant = held.get(digest)
        if grant is None:
            pack.absent("grants")
            continue
        payload = grant["payload"]
        parent = held.get(link["parent_digest"])
        share, delegate = payload.get("budget_partition"), payload["delegate"]
        _need(
            hashlib.sha256(rfc8785.dumps(payload)).hexdigest() == digest
            and payload["project_id"] == record["project_id"] and payload["parent_edge_digest"] == link["parent_digest"]
            and link["agent_id"] in (None, delegate["principal_id"])
            and (link["agent_id"] is not None or delegate["principal_type"] != "agent")
            and times(payload["validity"]["not_before"]) == times(link["starts_at"])
            and times(payload["validity"]["not_after"]) == times(link["expires_at"])
            and (parent is None or parent["payload"]["delegate"]["principal_id"] == payload["delegator"]["principal_id"])
            and ("limits" not in link or _identical(link["limits"], share and {
                "usd_micros": share["allocated_usd_micros"], "calls": share.get("allocated_calls")})),
            "states another grant than the signed one",
        )
        edges.append({"payload": payload, "edge_digest": digest, "signature": grant["signature"]})
    if authority_keys is not None:
        _need(authority_keys.get("project_id") == record["project_id"], "belongs to another project than the supplied authority keys")
        failure = _edge_failure(edges, verifier._authority_key_records(trust_root=authority_keys, key_manifest_source=None))
        _need(failure is None, f"names a grant that did not verify ({failure})")
    unlinked = 0
    for item in members["actions"]["items"]:
        decision = pack.item(item)
        if decision is None or item["grant_digest"] is None:
            continue
        payload = decision["canonical_payload"]
        chain = (_attributes(decision).get("decision_authority_v1") or {}).get("chain")
        if not isinstance(chain, dict):
            unlinked += 1
            continue
        path, _ = tree.path(item["grant_digest"])
        _need(
            chain["edge_digests"] == [link["grant_digest"] for link in path]
            and chain["leaf_principal_id"] == item["agent_id"] and chain["project_id"] == record["project_id"]
            and payload.get("authority_chain_digest") in (None, hashlib.sha256(rfc8785.dumps(chain)).hexdigest()),
            "gives an action to another grant than the signed one",
        )
    return {"grant_signatures": "verified" if authority_keys is not None else "not_checked", "unlinked": unlinked}


# ── One entry of a pack ─────────────────────────────────────────────────────


def verify_rollup(
    entry: dict[str, Any], *, project_id: str, key_for: Any, verify_decision: Any, signed: Any, times: Any,
    authority_keys: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Check one ``job`` or ``agent_tree`` pack entry.

    Returns ``("signed" | "unsupported" | "invalid", summary)``. A pack without some of the
    named records is ``unsupported``: what is there was checked, and nothing is passed.
    """

    kind = entry["subject_type"]
    summary: dict[str, Any] = {"record_intact": False, "answer_recorded": None, "checks": 0, "subject": kind}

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
        record.get("kind") != RECORD_KIND or record.get("rules_version") != ROLLUP_RULES_VERSION
        or not isinstance(subject, dict) or subject.get("type") != kind
    ):
        return failed("The check is of a kind this version cannot judge.", "unsupported")
    proof = {}
    try:
        _need(record["project_id"] == project_id and subject["id"] == entry.get("id"), "belongs to another project or subject")
        _need(type(length) is int and length >= record["check_sequence"], "has a place its chain does not have")
        _check_shape(record, times)
        again = _copy(record)
        judge(again, times)
        _need(_identical(again, record), "has an answer, a count or a result that does not follow from its own values")
        pack = _Pack(entry, project_id=project_id, key_for=key_for, verify_decision=verify_decision, signed=signed, times=times)
        pack.as_of = times(record["read"]["read_at"])
        if kind == JOB:
            _check_job(record, entry, pack)
        else:
            proof = _check_tree(record, entry, pack, authority_keys)
        pack.nothing_extra()
    except Unsupported as exc:
        return failed(f"The check uses {exc}.", "unsupported")
    except ValueError as exc:
        return failed(f"The check {exc}." if exc.args else "The check is not one this verifier can read.")
    except (ArithmeticError, AttributeError, KeyError, RecursionError, TypeError):
        return failed("The check is not one this verifier can read.")
    if pack.missing:
        summary["not_supplied"] = dict(sorted(pack.missing.items()))
        named = ", ".join(f"{count} {name.replace('_', ' ')}" for name, count in summary["not_supplied"].items())
        return failed(f"The pack does not hold every signed record that this check names. Missing: {named}. "
                      "They were not checked, so this check is not passed.", "unsupported")
    members, tree = record["members"], kind == AGENT_TREE
    actions = members["actions"] if tree else members
    summary.update(
        record_intact=True, checks=1, answer_recorded=record["answer"], answer_label=ANSWER_LABELS[record["answer"]],
        reasons=record["reasons"], complete=record["read"]["complete"], counts=dict(actions["counts"]),
        actions=actions["total"],
        **({"agents": members["total"], "agent_counts": dict(members["counts"]), "covers": record["covers"],
            "actions_under_other_grants": members["actions_under_other_grants"],
            "grant_signatures": proof["grant_signatures"]} if tree else {}),
        facts={fact["fact"] if fact["about"] is None else f"{fact['fact']} ({fact['about']})": fact["result"]
               for fact in record["facts"]},
        started_by=started_by(record) or "not_stated", read_at=record["read"]["read_at"], recorded_at=record["recorded_at"],
        place={"check": record["check_sequence"], "of": length},
        does_not_establish=list(record["does_not_establish"]), only_keels_word=_keels_word(record, proof),
    )
    return "signed", summary


def _copy(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _copy(item) for key, item in value.items()}
    return [_copy(item) for item in value] if isinstance(value, list) else value


def _keels_word(record: dict[str, Any], proof: dict[str, Any]) -> list[str]:
    members, tree = record["members"], record["subject"]["type"] == AGENT_TREE
    said = [
        f"that no other {'agent or action' if tree else 'action'} belongs in this list",
        "how far each send got, and that an action listed as not sent was not sent",
        "that each named check was the one to count when this was put together",
    ]
    if not tree:
        return said + ["how much of the job's limits was used",
                       *(["when the job was revoked"] if members["job"]["ended_how"] == "revoked" else [])]
    return said + [
        "when a grant was recorded or revoked, and when a signing key ended", "how much each agent used",
        "which agents still have a working Keel credential", "whether each action was inside the scope of its grant",
        *(["that each grant was signed by its giver: supply the authority keys to check that"]
          if proof["grant_signatures"] == "not_checked" else []),
        *([f"which grant {proof['unlinked']} actions were made under"] if proof["unlinked"] else []),
    ]
