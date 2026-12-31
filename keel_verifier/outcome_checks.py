"""Offline checks of Keel's later outcome checks (``keel.outcome_check.v1``).

An outcome check is a signed record that says what an outside system's record of
one Keel-sent action looked like at one time, and whether that agrees with what
the Permit approved. It is written after the decision and changes nothing before it.

Two things are reported apart and must never be merged into one verdict:

* **the record is intact**: Keel signed it, it belongs to this Permit and this
  dispatch attempt, no check in the middle is missing, its approved facts are the
  signed ones, and its answer follows from the facts inside it;
* **the answer it recorded**, which may well be "doesn't match".

A check may have been read through a separate reader that an admin set up
(``keel.outcome_rules.v2``). Then the record must name the reader, a connection other than
the one that acted, and hold the reader's account against the one the admin fixed. When two
sources say different things about one action, that is reported, and a *matches* of a weaker
source never takes the place of a *doesn't match* of a stronger one.

An action that the customer's own app ran, and Keel only approved (``keel.outcome_rules.v3``),
is checked in ``outcome_own_app.py``. There the weakest source is the app's own word.

Not shown by any of this: that the provider really said it, that the connector or reader
which relayed it was honest, that a separate reader is another machine or run by other
people, or that no newer check exists.

What differs between actions is data: ``data/outcome_profiles.v1.json``, the same
file keel-api uses. The rule that reads it is written here on its own, apart from
keel-api's. A check about something this version does not know, such as a later kind
of subject or a newer profile, is unsupported. It is never passed.
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import json
import re
from datetime import timedelta
from importlib.resources import files
from typing import Any

import rfc8785

RECORD_KIND = "keel.outcome_check.v1"
ENTRY_KIND = "outcome_checks"
RULES_VERSION = "keel.outcome_rules.v1"
#: For a record with a ``reader`` part: read through a separate reader, from a fixed account.
READER_RULES_VERSION = "keel.outcome_rules.v2"
SOURCE_CLASS = "connector_relayed_read"
SEPARATE_READER = "separate_customer_reader"
#: What the customer's own app told Keel. Only about an action it ran itself.
CUSTOMER_REPORTED = "customer_reported"
#: Weakest first.
_STRENGTH = {CUSTOMER_REPORTED: 0, SOURCE_CLASS: 1, SEPARATE_READER: 2}
READ_THROUGH = {
    SOURCE_CLASS: "the customer's connector that did the action",
    SEPARATE_READER: "a reader Keel registered as separate from the connector that did the action",
    CUSTOMER_REPORTED: "nobody: this is only what the customer's own app told Keel",
}
SEPARATION_RULE = "keel.separate_connection.v1"
ACCOUNT_BASIS = "stated_by_admin"
READ_TOOL = "outcome.read"
COMMITMENT_METHOD = "keel.salted_sha256_jcs.v1"
#: How far the provider's stated read time may lie outside Keel's own request.
READ_TIME_TOLERANCE = timedelta(minutes=5)

MATCHES = "matches"
DOES_NOT_MATCH = "does_not_match"
NOT_CONFIRMED_YET = "not_confirmed_yet"
CANNOT_BE_CHECKED = "cannot_be_checked"
ANSWERS = (MATCHES, DOES_NOT_MATCH, NOT_CONFIRMED_YET, CANNOT_BE_CHECKED)
ANSWER_LABELS = {
    MATCHES: "matches",
    DOES_NOT_MATCH: "doesn't match",
    NOT_CONFIRMED_YET: "not confirmed yet",
    CANNOT_BE_CHECKED: "can't be checked",
}
NO_PROFILE = "no_outcome_profile"
NO_ATTEMPT = "no_signed_attempt"
#: Why a check had no usable way to compare.
BLOCKERS = frozenset({
    NO_PROFILE, NO_ATTEMPT, "facts_not_supported", "approved_facts_missing", "environment_not_supported",
    "no_lookup_id", "reader_not_registered", "commitment_cannot_be_opened",
})
#: Why a separate reader could not be used. Nobody was asked instead, so the source has no class.
READER_BLOCKERS = frozenset({
    "separate_reader_removed", "separate_reader_changed", "reader_is_not_separate", "acting_connection_changed",
})
#: The live gate. Both can only be said where a reader is set up.
_LIVE_BLOCKERS = frozenset({"live_check_refused", "reader_set_up_for_live"})
INCOMPLETE_READS = frozenset({
    "not_found", "provider_unavailable", "connection_needs_attention", "invalid_reply",
})
WITHOUT_PROFILE_OPEN = ["whether the action had the result you wanted"]
_FIELDS = frozenset({
    "kind", "key_id", "project_id", "subject", "semantic_id", "fact_profile", "outcome_profile", "rules_version",
    "source", "requested_at", "received_at", "recorded_at", "blocker", "approved_environment", "lookup", "read",
    "facts", "already_linked", "members", "window", "check_sequence", "previous_check_digest", "answer", "reasons",
    "does_not_establish",
})
_SUBJECT_FIELDS = frozenset({
    "type", "id", "permit_id", "execution_id", "decision_digest", "attempt_digest", "attempt_sequence",
})
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
#: Who started a check, by Keel's own word. An admin's key can be used by a program.
STARTED_BY_LABELS = {
    "admin_request": "a request with an admin key", "schedule": "a repeat check that an admin turned on",
    "app_report": "a report from the customer's own app",
}


class Unsupported(Exception):
    """A signed check about something this version cannot judge."""


@lru_cache(maxsize=1)
def known_profiles() -> dict[tuple[str, int], tuple[str, dict[str, Any]]]:
    """``(id, version)`` to ``(digest, profile)``."""

    text = files("keel_verifier").joinpath("data/outcome_profiles.v1.json").read_text(encoding="utf-8")
    return {
        (profile["id"], profile["version"]): (
            "sha256:" + hashlib.sha256(rfc8785.dumps(profile)).hexdigest(), profile,
        )
        for profile in json.loads(text)["profiles"]
    }


def _commitment(value: Any) -> bool:
    return (isinstance(value, dict) and set(value) == {"method", "digest"}
            and value["method"] == COMMITMENT_METHOD
            and isinstance(value["digest"], str) and bool(_DIGEST.fullmatch(value["digest"])))


def _identical(left: Any, right: Any) -> bool:
    """Equal without Python's 1 == True == 1.0."""

    if isinstance(left, dict) and isinstance(right, dict):
        return set(left) == set(right) and all(_identical(left[key], right[key]) for key in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(map(_identical, left, right))
    return type(left) is type(right) and left == right


def _valid(value: Any, rule: dict[str, Any]) -> bool:
    if rule["type"] == "integer":
        return type(value) is int and value >= rule["minimum"]
    return isinstance(value, str) and bool(re.fullmatch(rule["pattern"], value))


def compare(record: dict[str, Any], profile: dict[str, Any] | None) -> tuple[str, list[str], list[str]]:
    """The answer, its reasons and one result per fact, from the record's own facts."""

    unchecked = ["not_checked" for _ in record["facts"]]
    if record["blocker"] is not None:
        return CANNOT_BE_CHECKED, [record["blocker"]], unchecked
    outcome = record["read"]["result"]
    account = record["reader"]["account"]["result"] if "reader" in record else "same"
    if account == "different" or (outcome == "read" and account != "same"):
        # Another account's record, or its "not found", says nothing about the approved one.
        return CANNOT_BE_CHECKED, ["account_differs"], unchecked
    if outcome in INCOMPLETE_READS:
        return NOT_CONFIRMED_YET, [outcome], unchecked
    if outcome != "read" or profile is None:
        raise Unsupported("a read result this version does not know")
    if profile["environment"]["provider_states_it"] and (
        record["read"]["environment"] != record["approved_environment"]
    ):
        # The wrong record was read, so it proves nothing either way.
        return CANNOT_BE_CHECKED, ["environment_differs"], unchecked
    rules = {rule["fact"]: rule for rule in profile["facts"]}
    results, wrong, open_, absent = [], [], [], []
    for entry in record["facts"]:
        rule = rules.get(entry["fact"])
        if rule is None:
            results.append("not_checked")
        elif entry["found"] is None:
            results.append("not_checked")
            absent.append(entry["fact"] + "_not_stated")
        elif rule["operator"] == "state":
            means = rule["states"][entry["found"]]["means"]
            results.append({"done": "same", "failed": "different"}.get(means, "not_final"))
            if means != "done":
                (wrong if means == "failed" else open_).append(f"{entry['fact']}_is_{entry['found']}")
        elif _identical(entry["found"], entry["approved"]):
            results.append("same")
        else:
            results.append("different")
            wrong.append(entry["fact"] + "_differs")
    if record["already_linked"]:
        wrong.append("already_linked")
    for answer, reasons in ((DOES_NOT_MATCH, wrong), (CANNOT_BE_CHECKED, absent), (NOT_CONFIRMED_YET, open_)):
        if reasons:
            return answer, reasons, results
    return MATCHES, [], results


def started_by(record: dict[str, Any]) -> str | None:
    """Who started the check. None for a record that does not say, from before Keel wrote it."""

    if "started_by" not in record:
        return None
    stated = record["started_by"]
    if not isinstance(stated, dict) or set(stated) != {"by", "schedule_id"}:
        raise ValueError("does not say clearly who started it")
    if stated["by"] not in STARTED_BY_LABELS or (
        # Only what an app did itself can be started by the app's own report.
        stated["by"] == "app_report" and record["subject"]["type"] != "customer_action"
    ):
        raise Unsupported("a way to start a check that this version does not know")
    schedule_id = stated["schedule_id"]
    if stated["by"] == "schedule":
        fits = isinstance(schedule_id, str) and bool(_UUID.fullmatch(schedule_id))
    else:
        fits = schedule_id is None
    if not fits:
        raise ValueError("contradicts itself about who started it")
    return stated["by"]


def _attributes(decision: dict[str, Any]) -> dict[str, Any]:
    value = decision.get("resource_attributes_json")
    return value if isinstance(value, dict) else {}


def _signed_facts(decision: dict[str, Any]) -> dict[str, Any]:
    facts = _attributes(decision).get("permit_authorization_facts_v1")
    return facts if isinstance(facts, dict) else {}


def _semantic_id(decision: dict[str, Any]) -> str | None:
    for name in ("permit_semantic_binding_v2", "permit_semantic_binding_v1"):
        binding = _attributes(decision).get(name)
        if isinstance(binding, dict):
            value = binding.get("semantic_id")
            return value if isinstance(value, str) else None
    return None


def _applies(profile: dict[str, Any], facts: dict[str, Any], tool: Any) -> bool:
    return (
        tool in profile["tools"]
        and facts.get("fact_profile_id") in profile["fact_profiles"]
        and all(name in facts and _identical(facts[name], value) for name, value in profile["applies_when"].items())
    )


def _approved(profile: dict[str, Any], facts: dict[str, Any]) -> list[dict[str, Any]] | None:
    """What the signed decision approved, one entry per fact, in the record's shape."""

    entries = []
    for rule in profile["facts"]:
        if rule["operator"] == "state":
            value: Any = sorted(name for name, state in rule["states"].items() if state["means"] == "done")
        elif rule["operator"] == "equal_commitment":
            stated = facts.get(rule["signed"])
            value = ({name: stated.get(name) for name in ("method", "digest")} if isinstance(stated, dict) else None)
            value = value if _commitment(value) else None
        elif rule["operator"] == "equal":
            value = facts.get(rule["signed"])
            value = value if _valid(value, rule["value"]) else None
        else:
            raise Unsupported("a comparison this version does not know")
        if value is None:
            return None
        entries.append({"fact": rule["fact"], "operator": rule["operator"], "approved": value})
    for rule in profile["not_compared"]:
        stated = facts.get(rule["signed"]) if "signed" in rule else None
        entries.append({"fact": rule["fact"], "operator": "not_compared",
                        "approved": stated if isinstance(stated, str) and len(stated) <= 255 else None})
    return entries


def _found_is_valid(rule: dict[str, Any] | None, found: Any) -> bool:
    if rule is None:
        return found is None
    if rule["operator"] == "state":
        return isinstance(found, str) and found in rule["states"]
    if found is None:
        return True
    return _commitment(found) if rule["operator"] == "equal_commitment" else _valid(found, rule["value"])


def _profile_of(record: dict[str, Any]) -> dict[str, Any] | None:
    reference = record["outcome_profile"]
    if reference is None:
        return None
    known = known_profiles().get((reference.get("id"), reference.get("version")))
    if known is None:
        raise Unsupported("an outcome profile this version does not carry")
    if set(reference) != {"id", "version", "digest"} or reference["digest"] != known[0]:
        raise ValueError
    return known[1]


def _reader_fits(record: dict[str, Any], profile: dict[str, Any] | None) -> bool:
    """Whether the ``reader`` part is whole and agrees with the source, the profile and the read."""

    reader, source, blocker = record["reader"], record["source"], record["blocker"]
    if profile is None or profile.get("read_by") != SEPARATE_READER:
        return False
    if isinstance(reader, dict) and reader.get("separation_rule", SEPARATION_RULE) != SEPARATION_RULE:
        raise Unsupported("a rule for separate readers that this version does not know")
    account = reader["account"]
    result = account["result"]
    known = result in ("same", "different")
    live = record["approved_environment"] in profile["environment"].get("live", [])
    return (
        set(reader) == {"setup_id", "acting_connection_id", "separation_rule", "environment", "account"}
        and bool(_UUID.fullmatch(reader["setup_id"])) and bool(_UUID.fullmatch(source["reader_id"]))
        and source["reader_id"] != reader["acting_connection_id"]
        and reader["environment"] in ("test", "live")
        # No class exactly when the set-up could not be used, and then nothing was read.
        and (source["class"] is not None or blocker is not None)
        and (blocker not in READER_BLOCKERS or source["class"] is None)
        # A reader set up for test never answers for a live action, or the reverse.
        and (blocker is not None or reader["environment"] == ("live" if live else "test"))
        and set(account) == {"expected", "basis", "result"} | ({"found"} if known else set())
        and account["basis"] == ACCOUNT_BASIS and _commitment(account["expected"])
        and (known or result == "not_read")
        and known == (record["read"]["result"] in ("read", "not_found"))
        and (not known or (_commitment(account["found"])
                           and (account["found"] == account["expected"]) == (result == "same")))
        and (record["read"]["result"] != "read" or _identical(record["read"]["account"], account["found"]))
    )


def _well_formed(record: dict[str, Any], profile: dict[str, Any] | None) -> bool:
    """Whether every part of the record is present, known and consistent with the rest."""

    blocker, read, lookup, facts = record["blocker"], record["read"], record["lookup"], record["facts"]
    blocked = blocker is not None
    was_read = isinstance(read, dict) and read.get("result") == "read"
    started_by(record)
    separate = record["rules_version"] == READER_RULES_VERSION
    classes = (SEPARATE_READER, None) if separate else (SOURCE_CLASS,)
    if separate and not _reader_fits(record, profile):
        return False
    if not separate and profile is not None and "read_by" in profile:
        return False  # That version of the profile is for separate readers only.
    if not (
        set(record) - {"started_by"} == _FIELDS | ({"reader"} if separate else set())
        and set(record["subject"]) == _SUBJECT_FIELDS
        and isinstance(record["source"], dict)
        and set(record["source"]) == {"class", "reader_id", "tool"}
        and record["source"]["class"] in classes and record["source"]["tool"] == READ_TOOL
        and type(record["check_sequence"]) is int
        and (type(record["subject"]["attempt_sequence"]) is int) == (record["subject"]["attempt_digest"] is not None)
        and record["members"] is None and record["window"] is None
        and type(record["already_linked"]) is bool
        and (blocker is None or blocker in BLOCKERS or (separate and blocker in READER_BLOCKERS | _LIVE_BLOCKERS))
        and (profile is None) == (blocker == NO_PROFILE)
        and record["does_not_establish"] == (profile["does_not_establish"] if profile else WITHOUT_PROFILE_OPEN)
        and isinstance(read, dict) and set(read) == {"result", "complete", "read_at", "environment", "account"}
        and read["complete"] is was_read
        and (read["result"] == "not_attempted" if blocked else was_read or read["result"] in INCOMPLETE_READS)
        and (record["received_at"] is None) == blocked
        and (lookup is None) == blocked
        and (read["read_at"] is None) == (not was_read)
        and isinstance(facts, list)
        and all(isinstance(entry, dict) and set(entry) == {"fact", "operator", "approved", "found", "result"}
                for entry in facts)
    ):
        return False
    if not was_read:
        return (read["environment"] is None and read["account"] is None and not record["already_linked"]
                and all(entry["found"] is None for entry in facts)
                and (blocked or _lookup_fits(lookup, profile)))
    states_it = profile["environment"]["provider_states_it"]
    rules = {rule["fact"]: rule for rule in profile["facts"]}
    return (
        _lookup_fits(lookup, profile)
        and (read["environment"] in ("test", "live") if states_it else read["environment"] is None)
        and _commitment(read["account"])
        and (profile["one_record_one_permit"] or not record["already_linked"])
        and all(_found_is_valid(rules.get(entry["fact"]), entry["found"]) for entry in facts)
    )


def _lookup_fits(lookup: Any, profile: dict[str, Any]) -> bool:
    return (isinstance(lookup, dict) and set(lookup) == {"kind", "by", "id"}
            and lookup["kind"] == profile["lookup"]["kind"] and lookup["by"] == profile["lookup"]["by"]
            and _commitment(lookup["id"]))


def _states_what_was_approved(record: dict[str, Any], profile: dict[str, Any] | None, decision: dict[str, Any]) -> bool:
    facts = _signed_facts(decision)
    semantic_id = _semantic_id(decision)
    if record["semantic_id"] != semantic_id or record["fact_profile"] != facts.get("fact_profile_id"):
        return False
    if profile is None:
        return record["facts"] == [] and record["approved_environment"] is None
    if semantic_id is None or re.sub(r"\.v\d+$", "", semantic_id) != profile["action"]:
        return False
    stated = [{name: entry[name] for name in ("fact", "operator", "approved")} for entry in record["facts"]]
    approved, environment = _approved(profile, facts), facts.get("provider_environment")
    if record["blocker"] is not None:
        return ((not stated or (approved is not None and _identical(stated, approved)))
                and record["approved_environment"] in (None, environment))
    tool = (decision["canonical_payload"].get("exact_action") or {}).get("tool")
    return (
        _applies(profile, facts, tool)
        and approved is not None and _identical(stated, approved)
        and isinstance(environment, str) and record["approved_environment"] == environment
        # Live only through a separate reader: ``_reader_fits`` holds its set-up against this.
        and (environment in profile["environment"]["allowed"]
             or ("reader" in record and environment in profile["environment"].get("live", [])))
    )


class _Refused(Exception):
    """Why one check does not hold: the sentence, and the coverage it leads to."""

    def __init__(self, reason: str, coverage: str = "invalid") -> None:
        super().__init__(reason)
        self.reason, self.coverage = reason, coverage


def _one_check(
    envelope: Any, name: str, *, project_id: str, subject_id: Any, decision: dict[str, Any],
    attempt: dict[str, Any] | None, key_for: Any, signed: Any, times: Any, place: tuple[int, str | None] | None,
) -> dict[str, Any]:
    """The record of one check of one action, once everything about it holds.

    ``decision`` and ``attempt`` are already verified. ``place`` is its number and the digest
    before it, or None when the check is given apart from its chain.
    """

    payload = decision["canonical_payload"]
    target = (payload.get("exact_action") or {}).get("target")
    record = envelope.get("record") if isinstance(envelope, dict) else None
    if not isinstance(record, dict) or not signed(envelope, key_for(record.get("key_id"), record.get("recorded_at"))):
        raise _Refused(f"{name} has no valid Keel signature.")
    subject = record.get("subject")
    if (
        record.get("kind") != RECORD_KIND or record.get("rules_version") not in (RULES_VERSION, READER_RULES_VERSION)
        or (isinstance(subject, dict) and subject.get("type") != "action")
    ):
        raise _Refused(f"{name} is of a kind this version cannot judge.", "unsupported")
    try:
        profile = _profile_of(record)
        if not _well_formed(record, profile):
            raise ValueError
    except Unsupported as exc:
        raise _Refused(f"{name} uses {exc}.", "unsupported") from exc
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise _Refused(f"{name} is not an outcome check this verifier can read.") from exc
    if place is not None and (record["check_sequence"], record["previous_check_digest"]) != place:
        raise _Refused(f"The chain of checks is broken at {name[0].lower() + name[1:]}.")
    linked = subject["attempt_digest"] is not None
    if (
        record["project_id"] != project_id
        or subject["permit_id"] != payload["permit_id"]
        or subject["id"] != subject_id
        or subject["decision_digest"] != "sha256:" + decision["binding_canonical_hash"]
        or subject["attempt_digest"] != (attempt["digest"] if attempt else None)
        or (attempt is not None and subject["attempt_sequence"] != attempt["record"]["sequence"])
    ):
        raise _Refused(f"{name} belongs to another Permit or attempt.")
    if not linked and record["blocker"] not in (NO_ATTEMPT, NO_PROFILE):
        raise _Refused(f"{name} compared an action with no signed record of being sent.")
    acted = record["reader"]["acting_connection_id"] if "reader" in record else record["source"]["reader_id"]
    if acted != target:
        raise _Refused(f"{name} was read through another connector than the action was sent through."
                       if "reader" not in record else
                       f"{name} was read through a reader set up for another connector than the one that acted.")
    try:
        if not _states_what_was_approved(record, profile, decision):
            raise _Refused(f"{name} states other approved facts than the Permit does.")
        answer = compare(record, profile)
    except Unsupported as exc:
        raise _Refused(f"{name} uses {exc}.", "unsupported") from exc
    received = record["received_at"] or record["recorded_at"]
    moments = [times(value) for value in (record["requested_at"], received, record["recorded_at"])]
    if None in moments or moments != sorted(moments):
        raise _Refused(f"{name} has impossible times.")
    if attempt is not None and moments[0] < times(attempt["record"]["signed_at"]):
        raise _Refused(f"{name} is dated before the action was sent.")
    if record["read"]["result"] == "read":
        read_at = times(record["read"]["read_at"])
        try:
            fits = read_at is not None and (
                moments[0] - READ_TIME_TOLERANCE <= read_at <= moments[1] + READ_TIME_TOLERANCE
            )
        except OverflowError:  # A time at the very end of the calendar.
            fits = False
        if not fits:
            raise _Refused(f"{name} does not say when the provider was read, or states an old read.")
    if (record["answer"], record["reasons"], [fact["result"] for fact in record["facts"]]) != answer:
        raise _Refused(f"The answer of {name[0].lower() + name[1:]} does not follow from its own facts.")
    return record


# ── Several sources about one action ────────────────────────────────────────


def _source(record: dict[str, Any]) -> tuple[Any, Any, Any]:
    """Another set-up of the same reader (address, secret or account) is another source."""

    setup = record["reader"]["setup_id"] if "reader" in record else None
    return record["source"]["class"], record["source"]["reader_id"], setup


def last_words(ordered: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The last completed comparison of every source, strongest first. ``ordered``: oldest read first."""

    last: dict[Any, dict[str, Any]] = {}
    for record in reversed(ordered):
        if record["answer"] in (MATCHES, DOES_NOT_MATCH):
            last.setdefault(_source(record), record)
    return sorted(last.values(), key=lambda record: -_STRENGTH[record["source"]["class"]])


def that_counts(ordered: list[dict[str, Any]]) -> dict[str, Any]:
    """The newest check, unless a stronger source last saw a mismatch that it would hide."""

    newest = ordered[-1]
    if newest["answer"] == MATCHES:
        for record in last_words(ordered):
            if record["answer"] == DOES_NOT_MATCH and (
                _STRENGTH[record["source"]["class"]] > _STRENGTH[newest["source"]["class"]]
            ):
                return record
    return newest


def sources_disagree(ordered: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """What each source last said, when they do not all say the same."""

    last = last_words(ordered)
    if len({record["answer"] for record in last}) < 2:
        return None
    return [
        {"check": record["check_sequence"], "source": record["source"]["class"],
         "reader_id": record["source"]["reader_id"], "answer": record["answer"]}
        for record in last
    ]


def _reader_summary(record: dict[str, Any]) -> dict[str, Any] | None:
    if "reader" not in record:
        return None
    reader = record["reader"]
    return {
        "reader_id": record["source"]["reader_id"], "setup_id": reader["setup_id"],
        "separation_rule": reader["separation_rule"], "environment": reader["environment"],
        "account": reader["account"]["result"], "account_fixed_by": "a project admin, who stated it to Keel",
    }


def _keels_word(record: dict[str, Any]) -> list[str]:
    from keel_verifier import outcome_own_app

    if record["subject"]["type"] == outcome_own_app.SUBJECT:
        return outcome_own_app.keels_word(record)
    if "reader" not in record:
        return ["that the connector relayed the provider's record truthfully"]
    return [
        "that the reader could only read, and was not on the host this action was sent to, nor on one where Keel knows "
        "that a connection can or could act",
        "that the reader and the connection that acted had different secrets",
        "that the reader relayed the provider's record truthfully",
        "that the connection that acted uses the account the admin fixed",
    ]


def verify_checks(
    entry: dict[str, Any], *, project_id: str, key_for: Any, verify_decision: Any, signed: Any, times: Any,
) -> tuple[str, dict[str, Any]]:
    """Check one ``outcome_checks`` pack entry.

    Returns ``("signed" | "unsupported" | "invalid", summary)``.
    """

    from keel_verifier import outcome_own_app
    from keel_verifier.verifier import verify_dispatch_attempt

    if entry.get("subject_type") == outcome_own_app.SUBJECT:
        return outcome_own_app.verify_own_app_checks(
            entry, project_id=project_id, key_for=key_for, verify_decision=verify_decision, signed=signed, times=times)
    summary: dict[str, Any] = {"record_intact": False, "answer_recorded": None, "checks": 0}

    def failed(reason: str, coverage: str = "invalid") -> tuple[str, dict[str, Any]]:
        return coverage, {**summary, "error": reason}

    decision, attempt, checks = entry.get("decision"), entry.get("attempt"), entry.get("checks")
    if entry.get("subject_type") != "action":
        return failed("These checks are about a kind of subject this version cannot judge.", "unsupported")
    if not isinstance(decision, dict) or not isinstance(checks, list) or not checks:
        return failed("The entry has no signed decision or no checks.")
    if entry.get("chain_length") != len(checks):
        return failed("The entry's stated number of checks differs from the checks it holds.")
    key = verify_decision(decision)
    if not key:
        return failed("The decision these checks belong to did not verify.")
    if attempt is not None and not verify_dispatch_attempt(
        attempt, decision=decision, public_key=key, approval=entry.get("approval"),
    ).ok:
        return failed("The dispatch attempt these checks belong to did not verify.")
    previous = None
    for position, envelope in enumerate(checks, start=1):
        try:
            _one_check(
                envelope, f"Check {position}", project_id=project_id, subject_id=entry.get("id"), decision=decision,
                attempt=attempt, key_for=key_for, signed=signed, times=times, place=(position, previous),
            )
        except _Refused as exc:
            return failed(exc.reason, exc.coverage)
        previous = envelope["digest"]
    return "signed", {**summary, **summary_of([check["record"] for check in checks], times)}


def summary_of(records: list[dict[str, Any]], times: Any) -> dict[str, Any]:
    """What checks of one action say together, once each of them holds. The same for every action."""

    # The newest read, not the last one stored: two checks at once can finish out of order.
    ordered = sorted(records,
                     key=lambda record: (times(record["received_at"] or record["recorded_at"]), record["check_sequence"]))
    last = that_counts(ordered)
    return dict(
        record_intact=True, checks=len(records), answer_recorded=last["answer"],
        answer_label=ANSWER_LABELS[last["answer"]], reasons=last["reasons"], semantic_id=last["semantic_id"],
        read_at=last["read"]["read_at"], recorded_at=last["recorded_at"],
        not_checked=[fact["fact"] for fact in last["facts"] if fact["result"] == "not_checked"],
        does_not_establish=list(last["does_not_establish"]), started_by=started_by(last) or "not_stated",
        source_class=last["source"]["class"],
        read_through=(
            "a reader set up for actions the customer's own app runs" if last["source"]["class"] and last["subject"]["type"] != "action"
            and "reader" in last else
            READ_THROUGH.get(last["source"]["class"], "no reader: the separate reader could not be used")),
        reader=_reader_summary(last), counted_check=last["check_sequence"],
        newest_answer=ordered[-1]["answer"], sources_disagree=sources_disagree(ordered),
        only_keels_word=_keels_word(last),
        history=[{"check": record["check_sequence"], "answer": record["answer"],
                  "source_class": record["source"]["class"], "recorded_at": record["recorded_at"],
                  "started_by": started_by(record) or "not_stated"} for record in records],
    )
