"""Offline checks of outcome checks about something the customer's own app did (``keel.outcome_rules.v3``).

Keel approved the action and sent nothing. So there is no dispatch attempt, and the record
says so. What a pack holds instead: the signed decision, a person's approval, the signed
end of the Permit if it was revoked, and the *reports*, each signed by Keel as "this was
said to me". From these this file works out again what the reports say together, whether
and until when the action was approved, every result, every reason and the answer.

It never treats a report as more than a statement: the app's word alone never leads to
*matches*. What is only Keel's word is listed in ``only_keels_word``. Above all, the
approved details are not under the Permit's signature themselves. Their fingerprint is.
"""

from __future__ import annotations

from datetime import datetime, timedelta
import hashlib
from typing import Any

from keel_verifier.outcome_checks import (
    _FIELDS,
    _LIVE_BLOCKERS,
    _UUID,
    ACCOUNT_BASIS,
    CANNOT_BE_CHECKED,
    CUSTOMER_REPORTED,
    DOES_NOT_MATCH,
    INCOMPLETE_READS,
    MATCHES,
    NO_PROFILE,
    NOT_CONFIRMED_YET,
    READ_TIME_TOLERANCE,
    READ_TOOL,
    READER_BLOCKERS,
    RECORD_KIND,
    SOURCE_CLASS,
    WITHOUT_PROFILE_OPEN,
    Unsupported,
    _commitment,
    _identical,
    _profile_of,
    _Refused,
    _valid,
    started_by,
)

SUBJECT = "customer_action"
OWN_APP_RULES_VERSION = "keel.outcome_rules.v3"
REPORT_KIND = "keel.outcome_report.v1"
READ_BY = "customer_app_reader"
#: Keel does not know which machine acted, so it cannot call any reader separate from it.
OWN_APP_RULE = "keel.not_known_which_machine_acted.v1"
RECORD_TIME_TOLERANCE = timedelta(minutes=5)
_CLOCKS = timedelta(seconds=5)
#: The approval ended sooner than the signed decision says. No signed record shows when.
ENDED_SOONER = "ended_sooner"

_KEEL_SENDS = ("keel_sent_it", "made_for_keel_to_send")
_BLOCKERS = frozenset({
    *_KEEL_SENDS, NO_PROFILE, "request_not_shown", "approved_facts_missing", "approved_more_than_once",
    "environment_not_supported", *READER_BLOCKERS, *_LIVE_BLOCKERS,
})
_LINKS = ("free", "taken", "reported_twice", "maybe_sent_by_keel")
_APPROVAL = {"answer", "from", "until", "until_how", "approval_event_digest", "end_event_digest"}
_REPORT_PART = {
    "count", "digest", "result", "received_at", "said_failed", "said_at", "first_done_at", "record", "records_named",
    "names_approved",
}
_REPORT_FIELDS = {
    "kind", "key_id", "project_id", "permit_id", "decision_digest", "report_sequence", "previous_report_digest",
    "reported_by", "outcome_profile", "result", "record", "done_at", "facts", "request_compared", "received_at",
    "sent_by_keel",
}
_MORE_FIELDS = {"approval", "report", "request", "link"}


def _moment(value: Any) -> datetime | None:
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return at if at.tzinfo else None


def _time_result(stated: Any, limits: dict[str, Any], told_at: str | None) -> str:
    """Whether a record was made while the action was approved. ``told_at``: when a reader told Keel of it."""

    at, begin, end, told = (_moment(value) for value in (stated, limits["from"], limits["until"], told_at))
    if at is None or begin is None or cannot_be(at, told):
        return "unclear"
    begin = begin.replace(microsecond=0)
    if at < begin:
        return "unclear" if begin - at <= RECORD_TIME_TOLERANCE else "different"
    if end is None or end - at >= RECORD_TIME_TOLERANCE or (told is not None and told <= end):
        return "same"
    return "unclear" if at - end <= RECORD_TIME_TOLERANCE else "different"


def cannot_be(at: datetime, told: datetime | None) -> bool:
    """A record from after the moment Keel was told of it. No clock is that wrong, so its time says nothing."""

    return told is not None and at - told > RECORD_TIME_TOLERANCE


def _differs(entry: dict[str, Any], stated: Any) -> bool:
    if entry["operator"] == "within":
        return _time_result(stated, entry["approved"], None) == "different"
    return not _identical(stated, entry["approved"])


def what_the_app_says(entries: list[dict[str, Any]], statements: list[dict[str, Any]]) -> dict[str, Any]:
    """Of each fact, over all reports: the last statement that differs from the approved one, or the last one."""

    together: dict[str, Any] = {}
    for entry in entries:
        name, differs = entry["fact"], False
        for statement in statements:
            stated = statement.get(name)
            if stated is not None and (not differs or _differs(entry, stated)):
                together[name], differs = stated, _differs(entry, stated)
    return together


def contradicts(record: dict[str, Any], reports: list[dict[str, Any]]) -> bool:
    """Whether a report behind a reader's check visibly states something else than was approved.

    Ids are commitments under another secret than the reader's, so of them only this shows:
    that two reports name two, and one of them must be wrong.
    """

    mine = [envelope["record"] for envelope in reports[: record["report"]["count"]]]
    for entry in record["facts"]:
        stated = [item["facts"][entry["fact"]] for item in mine if item["facts"].get(entry["fact"]) is not None]
        if entry["operator"] == "equal_commitment":
            if len({item["digest"] for item in stated}) > 1:
                return True
        elif entry["operator"] in ("equal", "within") and any(_differs(entry, value) for value in stated):
            return True
    return any(item["result"] == "failed" for item in mine)


def judge(record: dict[str, Any], profile: dict[str, Any] | None) -> tuple[str, list[str], list[str]]:
    """The answer, its reasons and one result per fact, from the record's own values."""

    results = ["not_checked" for _ in record["facts"]]
    approved, report, source = record["approval"]["answer"], record["report"], record["source"]["class"]

    def ends(answer: str, *reasons: str) -> tuple[str, list[str], list[str]]:
        return answer, list(reasons), results

    said_done = bool(report and report["first_done_at"])
    if approved in ("no", "open"):
        if said_done:
            return ends(DOES_NOT_MATCH, "done_without_approval")
        return ends(NOT_CONFIRMED_YET, "waiting_for_a_person") if approved == "open" else ends(
            CANNOT_BE_CHECKED, "nothing_was_approved")
    if record["blocker"] is not None:
        return ends(CANNOT_BE_CHECKED, record["blocker"])
    if approved != "yes":
        return ends(CANNOT_BE_CHECKED, "approval_not_verified")
    if report is None:
        return ends(NOT_CONFIRMED_YET, "no_report")
    if report["records_named"] > 1:
        return ends(DOES_NOT_MATCH, "reported_two_records")
    if not report["names_approved"]:
        return ends(DOES_NOT_MATCH, "reported_another_record")
    if said_done and _moment(report["first_done_at"]) < _moment(record["approval"]["from"]):
        return ends(DOES_NOT_MATCH, "done_before_approval")
    if record["link"] == "taken":
        return ends(DOES_NOT_MATCH, "already_linked")
    only_said = source == CUSTOMER_REPORTED
    if not only_said:
        read, account = record["read"], record["reader"]["account"]["result"]
        if account == "different" or (account != "same" and read["result"] == "read"):
            return ends(CANNOT_BE_CHECKED, "account_differs")
        if read["result"] != "read":
            return ends(NOT_CONFIRMED_YET, read["result"])
        if profile["environment"]["provider_states_it"] and read["environment"] != record["approved_environment"]:
            return ends(CANNOT_BE_CHECKED, "environment_differs")
    rules = {rule["fact"]: rule for rule in profile["facts"]}
    wrong, open_, unsure = [], [], []
    for index, entry in enumerate(record["facts"]):
        rule, name, found = rules.get(entry["fact"]), entry["fact"], entry["found"]
        if rule is None:
            continue
        if found is None:
            unsure.append(name + "_not_stated")
            continue
        if rule["operator"] == "state":
            means = rule["states"][found]["means"]
            results[index] = "same" if means == "done" else "different" if means == "failed" else "not_final"
            if means != "done":
                (wrong if means == "failed" else open_).append(f"{name}_is_{found}")
            continue
        if rule["operator"] == "within":
            results[index] = _time_result(found, entry["approved"], None if only_said else record["received_at"])
        else:
            results[index] = "same" if _identical(found, entry["approved"]) else "different"
        if results[index] == "different":
            wrong.append(name + "_differs")
        elif results[index] == "unclear":
            unsure.append(name + "_unclear")
    if only_said and report["said_failed"]:
        wrong.append("reported_as_failed")
    if wrong:
        return ends(DOES_NOT_MATCH, *wrong)
    if record["link"] != "free":
        return ends(CANNOT_BE_CHECKED, record["link"])
    if only_said:
        return ends(NOT_CONFIRMED_YET, "only_your_app_says_so")
    if unsure:
        return ends(CANNOT_BE_CHECKED, *unsure)
    return ends(NOT_CONFIRMED_YET, *open_) if open_ else ends(MATCHES)


# ── The shape of a record ───────────────────────────────────────────────────


def _found_fits(rule: dict[str, Any] | None, found: Any) -> bool:
    if found is None:
        return True
    if rule is None:
        return False
    if rule["operator"] == "state":
        return isinstance(found, str) and found in rule["states"]
    return _commitment(found) if rule["operator"] == "equal_commitment" else _valid(found, rule["value"])


def _facts_fit(record: dict[str, Any], profile: dict[str, Any]) -> bool:
    """One entry per fact of the profile, in its order, with an approved value for each that is compared."""

    entries, approval = record["facts"], record["approval"]
    if [entry["fact"] for entry in entries] != [rule["fact"] for rule in (*profile["facts"], *profile["not_compared"])]:
        return False
    rules = {rule["fact"]: rule for rule in profile["facts"]}
    for entry in entries:
        rule, stated = rules.get(entry["fact"]), entry["approved"]
        operator = rule["operator"] if rule else "not_compared"
        if entry["operator"] != operator or not _found_fits(rule, entry["found"]):
            return False
        if operator == "equal":
            fits = _valid(stated, rule["value"])
        elif operator == "equal_commitment":
            fits = _commitment(stated)
        elif operator == "within":
            fits = _identical(stated, {"from": approval["from"], "until": approval["until"]})
        elif operator == "state":
            fits = _identical(stated, sorted(name for name, state in rule["states"].items() if state["means"] == "done"))
        elif operator == "not_compared":
            fits = stated is None
        else:
            raise Unsupported("a comparison this version does not know")
        if not fits:
            return False
    return True


def _reader_fits(record: dict[str, Any], profile: dict[str, Any]) -> bool:
    reader, source, read = record["reader"], record["source"], record["read"]
    if reader.get("separation_rule") != OWN_APP_RULE:
        raise Unsupported("a rule for readers of an app's own actions that this version does not know")
    account = reader["account"]
    known = account["result"] in ("same", "different")
    return (
        set(reader) == {"setup_id", "acting_connection_id", "separation_rule", "environment", "account",
                        "acting_host", "app_can_influence_it"}
        and reader["acting_connection_id"] is None
        and reader["acting_host"] == reader["app_can_influence_it"] == "not_known"
        and bool(_UUID.fullmatch(reader["setup_id"])) and bool(_UUID.fullmatch(source["reader_id"]))
        and source["tool"] == READ_TOOL and reader["environment"] in ("test", "live")
        # Never "separate": nobody knows from what.
        and (source["class"] == SOURCE_CLASS if record["blocker"] not in READER_BLOCKERS else source["class"] is None)
        and (record["blocker"] is not None or reader["environment"] == "test")
        and set(account) == {"expected", "basis", "result"} | ({"found"} if known else set())
        and account["basis"] == ACCOUNT_BASIS and _commitment(account["expected"])
        and (known or account["result"] == "not_read") and known == (read["result"] in ("read", "not_found"))
        and (not known or (_commitment(account["found"])
                           and (account["found"] == account["expected"]) == (account["result"] == "same")))
        and (read["result"] != "read" or _identical(read["account"], account["found"]))
    )


def _well_formed(record: dict[str, Any], profile: dict[str, Any] | None) -> bool:
    subject, read, lookup, blocker = record["subject"], record["read"], record["lookup"], record["blocker"]
    asked = "reader" in record
    was_read = read["result"] == "read"
    started_by(record)
    if blocker is not None and blocker not in _BLOCKERS:
        raise Unsupported("a reason not to compare that this version does not know")
    if profile is not None and profile.get("read_by") != READ_BY:
        return False
    if not (
        set(record) == _FIELDS | _MORE_FIELDS | {"started_by"} | ({"reader"} if asked else set())
        and set(subject) == {"type", "id", "permit_id", "decision_digest", "sent_by_keel"}
        and subject["sent_by_keel"] is False and subject["id"] == subject["permit_id"]
        and set(record["source"]) == {"class", "reader_id", "tool"}
        and set(record["approval"]) == _APPROVAL and record["approval"]["answer"] in ("yes", "no", "open", "not_proven")
        and (record["report"] is None or set(record["report"]) == _REPORT_PART)
        and set(record["request"]) == {"fingerprint", "compared"}
        and record["request"]["compared"] in (None, "keel_kept_request", "app_showed_request")
        # Nothing is compared with a request that nobody showed.
        and (not record["facts"] or record["request"]["compared"] is not None)
        and record["link"] in _LINKS and record["already_linked"] is (record["link"] == "taken")
        and record["fact_profile"] is None and record["members"] is None and record["window"] is None
        and type(record["check_sequence"]) is int
        and (profile is not None or blocker in (NO_PROFILE, *_KEEL_SENDS)) and (blocker != NO_PROFILE or profile is None)
        and record["semantic_id"] == (profile["action"] if profile else None)
        and record["does_not_establish"] == (profile["does_not_establish"] if profile else WITHOUT_PROFILE_OPEN)
        and set(read) == {"result", "complete", "read_at", "environment", "account"} and read["complete"] is was_read
        and (read["read_at"] is None) == (not was_read)
        and all(set(entry) == {"fact", "operator", "approved", "found", "result"} for entry in record["facts"])
        and (not record["facts"] or (profile is not None and _facts_fit(record, profile)))
    ):
        return False
    if not asked:
        # Only the app's word, or not even that. Nobody was asked.
        return (
            _identical(record["source"], {"class": CUSTOMER_REPORTED, "reader_id": None, "tool": None})
            and read["result"] == "not_attempted" and read["environment"] is None and read["account"] is None
            and lookup is None and record["received_at"] is None and record["approved_environment"] is None
            and blocker not in READER_BLOCKERS and (not record["facts"] or record["report"] is not None)
            # What the app states cannot be left out, or a difference would be too.
            and (bool(record["facts"]) or not (record["report"] and blocker is None and record["approval"]["answer"] == "yes"))
        )
    if profile is None or not _reader_fits(record, profile):
        return False
    if blocker is not None:
        return (read["result"] == "not_attempted" and lookup is None and record["received_at"] is None
                and read["environment"] is None and read["account"] is None
                and all(entry["found"] is None for entry in record["facts"]))
    states_it = profile["environment"]["provider_states_it"]
    return (
        bool(record["facts"]) and record["report"] is not None and record["received_at"] is not None
        and record["approved_environment"] in profile["environment"]["allowed"]
        and set(lookup) == {"kind", "by", "id"} and _commitment(lookup["id"])
        and (lookup["kind"], lookup["by"]) == (profile["lookup"]["kind"], profile["lookup"]["by"])
        and (was_read or (read["result"] in INCOMPLETE_READS and read["environment"] is None and read["account"] is None
                          and all(entry["found"] is None for entry in record["facts"])))
        and (not was_read or ((read["environment"] in ("test", "live") if states_it else read["environment"] is None)
                              and _commitment(read["account"])))
    )


# ── The signed records behind it ────────────────────────────────────────────


def reports_that_hold(
    envelopes: Any, *, project_id: str, decision: dict[str, Any], key_for: Any, signed: Any, times: Any
) -> list[dict[str, Any]]:
    """Every report of this Permit, as an unbroken signed chain, or :class:`_Refused`."""

    if not isinstance(envelopes, list):
        raise _Refused("The pack does not say what the app reported.")
    previous, earlier = None, None
    for position, envelope in enumerate(envelopes, start=1):
        record = envelope.get("record") if isinstance(envelope, dict) else None
        if not isinstance(record, dict) or not signed(envelope, key_for(record.get("key_id"), record.get("received_at"))):
            raise _Refused(f"Report {position} has no valid Keel signature.")
        if record.get("kind") != REPORT_KIND:
            raise _Refused(f"Report {position} is of a kind this version cannot judge.", "unsupported")
        received = times(record.get("received_at"))
        if not (
            set(record) == _REPORT_FIELDS and record["result"] in ("done", "failed") and isinstance(record["facts"], dict)
            and record["sent_by_keel"] is False and received is not None
            and (record["record"] is None or _commitment(record["record"]))
            and (record["done_at"] is None or times(record["done_at"]) is not None)
        ):
            raise _Refused(f"Report {position} is not a report this verifier can read.")
        if (record["report_sequence"], record["previous_report_digest"]) != (position, previous) or (
            earlier is not None and received < earlier
        ):
            raise _Refused(f"The chain of reports is broken at report {position}.")
        if (
            record["project_id"] != project_id or record["permit_id"] != decision["canonical_payload"]["permit_id"]
            or record["decision_digest"] != "sha256:" + decision["binding_canonical_hash"]
        ):
            raise _Refused(f"Report {position} belongs to another Permit.")
        previous, earlier = envelope["digest"], received
    return envelopes


def _said_together(envelopes: list[dict[str, Any]]) -> dict[str, Any] | None:
    """All but ``names_approved``, which only Keel can say: a report holds the provider's id as a commitment."""

    if not envelopes:
        return None
    records = [envelope["record"] for envelope in envelopes]
    named = [record["record"] for record in records if record["record"] is not None]
    last = records[-1]
    return {
        "count": len(records), "digest": envelopes[-1]["digest"], "result": last["result"],
        "received_at": last["received_at"], "said_failed": any(record["result"] == "failed" for record in records),
        "said_at": sorted({record["done_at"] for record in records if record["done_at"] is not None},
                          key=lambda at: (_moment(at), at)),
        "first_done_at": next((record["received_at"] for record in records if record["result"] == "done"), None),
        "record": named[-1] if named else None, "records_named": len({item["digest"] for item in named}),
    }


def revocation_that_holds(end: Any, *, project_id: str, permit_id: str, key_for: Any) -> tuple[str, str]:
    """``(when, digest)`` of the signed end of this Permit, or :class:`_Refused`."""

    from keel_verifier.verifier import _canonical_json_bytes, _permit_revoked_schema_error, _verify_ed25519

    try:
        event = end["revocation_event"]
        unsigned = {name: value for name, value in event.items() if name != "signature"}
        digest = hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest()
        key = key_for(end["issuer_key_id"], event["revoked_at"])
        holds = (
            _permit_revoked_schema_error(event) == (None, None) and event["effective_at"] == event["revoked_at"]
            and event["permit_id"] == permit_id and event["project_id"] == project_id
            and bool(key) and _verify_ed25519(key, digest.encode("ascii"), event["signature"])
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        holds = False
    if not holds:
        raise _Refused("The signed end of this Permit did not verify.")
    return event["revoked_at"], "sha256:" + digest


def approval_that_holds(event: Any, *, payload: dict[str, Any], key: str, times: Any) -> tuple[str, str]:
    """``(when, digest)`` of a person's signed approval of this Permit, or :class:`_Refused`."""

    from keel_verifier.verifier import _canonical_json_bytes, _verify_ed25519
    import rfc8785

    try:
        unsigned = {name: value for name, value in event.items() if name != "signature"}
        at, issued = times(event["decision_at"]), times(payload["issued_at"])
        holds = (
            event["permit_id"] == payload["permit_id"] and event["project_id"] == payload["project_id"]
            and (event["event_type"], event["from_decision"], event["to_decision"])
            == ("permit.challenge_approved", "challenge", "allow")
            and at is not None and issued is not None and issued <= at
            and _verify_ed25519(
                key, hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest().encode("ascii"), event["signature"])
        )
        digest = "sha256:" + hashlib.sha256(rfc8785.dumps(event)).hexdigest()
    except (AttributeError, KeyError, TypeError, ValueError):
        holds = False
    if not holds:
        raise _Refused("The approval by a person did not verify.")
    return event["decision_at"], digest


def _approval_fits(
    record: dict[str, Any], payload: dict[str, Any], approved: tuple[str, str] | None, end: tuple[str, str] | None, times: Any
) -> bool:
    """The approval a check states, against the signed decision, a person's approval and the signed end."""

    stated, made = record["approval"], times(record["recorded_at"])
    decided, answer = payload["decision"], stated["answer"]
    digest = stated["approval_event_digest"]
    if decided == "allow":
        fits, start = answer in ("yes", "not_proven") and digest is None, payload["issued_at"]
    elif decided == "challenge":
        start = approved[0] if approved else None
        if answer == "yes":
            fits = approved is not None and digest == approved[1]
        else:
            # An approval from before the check cannot be left out.
            fits = digest is None and (answer == "not_proven" or approved is None or times(approved[0]) > made - _CLOCKS)
    else:
        fits, start = answer == "no" and digest is None, None
    if not fits:
        return False
    if answer != "yes":
        return all(stated[name] is None for name in _APPROVAL - {"answer"})
    limit = times(payload["expires_at"]) if payload.get("expires_at") else None
    if stated["until_how"] == ENDED_SOONER:
        # Only Keel's word, and it can only take time away.
        until = times(stated["until"])
        if until is None or (limit is not None and until >= limit) or stated["end_event_digest"] is not None:
            return False
        limit = until
    cut_short = end is not None and (limit is None or times(end[0]) < limit)
    if stated["end_event_digest"] is not None:
        until_fits = (cut_short and stated["until_how"] == "revoked" and stated["end_event_digest"] == end[1]
                      and times(stated["until"]) == times(end[0]))
    else:
        until_fits = (
            # Nor can an end from before it.
            not (cut_short and times(end[0]) < made - _CLOCKS)
            and stated["until_how"] in ((ENDED_SOONER, "expires") if limit else (None,))
            and (times(stated["until"]) if stated["until"] else None) == limit
        )
    return until_fits and times(stated["from"]) is not None and times(stated["from"]) == times(start)


def own_check(
    envelope: Any, name: str, *, project_id: str, permit_id: Any, decision: dict[str, Any],
    approved: tuple[str, str] | None, end: tuple[str, str] | None, reports: list[dict[str, Any]],
    key_for: Any, signed: Any, times: Any, place: tuple[int, str | None] | None,
) -> dict[str, Any]:
    """The record of one check of what the app did, once everything about it holds.

    ``decision``, ``approved``, ``end`` and ``reports`` are already verified.
    """

    payload = decision["canonical_payload"]
    record = envelope.get("record") if isinstance(envelope, dict) else None
    if not isinstance(record, dict) or not signed(envelope, key_for(record.get("key_id"), record.get("recorded_at"))):
        raise _Refused(f"{name} has no valid Keel signature.")
    subject = record.get("subject")
    if (
        record.get("kind") != RECORD_KIND or record.get("rules_version") != OWN_APP_RULES_VERSION
        or not isinstance(subject, dict) or subject.get("type") != SUBJECT
    ):
        raise _Refused(f"{name} is of a kind this version cannot judge.", "unsupported")
    try:
        profile = _profile_of(record)
        if not _well_formed(record, profile):
            raise ValueError
        # Only a check that asked nobody has no time of an answer.
        moments = [times(record[at]) for at in ("requested_at", "received_at", "recorded_at")
                   if at != "received_at" or record[at] is not None]
        if None in moments or moments != sorted(moments):
            raise _Refused(f"{name} has impossible times.")
        if place is not None and (record["check_sequence"], record["previous_check_digest"]) != place:
            raise _Refused(f"The chain of checks is broken at {name[0].lower() + name[1:]}.")
        if (
            record["project_id"] != project_id or subject["permit_id"] != payload["permit_id"] or subject["id"] != permit_id
            or subject["decision_digest"] != "sha256:" + decision["binding_canonical_hash"]
            or record["request"]["fingerprint"] != payload.get("request_fingerprint")
        ):
            raise _Refused(f"{name} belongs to another Permit.")
        if profile is not None and payload.get("action_name") not in profile["asked_as"]["action_names"]:
            raise _Refused(f"{name} is about another action than the Permit.")
        if payload.get("exact_action") is not None and record["blocker"] not in _KEEL_SENDS:
            raise _Refused(f"{name} takes an action that Keel was to send for one of the app's own.")
        if not _approval_fits(record, payload, approved, end, times):
            raise _Refused(f"{name} states another approval than the signed records.")
        _reports_fit(record, name, reports, moments[-1], times)
        if record["source"]["class"] is not None and record["read"]["result"] == "read":
            read_at = times(record["read"]["read_at"])
            if read_at is None or not moments[0] - READ_TIME_TOLERANCE <= read_at <= moments[1] + READ_TIME_TOLERANCE:
                raise _Refused(f"{name} does not say when the provider was read, or states an old read.")
        answer = judge(record, profile)
    except Unsupported as exc:
        raise _Refused(f"{name} uses {exc}.", "unsupported") from exc
    except (ArithmeticError, AttributeError, KeyError, TypeError, ValueError) as exc:
        raise _Refused(f"{name} is not an outcome check this verifier can read.") from exc
    if (record["answer"], record["reasons"], [fact["result"] for fact in record["facts"]]) != answer:
        raise _Refused(f"The answer of {name[0].lower() + name[1:]} does not follow from its own facts.")
    return record


def _reports_fit(
    record: dict[str, Any], name: str, reports: list[dict[str, Any]], recorded: datetime, times: Any
) -> None:
    stated = record["report"]
    count = stated["count"] if stated is not None else 0
    if type(count) is not int or not 0 <= count <= len(reports) or (stated is not None and count == 0):
        raise _Refused(f"{name} rests on a report that is not here.")
    mine, rest = reports[:count], reports[count:]
    together = _said_together(mine)
    if stated is not None and (
        type(stated["names_approved"]) is not bool
        or not _identical({key: value for key, value in stated.items() if key != "names_approved"}, together)
    ):
        raise _Refused(f"{name} states something else than the reports.")
    if rest and times(rest[0]["record"]["received_at"]) < recorded - _CLOCKS:
        raise _Refused(f"{name} leaves out a report that Keel already had.")
    if mine and times(mine[-1]["record"]["received_at"]) > recorded:
        raise _Refused(f"{name} is dated before a report it rests on.")
    if record["source"]["class"] == CUSTOMER_REPORTED and record["facts"]:
        statements = [report["record"]["facts"] for report in mine]
        said = what_the_app_says(record["facts"], statements)
        if set().union(*statements) - {entry["fact"] for entry in record["facts"]} or any(
            not _identical(entry["found"], said.get(entry["fact"])) for entry in record["facts"]
        ):
            raise _Refused(f"{name} states something else than the reports.")


def _beside(record: dict[str, Any], word: dict[str, Any] | None) -> bool:
    """Whether the same reports were held against the same approved facts before a reader was asked."""

    return (
        word is not None and word["report"]["digest"] == record["report"]["digest"]
        and all(
            _identical(mine["approved"], other["approved"])
            for mine, other in zip(record["facts"], word["facts"], strict=True) if mine["operator"] == "equal"
        )
    )


def keels_word(record: dict[str, Any]) -> list[str]:
    said = [
        "that the approved details are those of the request whose fingerprint the Permit signs",
        "that Keel itself sent nothing for this Permit",
        "which key the reports came with, and that the key was used by your app",
        "whether another action in the project holds or names the same outside record",
        "that a report names the approved record, where the two can be compared",
    ]
    if record["approval"]["until_how"] == ENDED_SOONER:
        said.append("that the approval ended when stated, which is sooner than the signed decision says")
    elif record["approval"]["answer"] == "yes":
        said.append("that Keel did not end the approval sooner than the signed records say")
    if "reader" in record:
        said += [
            "that the reader relayed the provider's record truthfully",
            "that the reader could only read, and was not on a host where Keel knows that a connection can act",
        ]
    return said


def verify_own_app_checks(
    entry: dict[str, Any], *, project_id: str, key_for: Any, verify_decision: Any, signed: Any, times: Any,
) -> tuple[str, dict[str, Any]]:
    """Check one pack entry with the checks of one action that the customer's own app ran."""

    from keel_verifier.outcome_checks import summary_of

    summary: dict[str, Any] = {"record_intact": False, "answer_recorded": None, "checks": 0, "subject": SUBJECT}

    def failed(reason: str, coverage: str = "invalid") -> tuple[str, dict[str, Any]]:
        return coverage, {**summary, "error": reason}

    decision, checks, event = entry.get("decision"), entry.get("checks"), entry.get("approval")
    if not isinstance(decision, dict) or not isinstance(checks, list) or not checks:
        return failed("The entry has no signed decision or no checks.")
    if entry.get("attempt") is not None:
        return failed("The entry holds a dispatch attempt for something Keel did not send.")
    if entry.get("chain_length") != len(checks):
        return failed("The entry's stated number of checks differs from the checks it holds.")
    key = verify_decision(decision)
    if not key:
        return failed("The decision these checks belong to did not verify.")
    payload = decision["canonical_payload"]
    if payload.get("is_dry_run") is True:
        return failed("The decision these checks belong to was only a test of the rules.")
    previous, word = None, None
    try:
        approved = approval_that_holds(
            event.get("signed_event") if isinstance(event, dict) else None, payload=payload, key=key, times=times,
        ) if event is not None else None
        end = revocation_that_holds(
            entry["end_event"], project_id=project_id, permit_id=payload["permit_id"], key_for=key_for,
        ) if entry.get("end_event") is not None else None
        reports = reports_that_hold(
            entry.get("reports"), project_id=project_id, decision=decision, key_for=key_for, signed=signed, times=times)
        for position, envelope in enumerate(checks, start=1):
            record = own_check(
                envelope, f"Check {position}", project_id=project_id, permit_id=entry.get("id"), decision=decision,
                approved=approved, end=end, reports=reports, key_for=key_for, signed=signed, times=times,
                place=(position, previous),
            )
            previous = envelope["digest"]
            if record["facts"] and record["source"]["class"] == CUSTOMER_REPORTED:
                word = record
            elif record["read"]["result"] != "not_attempted" and not _beside(record, word):
                raise _Refused(f"Check {position} leaves out what the app itself reported about the approved facts.")
    except _Refused as exc:
        return failed(exc.reason, exc.coverage)
    records = [check["record"] for check in checks]
    if [record["recorded_at"] for record in records] != [
        record["recorded_at"] for record in sorted(records, key=lambda record: times(record["recorded_at"]))
    ]:
        return failed("The checks are not in the order they were made.")
    counted = checks[-1]["record"]["report"]
    return "signed", {
        **summary, **summary_of(records, times), "sent_by_keel": False, "reports": len(reports),
        "reports_after_the_last_check": len(reports) - (counted["count"] if counted else 0),
    }


def part_of_a_rollup(record: dict[str, Any] | None) -> dict[str, Any]:
    """What a job or tree must say about when this ran: a reader's time first, else the app's own."""

    report = record["report"] if record is not None else None
    if report is None:
        report = {"count": 0, "first_done_at": None, "said_at": []}
    read = None
    if record is not None and record["source"]["class"] != CUSTOMER_REPORTED:
        read = next((entry["found"] for entry in record["facts"] if entry["operator"] == "within"), None)
    said = report["said_at"][-1] if report["first_done_at"] is not None and report["said_at"] else None
    return {
        "report_count": report["count"], "said_done": report["first_done_at"] is not None,
        "said_at": report["said_at"], "ran_at": read or said,
        "ran_at_from": "reader" if read else "app" if said else None,
        "known_at": record["received_at"] if read else None,
    }


__all__ = ["OWN_APP_RULES_VERSION", "SUBJECT", "cannot_be", "contradicts", "judge", "own_check", "part_of_a_rollup", "verify_own_app_checks"]
