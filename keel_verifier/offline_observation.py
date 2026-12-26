"""Read one ``keel.offline_observation.v1`` record: Keel's signed note that it accepted a site decision.

An offline observation is history. Keel signs it when a site enforcer's journal entry comes home and is
accepted. It records the site's answer, never a Keel decision, and it authorizes nothing online.

This reader checks what one record and its inputs can show on their own:

* the record: Keel's signature, by a pinned Permit key active at acceptance, over a well-formed payload;
* the lease, when its bundle is supplied: the lease verifies (``offline.lease.v1`` rules) and the record
  names it (digest, id, project, epoch, enforcer, agent);
* the journal entry, when supplied: the enforcer's signature under the lease, the entry digest the record
  names, and the same sequence, decision, reason, site and time bounds;
* the rules, given lease and entry: the holder proof, the lease's time, the tool pins and a replay of the
  lease's policy that needs no history.

It does not check what only the whole journal shows: continuity of the chain, rate history and
accounting. Those require the journal export (``keel-verify offline``), and the result says so. The
lease's current revocation status is unknown from a record alone, and execution is never checked.

A record may carry keel-permit's decision context v2 (mode offline) inside its signed payload. It must
say what the record says, and with the lease, name the lease's key, policy and anchor. Without it the
context was not recorded; nothing is inferred.

Input: the signed record ``{payload, signature}``, keel-api's read view (``{..., "record": {...}}``), or
``{"observation": <record or view>, "lease": <lease bundle>, "entry": <journal entry envelope>}`` with
``lease`` and ``entry`` optional.
"""

from __future__ import annotations

import binascii
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature

from . import decision_mode
from .decision_context import CONTEXT_V2, present_context_v2, valid_context_v2
from .inspection import digest, signed_payload
from .offline import (
    _MALFORMED,
    MAX_SEQUENCE,
    POLICY_REASONS,
    Finding,
    _holder_proof,
    _int,
    _issuer_key,
    _check_schema_readable,
    _grant_tools,
    _replay,
    _text,
    interoperable,
    repeats_an_argument,
    signed_entry,
    verify_lease,
)

OBSERVATION_TYPE = "keel.offline_observation.v1"
OBSERVATION_PURPOSE = "offline_observation"
OBSERVATION_CLAIM = "offline.observation.v1"
OBSERVED_STATUS = "offline_observed"
ACTION_DECISIONS = ("allow", "deny", "review", "throttle")
CHARGE_KINDS = ("settled", "none", "accounted_at_close")
HOLDER_PROOF = ("verified", "unverified")
FIELDS = frozenset({
    "type", "purpose", "id", "project", "source", "lease_id", "lease_digest", "sequence", "entry_digest",
    "status", "observed_decision", "reason", "holder", "holder_proof", "enforcer", "site", "epoch",
    "site_time", "accepted_at", "charge", "execution", "issuer_key_id",
})
# keel-permit decision context v2 (743b6aa), signed inside the payload. Absent on legacy records: their
# context is "not recorded", never inferred.
OPTIONAL_FIELDS = frozenset({"decision_context"})
EFFECTIVE_RESULT = {"allow": "allowed_by_site_under_lease", "deny": "refused_by_site",
                    "review": "refused_offline", "throttle": "refused_offline"}
ACCOUNTING = {"settled": "counted", "accounted_at_close": "accounted_at_close", "none": "not_counted"}
_REASON = re.compile(r"^[a-z0-9][a-z0-9_.:-]*$")
_TIMESTAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$")
REQUIRES_JOURNAL = ("continuity", "rate_history", "accounting")
DECISION_CONTEXT_NOT_RECORDED = decision_mode.context_statement("not_recorded")
RESULT_TEXT = dict(decision_mode.presentation()["offline_result_text"])


class ObservationFinding(Exception):
    def __init__(self, verdict: str, code: str, message: str) -> None:
        super().__init__(message)
        self.verdict, self.code, self.message = verdict, code, message


def _require(condition: bool, code: str, message: str, verdict: str = "disproved") -> None:
    if not condition:
        raise ObservationFinding(verdict, code, message)


def split_input(document: Any) -> tuple[Any, Any, Any]:
    """Return ``(record, lease_bundle, entry)`` from any accepted input shape."""

    if not isinstance(document, Mapping):
        raise ValueError("offline observation input must be a JSON object")
    lease = entry = None
    if "observation" in document:
        lease, entry = document.get("lease"), document.get("entry")
        document = document["observation"]
        if not isinstance(document, Mapping):
            raise ValueError("observation must be a JSON object")
    if "record" in document and "payload" not in document:
        document = document["record"]
    return document, lease, entry


def check_record(record: Any, resolve_key) -> dict[str, Any]:
    """Check Keel's signed observation record. ``resolve_key(key_id, accepted_at_ms)`` returns the base64
    public key of the pinned Keel Permit key with that id active then, or None. Raises ``ObservationFinding``."""

    return _check_record(record, resolve_key)


def _check_record(record: Any, keys) -> dict[str, Any]:
    _require(isinstance(record, Mapping) and set(record) == {"payload", "signature"}
             and isinstance(record["payload"], Mapping),
             "OFFLINE_OBSERVATION_MALFORMED", "observation is not a signed {payload, signature} record")
    payload = record["payload"]
    _require(payload.get("type") == OBSERVATION_TYPE, "OFFLINE_OBSERVATION_PROFILE",
             f"record type is not {OBSERVATION_TYPE}")
    fields = set(payload)
    _require(FIELDS <= fields <= FIELDS | OPTIONAL_FIELDS, "OFFLINE_OBSERVATION_FIELDS",
             f"observation fields differ from {OBSERVATION_TYPE}: missing {sorted(FIELDS - fields)}, "
             f"unknown {sorted(fields - FIELDS - OPTIONAL_FIELDS)}")
    _require(_int(payload["accepted_at"], minimum=1), "OFFLINE_OBSERVATION_MALFORMED",
             "accepted_at must be a positive integer (milliseconds)")
    key = (keys(payload["issuer_key_id"], payload["accepted_at"]) if callable(keys)
           else _issuer_key(keys, payload["issuer_key_id"], payload["accepted_at"]))
    _require(key is not None, "OFFLINE_OBSERVATION_SIGNER_UNVERIFIED",
             f"record names signer {payload['issuer_key_id']!r}, which is not a pinned Keel key active when the "
             "record was accepted", verdict="insufficient_evidence")
    try:
        signed_payload(dict(record), key, OBSERVATION_TYPE)
    except (InvalidSignature, ValueError, binascii.Error):
        raise ObservationFinding("disproved", "OFFLINE_OBSERVATION_SIGNATURE_INVALID",
                       "record signature does not verify against the named Keel key") from None
    time = payload["site_time"]
    charge = payload["charge"]
    decision = payload["observed_decision"]
    _require(
        payload["purpose"] == OBSERVATION_PURPOSE and payload["status"] == OBSERVED_STATUS
        and payload["execution"] == "not_checked" and decision in ACTION_DECISIONS
        and payload["holder_proof"] in HOLDER_PROOF
        and all(_text(payload[name]) for name in ("id", "project", "lease_id", "enforcer"))
        and _int(payload["sequence"], minimum=1) and payload["sequence"] <= MAX_SEQUENCE
        and _int(payload["epoch"], minimum=1)
        and payload["source"] == f"offline/{payload['lease_id']}/{payload['sequence']}"
        and isinstance(payload["lease_digest"], str) and isinstance(payload["entry_digest"], str)
        and (payload["reason"] is None or isinstance(payload["reason"], str))
        and isinstance(time, Mapping) and set(time) == {"lower", "upper"}
        and all(bound is None or _int(bound, minimum=1) for bound in time.values())
        and (time["lower"] is None or time["upper"] is None or time["lower"] <= time["upper"])
        and isinstance(charge, Mapping) and set(charge) == {"kind", "calls", "ledger_event_id"}
        and charge["kind"] in CHARGE_KINDS,
        "OFFLINE_OBSERVATION_MALFORMED", "observation payload is malformed")
    settled = charge["kind"] == "settled"
    _require(
        (charge["calls"] == 1 and _text(charge["ledger_event_id"]) and decision == "allow") if settled
        else (charge["calls"] == 0 and charge["ledger_event_id"] is None
              and (decision == "allow" or charge["kind"] == "none")),
        "OFFLINE_OBSERVATION_CHARGE", "observation's charge does not fit its decision")
    if "decision_context" in payload:
        _check_context(payload)
    return dict(payload)


def _epoch_ms(value: Any) -> int | None:
    """Exact milliseconds since the epoch for a schema timestamp with no precision below a millisecond."""

    match = _TIMESTAMP.match(value) if isinstance(value, str) else None
    if match is None:
        return None
    fraction = (match.group(2) or "").ljust(9, "0")
    if fraction[3:].strip("0"):
        return None
    moment = datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return int(moment.timestamp()) * 1000 + int(fraction[:3])


def _check_context(payload: Mapping[str, Any]) -> None:
    """The signed v2 block must be valid for an offline observation and say what the record says."""

    context = payload["decision_context"]
    _require(valid_context_v2(context, mode="offline") and context["record_purpose"] == OBSERVATION_PURPOSE,
             "OFFLINE_OBSERVATION_CONTEXT_INVALID",
             f"decision_context is not a valid offline {CONTEXT_V2} block")
    decision = payload["observed_decision"]
    evaluated, authority, status = context["evaluated_by"], context["authority"], context["status"]
    reference = authority["reference"]
    time = context["time"]
    bounds = payload["site_time"]
    if bounds["lower"] is None and bounds["upper"] is None:
        decision_time_ok = time["decision"] == {"kind": "unknown"}
    else:
        reported = time["decision"]
        decision_time_ok = (reported["kind"] == "site_reported_bounds"
                            and all(_epoch_ms(reported[name]) == bounds[bound] if bounds[bound] is not None
                                    else name not in reported
                                    for name, bound in (("not_before", "lower"), ("not_after", "upper"))))
    reason = payload["reason"]
    expected_reason = reason if isinstance(reason, str) and len(reason) <= 128 and _REASON.match(reason) else None
    _require(
        evaluated["enforcer_id"] == payload["enforcer"] and evaluated["site"] == payload["site"]
        and reference["lease_id"] == payload["lease_id"]
        and reference["lease_digest"] == f"sha256:{payload['lease_digest']}"
        and reference.get("lease_epoch") == payload["epoch"]
        and status["disposition"] == decision and status["effective_result"] == EFFECTIVE_RESULT[decision]
        and status.get("reason") == expected_reason
        and status["accounting"] == ACCOUNTING[payload["charge"]["kind"]]
        and context["approval"]["source"] == ("within_lease" if decision == "allow" else "refused")
        and _epoch_ms(time["recorded_at"]) == payload["accepted_at"] and decision_time_ok,
        "OFFLINE_OBSERVATION_CONTEXT_MISMATCH",
        "decision_context names a different enforcer, site, lease, decision, reason, accounting or time than "
        "the record")


def _check_lease(observation: Mapping[str, Any], bundle: Any, keys: list) -> dict[str, Any]:
    result = verify_lease(bundle, keys)
    lease = result.get("lease")
    if lease is None or result["verdict"] == "disproved":
        raise ObservationFinding(result["verdict"], result["reason_code"], result["message"])
    _require(digest(bundle["lease"]) == observation["lease_digest"] and lease["id"] == observation["lease_id"]
             and lease["project"] == observation["project"] and lease["epoch"] == observation["epoch"]
             and lease["enforcer"] == observation["enforcer"] and lease["holder"] == observation["holder"],
             "OFFLINE_OBSERVATION_LEASE_MISMATCH",
             "observation names a different lease, project, epoch, enforcer or agent")
    context = observation.get("decision_context")
    if context is not None:
        _require(context["authority"]["key_id"] == lease["issuer_key_id"]
                 and context["policy_reference"]["policy_digest"] == f"sha256:{lease['policy']}"
                 and context["anchor"]["kind"] == lease["anchor"],
                 "OFFLINE_OBSERVATION_CONTEXT_MISMATCH",
                 "decision_context names a different lease key, policy or anchor than the lease")
    if result["verdict"] != "supported":
        raise ObservationFinding(result["verdict"], result["reason_code"], result["message"])
    return lease


def _check_entry(observation: Mapping[str, Any], lease: Mapping[str, Any], envelope: Any) -> dict[str, Any]:
    try:
        entry = signed_entry(envelope, lease["enforcer_key"])
    except (*_MALFORMED, InvalidSignature, RecursionError):
        raise ObservationFinding("disproved", "OFFLINE_OBSERVATION_ENTRY_SIGNATURE_INVALID",
                       "journal entry is not signed by the lease's enforcer key") from None
    _comparable(entry is not None)
    _require(digest(envelope) == observation["entry_digest"], "OFFLINE_OBSERVATION_ENTRY_DIGEST",
             "journal entry is not the entry the observation names")
    _require(entry.get("lease_id") == lease["id"] and entry["enforcer"] == lease["enforcer"]
             and entry["holder"] == lease["holder"]
             and entry["epoch"] == lease["epoch"] and entry["lease_policy"] == lease["policy"]
             and entry["edge_digest"] == lease["edge_digest"] and entry.get("site") == lease["site"]
             and entry.get("anchor") == lease["anchor"] and entry["provenance"] == "agent_reported",
             "OFFLINE_OBSERVATION_ENTRY_IDENTITY",
             "journal entry names a different lease, enforcer, agent, epoch, policy, site or anchor")
    reason = entry.get("reason")
    bounds = {name: value if type(value) is int and value > 0 else None
              for name, value in (("lower", entry.get("lower_time")), ("upper", entry.get("upper_time")))}
    _require(entry["sequence"] == observation["sequence"] and entry["decision"] == observation["observed_decision"]
             and (None if reason is None else str(reason)[:64]) == observation["reason"]
             and entry.get("site") == observation["site"] and bounds == dict(observation["site_time"])
             and (entry.get("proof_valid") is True) == (observation["holder_proof"] == "verified"),
             "OFFLINE_OBSERVATION_ENTRY_MISMATCH",
             "observation misreports the entry's sequence, decision, reason, site, time or holder proof")
    return entry


def _throttle_possible(lease: Mapping[str, Any], request: Mapping[str, Any], index: Any, tools: Any) -> bool:
    """Could rule ``index`` throttle this request under some rate history?

    Replays the signed policy, windows unchanged, under the least history that trips that rule: its
    limit of allows exactly its window before the request. Every rate window counts that one history, so
    a longer window counts at least what a shorter one does. An earlier matching throttle rule trips under
    every history that trips this one exactly when it trips under this one; a rule with no limit or no
    window throttles under any history, so it trips under the empty one.
    """

    from .inspection_offline import PRODUCT, outcome
    from .offline import LEASE_V2, _arguments, _arguments_valid, _outside_grant

    policy = lease["offline_policy"]
    named = [rule for rule in policy["rules"] if rule.get("index") == index and rule.get("action") == "throttle"]
    if len(named) != 1 or not _arguments_valid(policy, request) or _outside_grant(lease, request, tools):
        return False
    if lease.get("type") != LEASE_V2 and repeats_an_argument(request):
        return False
    limit, window = named[0].get("limit", 0), named[0].get("window_ms", 0)
    unconditional = limit <= 0 or window <= 0
    decision, rule = outcome(policy, request, _arguments(request),
                             lambda span: 0 if unconditional or span < window else limit, profile=PRODUCT)
    return decision == "throttle" and rule is not None and rule.get("index") == index


def _not_reproduced(message: str) -> ObservationFinding:
    """A refusal gives nobody anything, so one that cannot be reproduced is not confirmed, and not disproved."""

    return ObservationFinding("insufficient_evidence", "OFFLINE_OBSERVATION_REFUSAL_NOT_REPRODUCED", message)


def _comparable(alike: bool) -> None:
    if not alike:
        raise ObservationFinding("insufficient_evidence", "OFFLINE_OBSERVATION_NOT_REPLAYABLE",
                                 "the site and this verifier may read this request differently, so the decision "
                                 "was not checked; this is not a sign of tampering")


def _check_rules(observation: Mapping[str, Any], lease: Mapping[str, Any], edge: Any, entry: Mapping[str, Any]) -> str:
    """Replay what needs no history. Returns the message for a supported result."""

    kind = entry["decision"]
    request = entry.get("request")
    tools = _grant_tools(lease, edge)
    proof = None
    if request is not None:
        try:
            proof = _holder_proof(request, lease)
        except (*_MALFORMED, InvalidSignature):
            _comparable(interoperable(request) or entry.get("proof_valid") is not True)
            _require(entry.get("proof_valid") is False and kind != "allow", "OFFLINE_OBSERVATION_HOLDER_PROOF",
                     "entry reports an invalid holder proof as valid")
        else:
            _comparable(interoperable(request) or entry.get("proof_valid") is not False)
            _require(entry.get("proof_valid") is True and proof == entry.get("request_digest"),
                     "OFFLINE_OBSERVATION_HOLDER_PROOF", "entry misreports the holder proof")
    lower, upper = observation["site_time"]["lower"], observation["site_time"]["upper"]
    reason = entry.get("reason")
    if kind == "allow":
        _require(proof is not None, "OFFLINE_OBSERVATION_HOLDER_PROOF", "entry allows without holder proof")
        _require(lower is not None and upper is not None and lease["not_before"] <= lower
                 and upper < lease["expires"], "OFFLINE_OBSERVATION_TIME_OUTSIDE_LEASE",
                 "entry allows a call outside the lease's time")
        expected, rule, _ = _replay(lease, request, lower, [], tools)
        given = expected == "allow" and rule is not None and rule["index"] == entry.get("rule_index")
        if not given:
            _check_schema_readable(lease, request, "entry")
        _require(given,
                 "OFFLINE_OBSERVATION_DECISION_NOT_GIVEN", "entry allows a call the lease's policy does not allow")
        pins = lease["offline_policy"].get("pins")
        if pins is not None:
            pin = pins[request["record"]]
            _require(entry.get("destination") == pin["destination"]
                     and entry.get("schema_digest") == pin["schema_digest"], "OFFLINE_OBSERVATION_PIN_MISMATCH",
                     f"entry allows {request['record']} without its pinned destination and schema")
        cost = entry.get("cost_usd_micros")
        _require(_int(cost) and cost == lease["prices_usd_micros"][request["record"]],
                 "OFFLINE_OBSERVATION_COST_INVALID", "entry charges a cost other than the lease's price")
        message = ("holder proof, lease time, tool pins and the lease's rules agree with the allow; "
                   "the rate limit needs the journal's history")
        if repeats_an_argument(request):
            message += ("; the call's arguments repeat a name: the rules read the last value, and the tool may "
                        "have read another")
        return message
    if reason not in POLICY_REASONS:
        if kind == "deny":
            return f"refusal for {reason!r} grants nothing; it is not a policy decision and is not replayed"
        raise ObservationFinding("insufficient_evidence", "OFFLINE_OBSERVATION_NOT_REPLAYABLE",
                       f"a {kind} for {reason!r} cannot be replayed from the lease's policy")
    if proof is None or lower is None:
        raise _not_reproduced("entry refuses on policy without a checkable request")
    if kind == "throttle":
        if reason != "rate_exceeded" or not _throttle_possible(lease, request, entry.get("rule_index"), tools):
            raise _not_reproduced("no rate rule of the lease's policy can give this throttle")
        return "a rate rule of the lease's policy can give this throttle; whether it did needs the journal's history"
    expected, rule, expected_reason = _replay(lease, request, lower, [], tools, recorded=reason)
    if not (expected == kind and expected_reason == reason
            and (rule is None or rule["index"] == entry.get("rule_index"))):
        raise _not_reproduced("entry records a refusal the lease's rules do not give as this verifier reads them")
    return "the lease's rules give this refusal"


def _subject(part: str, verdict: str, code: str, message: str) -> dict[str, Any]:
    return {"type": "offline_observation", "id": part, "verdict": verdict, "reason_code": code, "message": message}


def _step(subjects: list, part: str, check, *args) -> Any:
    try:
        value = check(*args)
    except (ObservationFinding, Finding) as finding:
        subjects.append(_subject(part, finding.verdict, finding.code, finding.message))
        return None
    except _MALFORMED as exc:
        subjects.append(_subject(part, "disproved", "OFFLINE_OBSERVATION_MALFORMED", str(exc) or type(exc).__name__))
        return None
    return value


def _aggregate(subjects: list) -> str:
    verdicts = {subject["verdict"] for subject in subjects}
    if "disproved" in verdicts:
        return "disproved"
    return "supported" if verdicts == {"supported"} else "insufficient_evidence"


def verify_offline_observation(document: Any, *, issuer_keys: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Adjudicate ``offline.observation.v1`` for one record and whatever lease and entry come with it."""

    keys = list(issuer_keys)
    record, bundle, envelope = split_input(document)
    subjects: list[dict[str, Any]] = []
    observation = _step(subjects, "record", _check_record, record, keys)
    lease = entry = None
    verified_enforcer = None
    if observation is not None:
        subjects.append(_subject("record", "supported", "OFFLINE_OBSERVATION_SIGNED",
                                 "Keel's signed record that it accepted this site decision"))
        if bundle is None:
            subjects.append(_subject("lease", "insufficient_evidence", "OFFLINE_OBSERVATION_LEASE_NOT_SUPPLIED",
                                     "requires the lease bundle the observation names"))
        else:
            lease = _step(subjects, "lease", _check_lease, observation, bundle, keys)
            if lease is not None:
                # The enforcer named by a lease whose verification is supported (Keel's signature, grant,
                # policy and pins). Never taken from an unverified field.
                verified_enforcer = lease["enforcer"]
                subjects.append(_subject("lease", "supported", "OFFLINE_OBSERVATION_LEASE_MATCHED",
                                         "the lease verifies and the observation names it"))
        if envelope is None:
            subjects.append(_subject("entry", "insufficient_evidence", "OFFLINE_OBSERVATION_ENTRY_NOT_SUPPLIED",
                                     "requires the site enforcer's journal entry the observation names"))
        elif lease is None:
            subjects.append(_subject("entry", "insufficient_evidence", "OFFLINE_OBSERVATION_ENTRY_UNCHECKED",
                                     "the entry is checked only under a verified lease"))
        else:
            entry = _step(subjects, "entry", _check_entry, observation, lease, envelope)
            if entry is not None:
                subjects.append(_subject("entry", "supported", "OFFLINE_OBSERVATION_ENTRY_MATCHED",
                                         "the site enforcer signed the entry the observation names"))
        if entry is not None:
            message = _step(subjects, "rules", _check_rules, observation, lease,
                            bundle["edge"]["payload"], entry)
            if message is not None:
                subjects.append(_subject("rules", "supported", "OFFLINE_OBSERVATION_RULES_REPLAYED", message))
        else:
            subjects.append(_subject("rules", "insufficient_evidence", "OFFLINE_OBSERVATION_RULES_UNCHECKED",
                                     "the rules are replayed only with the lease and its entry"))
    verdict = _aggregate(subjects)
    claim = {
        "name": OBSERVATION_CLAIM,
        "verdict": verdict,
        "subjects": subjects,
        "epistemic_state": {
            **dict.fromkeys(REQUIRES_JOURNAL, "requires_journal_export"),
            "revocation": "current_status_unknown",
            "execution": "not_checked",
            "decision_context": ("recorded" if observation is not None and "decision_context" in observation
                                 else "not_recorded"),
            "authorizes_online": "false",
        },
    }
    summary = None
    if observation is not None:
        summary = {
            "id": observation["id"], "mode": "offline", "observed_decision": observation["observed_decision"],
            "reason": observation["reason"], "tool": ((entry or {}).get("request") or {}).get("record"),
            "lease_id": observation["lease_id"], "sequence": observation["sequence"], "site": observation["site"],
            "enforcer": observation["enforcer"],
            # The entry's signature, under the verified lease's enforcer key, is what attributes the decision.
            "enforcer_verified": verified_enforcer if entry is not None else None,
            "lease_enforcer_verified": verified_enforcer,
            "holder_proof": observation["holder_proof"],
            "site_time": dict(observation["site_time"]), "accepted_at": observation["accepted_at"],
            "charge": dict(observation["charge"]),
            "decision_context": (
                {"status": "recorded", "version": CONTEXT_V2, "mode": "offline",
                 "statement": present_context_v2(observation["decision_context"])}
                if "decision_context" in observation
                else {"status": "not_recorded", "statement": [DECISION_CONTEXT_NOT_RECORDED]}),
        }
    report = {"claims": [claim], "observation": summary}
    report["view"] = render_offline_observation(report)
    return report


def render_offline_observation(report: Mapping[str, Any]) -> list[str]:
    """The person-facing statement: the same verdict words as online, with offline Mode and Boundary lines."""

    claim = report["claims"][0]
    summary = report.get("observation")
    lines: list[str] = []
    if summary is not None:
        action = summary.get("tool") or "action not supplied"
        lines.append(f"Decision   {summary['observed_decision'].upper()} · {action} · "
                     f"{decision_mode.decision_provenance('offline', enforcer_id=summary.get('enforcer_verified'))}")
        lines.append(f"Mode       {decision_mode.mode_label('offline')}")
        lines.append(f"  Result   {RESULT_TEXT[summary['observed_decision']]}")
        context = summary.get("decision_context") or {"statement": [DECISION_CONTEXT_NOT_RECORDED]}
        lines.extend(f"  Context  {line}" for line in context["statement"])
        enforcer = summary.get("lease_enforcer_verified") or decision_mode.ENFORCER_ID_NOT_VERIFIED
        lines.append(f"Site       {summary['site']} · enforcer {enforcer} · lease {summary['lease_id']} "
                     f"· sequence {summary['sequence']}")
        lines.append(f"  Holder   {summary['holder_proof']}")
        lines.append(f"Revocation {decision_mode.revocation_unknown()}")
    lines.append(f"Verdict    {claim['verdict']}")
    for subject in claim["subjects"]:
        mark = "✓" if subject["verdict"] == "supported" else "✗"
        lines.append(f"  {mark} {subject['id']} · {subject['verdict']} · {subject['message']}")
    lines.append(f"Requires journal export  {decision_mode.offline_boundary('requires_journal_export')}")
    # Keel's acceptance is asserted only when its signed record verified; the warning always stands.
    boundary = (decision_mode.offline_boundary("boundary") if summary is not None
                else decision_mode.offline_boundary_without_acceptance())
    lines.append(f"Boundary   {boundary}")
    lines.append(f"  Does not prove  {decision_mode.offline_boundary('does_not_prove')}")
    return lines

