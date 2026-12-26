"""Offline observation vectors: keel-api's keel.offline_observation.v1 record, with its lease and entry.

Run ``python tests/offline_observation_vectors.py`` to regenerate
``tests/vectors/offline_observation/vectors.json``. Keys are the offline fixture seeds. Each case is a
reader input and the verdict, with each part's reason code, that ``offline.observation.v1`` must give.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
for path in (ROOT.parent, ROOT):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import offline_fixtures as fx  # noqa: E402
from keel_verifier import inspection  # noqa: E402

OUT = ROOT / "vectors" / "offline_observation" / "vectors.json"
ACCEPTED = fx.NOT_BEFORE + 3_600_000
OBSERVATION_ID = "7a1d0c2e-0000-4000-8000-00000000ab01"
LEDGER_EVENT = "7a1d0c2e-0000-4000-8000-00000000ab02"


def iso(ms: int) -> str:
    moment = datetime.fromtimestamp(ms // 1000, timezone.utc)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{ms % 1000:03d}Z"


def decision_context(body: dict[str, Any], lease: dict[str, Any]) -> dict[str, Any]:
    """The permit-decision-context-v2 block keel-api signs inside an observation (mode offline)."""

    decision, bounds = body["observed_decision"], body["site_time"]
    if bounds["lower"] is None and bounds["upper"] is None:
        decided: dict[str, Any] = {"kind": "unknown"}
    else:
        decided = {"kind": "site_reported_bounds", "reported_by": "site", "clock_source": "site_clock",
                   **{name: iso(bounds[bound]) for name, bound in (("not_before", "lower"), ("not_after", "upper"))
                      if bounds[bound] is not None}}
    site = lambda value: {"value": value, "reported_by": "site"}  # noqa: E731
    status: dict[str, Any] = {
        "disposition": decision,
        "effective_result": {"allow": "allowed_by_site_under_lease", "deny": "refused_by_site"}.get(
            decision, "refused_offline"),
        "accounting": {"settled": "counted", "accounted_at_close": "accounted_at_close",
                       "none": "not_counted"}[body["charge"]["kind"]],
    }
    if body["reason"] is not None:
        status["reason"] = body["reason"]
    return {
        "context_version": "keel.permit_decision_context.v2", "record_purpose": "offline_observation",
        "mode": "offline",
        "evaluated_by": {"kind": "site_enforcer", "enforcer_id": body["enforcer"], "site": body["site"]},
        "environment": {"deployment_class": site("production"), "project_mode": site("live"),
                        "credential_class": site("unknown")},
        "authority": {"kind": "keel_signed_lease",
                      "reference": {"lease_id": body["lease_id"], "lease_digest": f"sha256:{body['lease_digest']}",
                                    "lease_epoch": body["epoch"]},
                      "issuer": "keel-api", "key_id": lease["issuer_key_id"]},
        "policy_reference": {"policy_digest": f"sha256:{lease['policy']}"},
        "time": {"decision": decided, "recorded_at": iso(body["accepted_at"])},
        "connection": {"path": "lease", "last_contact": {"status": "unknown"}},
        "anchor": {"kind": lease["anchor"]},
        "software": {"component": "site_enforcer", "version": "0.9.0", "digest": "sha256:" + "5" * 64,
                     "assurance": "self_reported", "reported_by": "site"},
        "status": status,
        "approval": {"source": "within_lease" if decision == "allow" else "refused"},
    }


def record(bundle: dict, entry: dict, *, signer: str = "issuer", context: bool = False,
           **changes: Any) -> dict[str, Any]:
    """The record keel-api writes for an accepted entry (app/services/offline_observations.py). With
    ``context`` it carries the signed decision context; ``changes`` apply after it is built."""

    lease, payload = bundle["lease"]["payload"], entry["payload"]
    allow = payload["decision"] == "allow"
    bound = lambda value: value if type(value) is int and value > 0 else None  # noqa: E731
    body: dict[str, Any] = {
        "type": "keel.offline_observation.v1", "purpose": "offline_observation", "id": OBSERVATION_ID,
        "project": lease["project"], "source": f"offline/{lease['id']}/{payload['sequence']}",
        "lease_id": lease["id"], "lease_digest": inspection.digest(bundle["lease"]),
        "sequence": payload["sequence"], "entry_digest": inspection.digest(entry), "status": "offline_observed",
        "observed_decision": payload["decision"], "reason": payload.get("reason"),
        "holder": payload["holder"], "holder_proof": "verified" if payload.get("proof_valid") is True else "unverified",
        "enforcer": payload["enforcer"], "site": payload["site"], "epoch": lease["epoch"],
        "site_time": {"lower": bound(payload.get("lower_time")), "upper": bound(payload.get("upper_time"))},
        "accepted_at": ACCEPTED,
        "charge": {"kind": "settled" if allow else "none", "calls": int(allow),
                   "ledger_event_id": LEDGER_EVENT if allow else None},
        "execution": "not_checked", "issuer_key_id": fx.key_id(signer),
    }
    if context:
        body["decision_context"] = decision_context(body, lease)
    for path, value in changes.items():
        target = body
        *parents, last = path.split("__")
        for part in parents:
            target = target[part]
        if value is _DROP:
            target.pop(last)
        else:
            target[last] = value
    return fx.sign(signer, body)


_DROP = object()


def _scenario():
    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    at = fx.NOT_BEFORE + 10_000
    entries = {
        "allow": journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=at),
        "deny": journal.refuse("deny", "policy_denied", "database.rows.read", {"table": "orders", "row_limit": 80},
                               at=at + 1_000, rule_index=1),
        "review": journal.refuse("review", "pending", "database.rows.read", {"table": "payroll", "row_limit": 5},
                                 at=at + 2_000, rule_index=3),
        "throttle": journal.refuse("throttle", "rate_exceeded", "ticket.create", {"title": "restock"},
                                   at=at + 3_000, rule_index=2),
    }
    return bundle, lease, journal, entries


def _case(name: str, note: str, document: Any, verdict: str, parts: dict[str, str]) -> dict[str, Any]:
    return {"name": name, "note": note, "input": document, "expected": {"verdict": verdict, "parts": parts}}


ALL_OK = {"record": "OFFLINE_OBSERVATION_SIGNED", "lease": "OFFLINE_OBSERVATION_LEASE_MATCHED",
          "entry": "OFFLINE_OBSERVATION_ENTRY_MATCHED", "rules": "OFFLINE_OBSERVATION_RULES_REPLAYED"}


def build() -> dict[str, Any]:
    bundle, lease, journal, entries = _scenario()
    full = lambda kind, **kw: {"observation": record(bundle, entries[kind], **kw), "lease": bundle,  # noqa: E731
                               "entry": entries[kind]}
    cases = [_case(f"{kind}_with_lease_and_entry", f"an accepted {kind}, with its lease and entry", full(kind),
                   "supported", ALL_OK) for kind in ("allow", "deny", "review", "throttle")]
    alone = record(bundle, entries["allow"])
    view = {"id": OBSERVATION_ID, "object": "offline_observation", "status": "offline_observed", "mode": "offline",
            "record": alone}
    missing = {"record": "OFFLINE_OBSERVATION_SIGNED", "lease": "OFFLINE_OBSERVATION_LEASE_NOT_SUPPLIED",
               "entry": "OFFLINE_OBSERVATION_ENTRY_NOT_SUPPLIED", "rules": "OFFLINE_OBSERVATION_RULES_UNCHECKED"}
    cases += [
        _case("record_alone", "a record alone proves only that Keel accepted it", alone,
              "insufficient_evidence", missing),
        _case("read_view", "keel-api's read view carries the record", view, "insufficient_evidence", missing),
    ]
    # A deny the policy does not give: the site refused a call the rules allow.
    wrong = fx.Journal(lease)
    bad_deny = wrong.refuse("deny", "policy_denied", "database.rows.read", {"table": "orders", "row_limit": 10},
                            at=fx.NOT_BEFORE + 10_000, rule_index=1)
    # An allow the policy does not give (row_limit over the deny rule).
    wrong_allow = fx.Journal(lease).allow("database.rows.read", {"table": "orders", "row_limit": 80},
                                          at=fx.NOT_BEFORE + 10_000)
    # A throttle by a rule that cannot throttle this tool.
    wrong_throttle = fx.Journal(lease).refuse("throttle", "rate_exceeded", "database.rows.read",
                                              {"table": "orders", "row_limit": 10},
                                              at=fx.NOT_BEFORE + 10_000, rule_index=2)
    unpinned = fx.Journal(lease).allow("database.rows.read", {"table": "orders", "row_limit": 10},
                                       at=fx.NOT_BEFORE + 10_000, pin={"destination": "https://elsewhere.test/mcp"})
    other_signer = copy.deepcopy(entries["allow"])
    other_signer["signature"] = fx.sign("other", other_signer["payload"])["signature"]
    org_grant_bundle = fx.lease_bundle(fx.lease_payload(edge=fx.grant(named="other")), edge=fx.grant(named="other"))
    org_entry = fx.Journal(org_grant_bundle["lease"]["payload"]).allow(
        "database.rows.read", {"table": "orders", "row_limit": 10}, at=fx.NOT_BEFORE + 10_000)

    def only(kind, part, code, verdict="disproved", **parts):
        expected = dict(ALL_OK)
        expected.update(parts)
        expected[part] = code
        return expected

    # The entry names another lease: every other field matches and the enforcer key signs it.
    def resigned(envelope, **changes):
        payload = {**copy.deepcopy(envelope["payload"]), **changes}
        return fx.sign("enforcer", payload)

    other_lease_entry = resigned(fx.Journal(lease).refuse("deny", "untrusted_time", "database.rows.read",
                                                          {"table": "orders", "row_limit": 10},
                                                          at=fx.NOT_BEFORE + 10_000),
                                 lease_id="7a1d0c2e-0000-4000-8000-0000000000f9")
    swapped = resigned(entries["allow"], lower_time=entries["allow"]["payload"]["upper_time"],
                       upper_time=entries["allow"]["payload"]["lower_time"])

    def throttle_case(rules, attributed):
        rate_lease = fx.lease_bundle(fx.lease_payload(rules=rules))
        throttle = fx.Journal(rate_lease["lease"]["payload"]).refuse(
            "throttle", "rate_exceeded", "ticket.create", {"title": "restock"}, at=fx.NOT_BEFORE + 10_000,
            rule_index=attributed)
        return {"observation": record(rate_lease, throttle), "lease": rate_lease, "entry": throttle}

    ticket = {"field": "action.name", "op": "eq", "value": "ticket.create"}
    allow_rule = fx.RULES[0]
    rate = lambda index, window, limit: {"index": index, "action": "throttle", "window_ms": window,  # noqa: E731
                                         "limit": limit, "condition": ticket}
    cases += [
        _case("entry_names_another_lease", "the entry the record names is signed for another lease",
              {"observation": record(bundle, other_lease_entry), "lease": bundle, "entry": other_lease_entry},
              "disproved", only("deny", "entry", "OFFLINE_OBSERVATION_ENTRY_IDENTITY",
                                rules="OFFLINE_OBSERVATION_RULES_UNCHECKED")),
        _case("record_time_bounds_reversed", "the site's lower time bound is after its upper bound",
              {"observation": record(bundle, swapped), "lease": bundle, "entry": swapped},
              "disproved", {"record": "OFFLINE_OBSERVATION_MALFORMED"}),
        _case("throttle_shadowed_by_a_longer_window", "a 60 s limit-1 rule comes first: whenever the 10 s "
              "limit-1 rule trips, the 60 s rule has already tripped",
              throttle_case([allow_rule, rate(2, 60_000, 1), rate(4, 10_000, 1)], 4), "insufficient_evidence",
              only("throttle", "rules", "OFFLINE_OBSERVATION_REFUSAL_NOT_REPRODUCED")),
        _case("throttle_shadowed_by_an_unconditional_rule", "an earlier rule with no window throttles every call",
              throttle_case([allow_rule, rate(2, 0, 3), rate(4, 10_000, 1)], 4), "insufficient_evidence",
              only("throttle", "rules", "OFFLINE_OBSERVATION_REFUSAL_NOT_REPRODUCED")),
        _case("throttle_after_a_looser_longer_window", "the 60 s rule allows 5, so the 10 s limit-1 rule can trip",
              throttle_case([allow_rule, rate(2, 60_000, 5), rate(4, 10_000, 1)], 4), "supported", ALL_OK),
        _case("throttle_by_an_unconditional_rule", "a rule with no window throttles under any history",
              throttle_case([allow_rule, rate(2, 0, 3), rate(4, 10_000, 1)], 2), "supported", ALL_OK),
    ]
    custodied_edge = fx.grant(named_id=fx.custodied_id())
    custodied_bundle = fx.lease_bundle(fx.lease_payload(edge=custodied_edge), edge=custodied_edge)
    custodied_entry = fx.Journal(custodied_bundle["lease"]["payload"]).allow(
        "database.rows.read", {"table": "orders", "row_limit": 10}, at=fx.NOT_BEFORE + 10_000)
    cases += [
        _case("allow_under_keel_custodied_grant", "the grant names Keel's key by its per-delegator record id",
              {"observation": record(custodied_bundle, custodied_entry, context=True), "lease": custodied_bundle,
               "entry": custodied_entry}, "supported", ALL_OK),
        _case("record_signed_by_another_key", "the record's signature is not by the key it names",
              {"observation": {**alone, "signature": fx.sign("other", alone["payload"])["signature"]}},
              "disproved", {"record": "OFFLINE_OBSERVATION_SIGNATURE_INVALID"}),
        _case("record_names_unknown_key", "the record names a key that is not pinned",
              {"observation": record(bundle, entries["allow"], signer="other")},
              "insufficient_evidence", {"record": "OFFLINE_OBSERVATION_SIGNER_UNVERIFIED"}),
        _case("record_signed_before_its_key", "the key was not active when the record was accepted",
              {"observation": record(bundle, entries["allow"], accepted_at=1_700_000_000_000)},
              "insufficient_evidence", {"record": "OFFLINE_OBSERVATION_SIGNER_UNVERIFIED"}),
        _case("record_claims_a_permit_status", "an observation is never a Permit",
              {"observation": record(bundle, entries["allow"], status="allowed")},
              "disproved", {"record": "OFFLINE_OBSERVATION_MALFORMED"}),
        _case("record_claims_execution", "execution is never checked",
              {"observation": record(bundle, entries["allow"], execution="succeeded")},
              "disproved", {"record": "OFFLINE_OBSERVATION_MALFORMED"}),
        _case("record_with_extra_field", "the field set is fixed",
              {"observation": record(bundle, entries["allow"], authorized=True)},
              "disproved", {"record": "OFFLINE_OBSERVATION_FIELDS"}),
        _case("deny_charged", "only an allow can be charged",
              {"observation": record(bundle, entries["deny"], charge__kind="settled", charge__calls=1,
                                     charge__ledger_event_id=LEDGER_EVENT)},
              "disproved", {"record": "OFFLINE_OBSERVATION_CHARGE"}),
        _case("record_names_another_lease", "the lease digest is not the supplied lease's",
              full("allow", lease_digest="0" * 64), "disproved",
              only("allow", "lease", "OFFLINE_OBSERVATION_LEASE_MISMATCH",
                   entry="OFFLINE_OBSERVATION_ENTRY_UNCHECKED", rules="OFFLINE_OBSERVATION_RULES_UNCHECKED")),
        _case("lease_grant_signer_unverified", "the lease's grant names a signer that is not pinned",
              {"observation": record(org_grant_bundle, org_entry), "lease": org_grant_bundle, "entry": org_entry},
              "insufficient_evidence",
              only("allow", "lease", "OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED",
                   entry="OFFLINE_OBSERVATION_ENTRY_UNCHECKED", rules="OFFLINE_OBSERVATION_RULES_UNCHECKED")),
        _case("entry_not_signed_by_enforcer", "the entry is not the site enforcer's",
              {"observation": record(bundle, other_signer), "lease": bundle, "entry": other_signer}, "disproved",
              only("allow", "entry", "OFFLINE_OBSERVATION_ENTRY_SIGNATURE_INVALID",
                   rules="OFFLINE_OBSERVATION_RULES_UNCHECKED")),
        _case("entry_is_another_entry", "the record names another entry",
              {"observation": record(bundle, entries["allow"]), "lease": bundle, "entry": entries["deny"]},
              "disproved", only("allow", "entry", "OFFLINE_OBSERVATION_ENTRY_DIGEST",
                                rules="OFFLINE_OBSERVATION_RULES_UNCHECKED")),
        _case("record_misreports_decision", "the record says allow; the entry it names is a deny",
              full("deny", observed_decision="allow"), "disproved",
              only("deny", "entry", "OFFLINE_OBSERVATION_ENTRY_MISMATCH", rules="OFFLINE_OBSERVATION_RULES_UNCHECKED")),
        _case("record_misreports_holder_proof", "the record says unverified; the entry's proof is valid",
              full("allow", holder_proof="unverified"), "disproved",
              only("allow", "entry", "OFFLINE_OBSERVATION_ENTRY_MISMATCH", rules="OFFLINE_OBSERVATION_RULES_UNCHECKED")),
        _case("allow_the_policy_does_not_give", "the deny rule applies, yet the site allowed",
              {"observation": record(bundle, wrong_allow), "lease": bundle, "entry": wrong_allow}, "disproved",
              only("allow", "rules", "OFFLINE_OBSERVATION_DECISION_NOT_GIVEN")),
        _case("deny_the_policy_does_not_give", "the rules allow, yet the site denied on policy",
              {"observation": record(bundle, bad_deny), "lease": bundle, "entry": bad_deny}, "insufficient_evidence",
              only("deny", "rules", "OFFLINE_OBSERVATION_REFUSAL_NOT_REPRODUCED")),
        _case("throttle_no_rate_rule_gives", "the named rate rule does not cover this tool",
              {"observation": record(bundle, wrong_throttle), "lease": bundle, "entry": wrong_throttle},
              "insufficient_evidence", only("throttle", "rules", "OFFLINE_OBSERVATION_REFUSAL_NOT_REPRODUCED")),
        _case("allow_without_its_pin", "the allow names a destination other than the tool's pin",
              {"observation": record(bundle, unpinned), "lease": bundle, "entry": unpinned}, "disproved",
              only("allow", "rules", "OFFLINE_OBSERVATION_PIN_MISMATCH")),
    ]
    ctx = lambda kind, **kw: full(kind, context=True, **kw)  # noqa: E731
    ctx_prefix = "decision_context__"
    unbounded = record(bundle, entries["allow"], context=True, site_time__lower=None, site_time__upper=None)
    unbounded["payload"]["decision_context"]["time"]["decision"] = {"kind": "unknown"}
    unbounded = fx.sign("issuer", unbounded["payload"])
    lease_mismatch = lambda: only("allow", "lease", "OFFLINE_OBSERVATION_CONTEXT_MISMATCH",  # noqa: E731
                                  entry="OFFLINE_OBSERVATION_ENTRY_UNCHECKED",
                                  rules="OFFLINE_OBSERVATION_RULES_UNCHECKED")
    cases += [_case(f"{kind}_with_context", f"an accepted {kind} carrying its signed decision context",
                    ctx(kind), "supported", ALL_OK) for kind in ("allow", "deny", "review", "throttle")]
    cases += [
        _case("context_record_alone", "the context is read from the signed record; the lease is still required",
              {"observation": record(bundle, entries["allow"], context=True)}, "insufficient_evidence", missing),
        _case("context_without_site_bounds", "no site bounds: the decision time is unknown, never acceptance time",
              {"observation": unbounded}, "insufficient_evidence", missing),
        _case("context_online_mode", "an observation's context is offline",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "mode": "online"})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_INVALID"}),
        _case("context_without_anchor", "an offline context names the journal anchor",
              {"observation": record(bundle, entries["allow"], context=True, **{ctx_prefix + "anchor": _DROP})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_INVALID"}),
        _case("context_names_another_enforcer", "the context's enforcer is not the record's",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "evaluated_by__enforcer_id": "other-enforcer"})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_names_another_site", "the context's site is not the record's",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "evaluated_by__site": "site-b"})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_names_another_lease_id", "the context's lease id is not the record's",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "authority__reference__lease_id": "another-lease"})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_names_another_lease_digest", "the context's lease digest is not the record's",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "authority__reference__lease_digest": "sha256:" + "1" * 64})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_reason_differs", "the context's reason is not the record's",
              {"observation": record(bundle, entries["deny"], context=True,
                                     **{ctx_prefix + "status__reason": "another_reason"})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_names_another_lease_epoch", "the context's lease epoch is not the record's",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "authority__reference__lease_epoch": 7})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_disposition_differs", "the record observed a throttle; the context says review",
              {"observation": record(bundle, entries["throttle"], context=True,
                                     **{ctx_prefix + "status__disposition": "review"})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_accounting_differs", "a settled allow is counted",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "status__accounting": "accounted_at_close"})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_recorded_at_differs", "recorded_at is the acceptance time",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "time__recorded_at": iso(ACCEPTED + 1)})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_bounds_differ", "the decision bounds are the site's, as the record states them",
              {"observation": record(bundle, entries["allow"], context=True,
                                     **{ctx_prefix + "time__decision__not_before": iso(ACCEPTED)})},
              "disproved", {"record": "OFFLINE_OBSERVATION_CONTEXT_MISMATCH"}),
        _case("context_policy_not_the_leases", "the context's policy digest is not the lease's",
              ctx("allow", **{ctx_prefix + "policy_reference__policy_digest": "sha256:" + "0" * 64}),
              "disproved", lease_mismatch()),
        _case("context_anchor_not_the_leases", "the context's anchor is not the lease's",
              ctx("allow", **{ctx_prefix + "anchor__kind": "file"}), "disproved", lease_mismatch()),
        _case("context_key_not_the_lease_issuer", "the context's lease key is not the key that signed the lease",
              ctx("allow", **{ctx_prefix + "authority__key_id": "another-key"}), "disproved", lease_mismatch()),
    ]
    for case in cases:
        case["expected"]["decision_line"] = _decision_line(case)
        signed = case["expected"]["parts"].get("record") == "OFFLINE_OBSERVATION_SIGNED"
        document = case["input"]
        observation = document.get("observation", document)
        payload = observation.get("record", observation)["payload"]
        case["expected"]["decision_context"] = (
            None if not signed else "recorded" if "decision_context" in payload else "not_recorded")
    return {
        "note": "keel.offline_observation.v1 (keel-api offline_observations.py): Keel's signed record that it "
                "accepted one site decision. offline.observation.v1 checks the record, and with the lease bundle "
                "and journal entry, the enforcer signature, pins and a replay of the rules that needs no history. "
                "The Decision line names the site enforcer only from an entry that verified under a verified lease. "
                "A record may carry keel-permit's decision context v2 (mode offline) inside its signed payload; "
                "it must say what the record and its lease say. Without it the context is not recorded. "
                "Continuity, rate history and accounting require the journal export.",
        "key_manifest": fx.manifest(),
        "cases": cases,
    }


def _decision_line(case: dict[str, Any]) -> str | None:
    """The offline view's Decision line: the enforcer is named only when the lease verified."""

    parts = case["expected"]["parts"]
    if parts.get("record") != "OFFLINE_OBSERVATION_SIGNED":
        return None
    document = case["input"]
    observation = document.get("observation", document)
    payload = observation.get("record", observation)["payload"]
    entry = document.get("entry") if parts.get("entry") == "OFFLINE_OBSERVATION_ENTRY_MATCHED" else None
    tool = entry["payload"]["request"]["record"] if entry else "action not supplied"
    # The entry's signature attributes the decision: the lease alone names, but does not sign, it.
    enforcer = document["lease"]["lease"]["payload"]["enforcer"] \
        if parts.get("entry") == "OFFLINE_OBSERVATION_ENTRY_MATCHED" else "(ID not verified)"
    return f"Decision   {payload['observed_decision'].upper()} · {tool} · Signed by site enforcer {enforcer}"


def render() -> bytes:
    return (json.dumps(build(), indent=2, sort_keys=True) + "\n").encode()


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(render())
    print(OUT, hashlib.sha256(OUT.read_bytes()).hexdigest())
