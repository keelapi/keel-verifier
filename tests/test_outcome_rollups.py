"""keel.outcome_check.v1 for a whole job, or an agent and what it delegated.

Every pack here is made and signed by hand. One is whole and right; the others change one
thing and are signed again, as Keel itself could, so only what the pack proves can catch it.
"""

import base64
from copy import deepcopy
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest
import rfc8785

from keel_verifier import cli, outcome_rollups
from keel_verifier.decision_records import _parse_iso_or_none, verify_decision_record_pack
from keel_verifier.outcome_rollups import TREE_COVERS, _OPEN, judge
from keel_verifier.verifier import _canonical_json_bytes
from standing_approval_vectors import sign_payload, signing_key
from test_decision_record_pack import _mixed_window, _sign_record
from test_outcome_checks import REFUND, _answered, _decision, _profile, _record

DAY = "2026-11-13T"
JOB_ID = "10000000-0000-4000-8000-0000000000f0"
PROJECT = "00000000-0000-0000-0000-000000000041"
OTHER = "00000000-0000-0000-0000-0000000000ff"
AGENTS = [f"40000000-0000-4000-8000-00000000000{number}" for number in range(1, 5)]
PERSON = "30000000-0000-4000-8000-000000000001"


def _id(kind, number):
    return f"{kind}0000000-0000-4000-8000-{number:012d}"


def _jcs(value):
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def _signed_text(digest):
    return "ed25519:" + base64.b64encode(signing_key()[0].sign(digest.encode("ascii"))).decode("ascii")


def _signed_again(made, attributes=None, **changes):
    attributes = attributes or made["resource_attributes_json"]
    payload = {**made["canonical_payload"], "resource_attributes_canonical_hash": _jcs(attributes), **changes}
    signed = sign_payload(payload)
    signed["resource_attributes_json"] = attributes
    return signed


class Child:
    """One action: its signed decision, approval, send and check, and the line a record has for it."""

    def __init__(self, number, attributes, *, decision="allow", sent=True, check=None, **payload):
        made, _ = _decision(REFUND)
        self.permit_id, self.request_id = _id(1, number), _id(2, number)
        self.decision = _signed_again(
            made, {**made["resource_attributes_json"], **attributes}, permit_id=self.permit_id, decision=decision, **payload
        )
        self.event = self.attempt = self.check = None
        digest = "sha256:" + self.decision["binding_canonical_hash"]
        if decision == "challenge":
            event = {
                "permit_id": self.permit_id, "project_id": PROJECT, "event_type": "permit.challenge_approved",
                "from_decision": "challenge", "to_decision": "allow", "decision_at": DAY + "10:00:30+00:00",
            }
            approval = hashlib.sha256(_canonical_json_bytes(event)).hexdigest()
            self.event = {**event, "signature": _signed_text(approval)}
        if sent:
            _, attempt = _decision(REFUND)
            self.attempt = _sign_record({
                **attempt["record"], "permit_id": self.permit_id, "decision_digest": digest, "attempt_id": _id(3, number),
                **({"approval_digest": "sha256:" + approval} if self.event else {}),
            })[0]
        if sent and check is not None:
            record = _record(REFUND, self.decision, self.attempt, found=check)
            record["subject"]["id"] = self.request_id
            self.check = _sign_record(_answered(record, _profile(REFUND)[1]))[0]
        self.line = {
            "permit_id": self.permit_id, "answered_permit_id": None, "decision_digest": digest, "decision": decision,
            "approved": "no" if decision == "deny" else "yes",
            "approval_digest": "sha256:" + _jcs(self.event) if self.event else None,
            "agent_id": self.decision["canonical_payload"]["subject_id"],
            "request_id": self.request_id if sent else None, "execution_id": _id(4, number) if sent else None,
            "attempt_digest": self.attempt["digest"] if sent else None,
            "sent_at": self.attempt["record"]["signed_at"] if sent else None, "state": "done" if sent else "not_sent",
            "check": self.named() if self.check else None, "check_problem": None,
        }

    def named(self):
        record = self.check["record"]
        return {"digest": self.check["digest"], "answer": record["answer"], "check_sequence": 1,
                "read_at": record["read"]["read_at"]}


def _evidence(children):
    return {
        "decisions": {child.permit_id: child.decision for child in children},
        "transitions": {child.permit_id: child.event for child in children if child.event},
        "attempts": {child.attempt["digest"]: child.attempt for child in children if child.attempt},
        "child_checks": {child.check["digest"]: child.check for child in children if child.check},
    }


def _whole(kind, subject, members, **more):
    record = {
        "kind": "keel.outcome_check.v1", "key_id": _decision(REFUND)[0]["canonical_payload"]["binding_key_id"],
        "project_id": PROJECT, "subject": {"type": kind, **subject}, "semantic_id": None, "fact_profile": None,
        "outcome_profile": None, "rules_version": "keel.outcome_rollup_rules.v1",
        "source": {"class": "keel_records", "reader_id": None, "tool": None},
        "started_by": {"by": "admin_request", "schedule_id": None},
        "requested_at": DAY + "23:30:00Z", "received_at": DAY + "23:30:01Z", "recorded_at": DAY + "23:30:02Z",
        "blocker": None, "approved_environment": None, "lookup": None,
        "read": {"result": "read", "complete": True, "read_at": DAY + "23:30:01Z", "environment": None, "account": None},
        "facts": [], "already_linked": False, "members": members, "window": None,
        "does_not_establish": list(_OPEN[kind]), "check_sequence": 1, "previous_check_digest": None, **more,
    }
    judge(record, _parse_iso_or_none)
    return record


def _job(*children, **changes):
    lane = {
        "version": "keel.work_authority.v1", "authority_id": "pay", "project_id": PROJECT, "root_permit_id": JOB_ID,
        "max_uses": 5, "value_max_minor": 50000, "currency": "USD",
    }
    digest = "sha256:" + _jcs(lane)
    made, _ = _decision(REFUND)
    root = _signed_again(
        made, {"work_package_v1": {"issued_authorities": [{"authority_id": "pay", "authority_canonical_hash": digest}]}},
        permit_id=JOB_ID, permit_chain_role="work_root", expires_at=DAY + "18:00:00+00:00",
    )
    end = {"version": "keel.work_authority_ended.v1", "project_id": PROJECT, "root_permit_id": JOB_ID,
           "ended_at": DAY + "11:00:00Z", "binding_key_id": root["canonical_payload"]["binding_key_id"]}
    end_digest = hashlib.sha256(_canonical_json_bytes(end)).hexdigest()
    close = {**end, "canonical_hash": end_digest, "signature": _signed_text(end_digest)}
    binding = {"work_binding_v1": {"root_permit_id": JOB_ID, "authority_id": "pay", "authority_canonical_hash": digest}}
    children = children or [
        Child(1, binding, check={}, parent_permit_id=JOB_ID),
        Child(2, binding, check={}, decision="challenge", parent_permit_id=JOB_ID),
        Child(3, binding, sent=False, decision="deny", parent_permit_id=JOB_ID),
        Child(4, binding, sent=False, parent_permit_id=JOB_ID),
    ]
    members = {
        "job": {
            "agent_id": root["canonical_payload"]["subject_id"],
            "ended_how": "closed", "expires_at": DAY + "18:00:00Z", "ended_at": DAY + "11:00:00Z",
            "end_event_digest": "sha256:" + end_digest, "value_pool": None,
            "authorities": [{
                "authority_id": "pay", "digest": digest, "max_uses": 5, "reserved_uses": 0, "consumed_uses": 2,
                "released_uses": 1, "value_max_minor": 50000, "reserved_value_minor": 0, "consumed_value_minor": 40000,
                "currency": "USD",
            }],
        },
        "complete": True, "stops": [], "items": [{**child.line, "authority_id": "pay"} for child in children],
    }
    record = _whole("job", {"id": JOB_ID, "permit_id": JOB_ID, "decision_digest": "sha256:" + root["binding_canonical_hash"],
                            "work_authority_digests": [digest]}, members, **changes)
    return {
        "id": JOB_ID, "kind": "outcome_checks", "subject_type": "job", **_evidence(children), "decision": root,
        "work_authorities": {digest: lane}, "end_event": close, "chain_length": 1, "checks": [_sign_record(record)[0]],
    }


GIVER = Ed25519PrivateKey.from_private_bytes(b"outcome-roll-up-grant-test-seed!")
GIVER_PUBLIC = GIVER.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _grant(agent, giver, parent=None, dollars=100):
    payload = {
        "edge_version": "authority_edge.v1", "project_id": PROJECT, "parent_edge_digest": parent,
        "delegator": {"principal_id": giver, "principal_type": "agent" if parent else "user"},
        "delegate": {"principal_id": agent, "principal_type": "agent"},
        "validity": {"not_before": DAY + "09:00:00Z", "not_after": DAY + "20:00:00Z"}, "signed_at": DAY + "09:00:00Z",
        "budget_partition": {"allocated_usd_micros": dollars * 10**6, "allocated_calls": None},
        "signing_key": {"key_id": giver, "custody_tier": "customer"}, "scope": {},
    }
    signature = "ed25519:" + base64.b64encode(GIVER.sign(rfc8785.dumps(payload))).decode("ascii")
    return _jcs(payload), {"payload": payload, "signature": signature}


def _tree(late=False):
    """A planner and two agents. All ended at 10:30, or at 10:00:30 when ``late``: before the sends of 10:01."""

    top, top_grant = _grant(AGENTS[0], PERSON, dollars=300)
    kids = [_grant(agent, AGENTS[0], top) for agent in AGENTS[1:3]]
    children = []
    for number, (digest, _) in enumerate(kids, start=1):
        chain = {"chain_version": "authority_chain.v1", "project_id": PROJECT, "edge_digests": [top, digest],
                 "leaf_principal_id": AGENTS[number]}
        children.append(Child(number, {"decision_authority_v1": {"chain": chain}}, check={}, authority_chain_digest=_jcs(chain)))

    def line(digest, parent, agent, depth, dollars, used):
        return {
            "grant_digest": digest, "parent_digest": parent, "agent_id": agent, "depth": depth, "verified": True,
            "recorded_at": DAY + "09:00:00Z", "starts_at": DAY + "09:00:00Z", "expires_at": DAY + "20:00:00Z",
            "revoked_at": DAY + ("10:00:30Z" if late else "10:30:00Z"), "key_ended_at": None,
            "limits": {"usd_micros": dollars * 10**6, "calls": None}, "used": {"usd_micros": used * 10**6, "calls": 1},
            "credentials_active": 0, "other_grants": False, "other_live_grant": False,
        }

    record = _whole(
        "agent_tree", {"id": top, "grant_digest": top, "agent_id": AGENTS[0]},
        {
            "complete": True, "stops": [], "above": [], "top": line(top, None, AGENTS[0], 0, 300, 0),
            "items": [line(digest, top, AGENTS[number], 1, 100, 70) for number, (digest, _) in enumerate(kids, start=1)],
            "actions": {"complete": True, "items": [
                {**child.line, "agent_id": AGENTS[number], "grant_digest": kids[number - 1][0], "scope": "inside"}
                for number, child in enumerate(children, start=1)
            ]},
            "actions_under_other_grants": 0, "limits_not_rechecked": [],
        },
        covers=TREE_COVERS,
    )
    return {
        "id": top, "kind": "outcome_checks", "subject_type": "agent_tree", **_evidence(children),
        "grants": {top: top_grant, **dict(kids)}, "chain_length": 1, "checks": [_sign_record(record)[0]],
    }


KEYS = {
    "project_id": PROJECT,
    "keys": [{
        "key_id": giver, "signer_id": giver, "custody_tier": "customer", "valid_from": "2026-01-01T00:00:00Z",
        "public_key": "ed25519:" + base64.b64encode(GIVER_PUBLIC).decode("ascii"),
    } for giver in (PERSON, AGENTS[0])],
}


def _verify(entry, **keys):
    pack, public = _sign_record(_mixed_window(entry))
    result = verify_decision_record_pack(pack, public_key=public, **keys)
    return result, result.artifact["records"][1] if len(result.artifact["records"]) > 1 else None


def _changed(entry, change, rejudge=True):
    """The entry with one change inside, its record judged and signed again."""

    entry = deepcopy(entry)
    record = entry["checks"][0]["record"]
    change(entry, record)
    if rejudge:
        judge(record, _parse_iso_or_none)
    entry["checks"] = [_sign_record(record)[0]]
    return entry


def _items(record):
    members = record["members"]
    return (members["actions"] if "actions" in members else members)["items"]


@pytest.fixture(scope="module")
def job():
    return _job()


@pytest.fixture(scope="module")
def tree():
    return _tree()


@pytest.fixture(params=["job", "tree"])
def entry(request):
    return request.getfixturevalue(request.param)


def test_a_whole_job_and_a_whole_tree_verify(job, tree):
    result, seen = _verify(job)
    assert result.ok, seen
    check = seen["outcome_check"]
    assert (check["answer_recorded"], check["complete"], check["actions"]) == ("matches", True, 4)
    assert {name: count for name, count in check["counts"].items() if count} == {"matches": 2, "denied": 1, "unused": 1}
    assert "how much of the job's limits was used" in check["only_keels_word"]
    assert not any("given to" in line for line in check["only_keels_word"])
    result, seen = _verify(tree)
    assert result.ok, seen
    check = seen["outcome_check"]
    assert (check["answer_recorded"], check["agents"], check["covers"]) == ("matches", 2, TREE_COVERS)
    assert check["grant_signatures"] == "not_checked" and "supply the authority keys" in check["only_keels_word"][-1]
    assert seen["answers"]["outcome"]["verdict"] == "not_covered" and seen["grants_authority"] is False


def test_grant_signatures_are_checked_with_the_authority_keys(tree):
    result, seen = _verify(tree, authority_keys=KEYS)
    assert result.ok, seen
    assert seen["outcome_check"]["grant_signatures"] == "verified"
    top = tree["id"]
    forged = deepcopy(tree)
    forged["grants"][top]["signature"] = "ed25519:" + base64.b64encode(b"x" * 64).decode("ascii")
    assert not _verify(forged, authority_keys=KEYS)[0].ok
    assert not _verify(tree, authority_keys={**KEYS, "project_id": OTHER})[0].ok
    assert not _verify(tree, authority_keys={**KEYS, "keys": KEYS["keys"][:1]})[0].ok


def test_an_agent_that_acted_after_its_parent_was_stopped():
    result, seen = _verify(_tree(late=True))
    assert result.ok, seen
    check = seen["outcome_check"]
    assert (check["answer_recorded"], check["reasons"]) == ("does_not_match", ["active_after_parent_ended"])
    assert check["counts"]["matches"] == 2 and check["agent_counts"] == {"inside": 0, "not_inside": 2, "unclear": 0, "running": 0}


@pytest.mark.parametrize("kind", ["decisions", "transitions", "attempts", "child_checks", "decision", "work_authorities",
                                  "end_event", "grants"])
def test_missing_records_are_named_and_never_passed(job, tree, kind):
    for whole in (job, tree):
        if not whole.get(kind):
            continue
        for entry in ({**whole, kind: None}, {name: value for name, value in whole.items() if name != kind}):
            result, seen = _verify(entry)
            check = seen["outcome_check"]
            assert not result.ok and seen["coverage"] == "unsupported", check
            assert check["record_intact"] is False and check["answer_recorded"] is None
            assert sum(check["not_supplied"].values()) >= 1 and "not passed" in check["error"]
    if kind == "child_checks":
        one = deepcopy(job)
        one[kind].popitem()
        assert _verify(one)[1]["outcome_check"]["not_supplied"] == {"child_checks": 1}


def _stop(of, who=None, start="10:00:00Z", until=None):
    return {"of": of, "id": who, "how": "quarantined", "from": start and DAY + start,
            "until": until and DAY + until, "event_id": None}


def _with_stops(entry, *stops):
    return _changed(entry, lambda entry, record: record["members"].update(stops=list(stops)))


def test_a_send_while_someone_was_stopped(job, tree):
    """Every send here is at about 10:01."""

    worker = job["checks"][0]["record"]["members"]["job"]["agent_id"]
    permit = _items(job["checks"][0]["record"])[0]["permit_id"]
    for whole, held, reasons in (
        (tree, _stop("agent", AGENTS[1]), ["active_after_agent_stopped"]),
        (tree, _stop("agent", AGENTS[0]), ["active_after_agent_above_stopped"]),
        (tree, _stop("project"), ["active_after_project_stopped"]),
        (tree, _stop("giver", PERSON), ["active_after_giver_stopped"]),
        (tree, _stop("agent", AGENTS[1], None), ["stop_time_not_known"]),
        (tree, _stop("agent", AGENTS[1], until="10:00:30Z"), []),
        (tree, _stop("agent", AGENTS[1], "10:30:00Z"), []),
        (job, _stop("agent", worker), ["active_after_agent_stopped"]),
        (job, _stop("permit", permit), ["active_after_permit_revoked"]),
        (job, _stop("project", None, "10:30:00Z"), []),
    ):
        result, seen = _verify(_with_stops(whole, held))
        check = seen["outcome_check"]
        assert result.ok and check["reasons"] == reasons, (held, check)
        assert any("was stopped" in line for line in check["only_keels_word"])
        assert (check["answer_recorded"] == "matches") == (not reasons)


def test_a_stop_this_version_cannot_place_is_refused(job, tree):
    for whole, held in (
        (tree, _stop("agent", OTHER)), (tree, _stop("permit", OTHER)), (tree, _stop("project", OTHER)),
        (tree, _stop("somebody", OTHER)), (job, _stop("giver", PERSON)), (tree, {"of": "project"}),
        (tree, _stop("project", None, "10:30:00Z", "10:00:00Z")), (tree, _stop("project", None, "soon")),
    ):
        entry = deepcopy(whole)
        record = entry["checks"][0]["record"]
        record["members"]["stops"] = [held]
        entry["checks"] = [_sign_record(record)[0]]
        assert not _verify(entry)[0].ok, held


def test_a_stop_cannot_be_kept_apart_from_the_answer(tree):
    entry = _with_stops(tree, _stop("project"))
    record = entry["checks"][0]["record"]
    record.update(answer="matches", reasons=[])
    entry["checks"] = [_sign_record(record)[0]]
    assert not _verify(entry)[0].ok


def _revoked(job, **changes):
    event = {
        "permit_id": JOB_ID, "project_id": PROJECT, "actor_id": PERSON, "actor_kind": "user",
        "reason_code": "permit.revoked.operator_requested", "revoked_at": DAY + "11:00:00+00:00",
        "effective_at": DAY + "11:00:00+00:00", **changes,
    }
    digest = hashlib.sha256(_canonical_json_bytes(event)).hexdigest()
    event["signature"] = _signed_text(digest).removeprefix("ed25519:")

    def change(entry, record):
        entry["end_event"] = {"revocation_event": event, "revocation_canonical_hash": digest,
                              "issuer_key_id": record["key_id"]}
        record["members"]["job"].update(ended_how="revoked", end_event_digest="sha256:" + digest)

    return _changed(job, change)


def test_a_revoked_job_needs_its_signed_event(job):
    result, seen = _verify(_revoked(job))
    assert result.ok and seen["outcome_check"]["answer_recorded"] == "matches", seen
    for wrong in ({"permit_id": OTHER}, {"project_id": OTHER}, {"revoked_at": DAY + "12:00:00+00:00"},
                  {"effective_at": DAY + "12:00:00+00:00"}, {"actor_id": "someone"}):
        assert not _verify(_revoked(job, **wrong))[0].ok, wrong
    forged = _revoked(job)
    forged["end_event"]["revocation_event"]["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
    assert not _verify(forged)[0].ok

    def unsigned(entry, record):
        entry["end_event"] = None
        record["members"]["job"].update(ended_how="revoked", end_event_digest=None)

    result, seen = _verify(_changed(job, unsigned))
    check = seen["outcome_check"]
    assert result.ok and (check["answer_recorded"], check["reasons"]) == ("cannot_be_checked", ["job_end_not_signed"])
    assert "that and when the job was revoked" in check["only_keels_word"]


def test_an_expired_job_that_nobody_closed_is_not_confirmed(job):
    def change(entry, record):
        entry["end_event"] = None
        record["members"]["job"].update(ended_how=None, ended_at=None, end_event_digest=None)

    result, seen = _verify(_changed(job, change))
    assert result.ok and seen["outcome_check"]["reasons"] == ["job_expired_not_closed"]
    assert seen["outcome_check"]["answer_recorded"] == "not_confirmed_yet"


def _other_agent(entry, record):
    _items(record)[0]["agent_id"] = OTHER


def _drop(entry, record):
    _items(record).pop(0)


def _twice(entry, record):
    _items(record).append(deepcopy(_items(record)[0]))


def _swap(entry, record):
    first, second = _items(record)[:2]
    first["check"], second["check"] = second["check"], first["check"]


def _hide(entry, record):
    _items(record)[0]["check"]["answer"] = "matches"


def _never_checked(entry, record):
    _items(record)[0]["check"] = None


def _other_send(entry, record):
    first, second = _items(record)[:2]
    first["attempt_digest"], second["attempt_digest"] = second["attempt_digest"], first["attempt_digest"]


def _other_time(entry, record):
    _items(record)[0]["sent_at"] = DAY + "10:02:00Z"


def _after_all(entry, record):
    for name in ("requested_at", "received_at", "recorded_at"):
        record[name] = DAY + "22:00:00Z"
    record["read"]["read_at"] = DAY + "22:00:00Z"


def _from_another_project(entry, record):
    record["project_id"] = OTHER


def _other_words(entry, record):
    record["does_not_establish"].pop()


@pytest.mark.parametrize("change", [
    _drop, _twice, _swap, _never_checked, _other_send, _other_time, _after_all, _from_another_project, _other_words, _other_agent,
], ids=lambda change: change.__name__)
def test_a_child_left_out_repeated_swapped_or_stale_is_refused(entry, change):
    result, seen = _verify(_changed(entry, change))
    assert not result.ok and seen["coverage"] == "invalid", seen["outcome_check"]


def test_a_child_that_differs_cannot_be_shown_as_a_match(job):
    children = [Child(1, {"work_binding_v1": {
        "root_permit_id": JOB_ID, "authority_id": "pay", "authority_canonical_hash": next(iter(job["work_authorities"])),
    }}, check={"amount": 1}, parent_permit_id=JOB_ID)]
    entry = _changed(_job(*children), lambda entry, record: record["members"]["job"]["authorities"][0].update(
        consumed_uses=1, released_uses=0))
    result, seen = _verify(entry)
    assert result.ok and seen["outcome_check"]["reasons"] == ["action_does_not_match"], seen
    result, seen = _verify(_changed(entry, _hide))
    assert not result.ok and "another answer" in seen["outcome_check"]["error"]


@pytest.mark.parametrize("kind", ["decisions", "transitions", "attempts", "child_checks", "work_authorities", "grants"])
def test_an_extra_child_in_the_pack_is_refused(job, tree, kind):
    for whole in (job, tree):
        if kind in whole and (whole[kind] or kind != "transitions"):
            extra = {**whole, kind: {**whole[kind], "f" * 64: next(iter(whole[kind].values()))}}
            result, seen = _verify(extra)
            assert not result.ok and seen["coverage"] == "invalid"


def test_a_child_of_another_job_tree_or_project_is_refused(job, tree):
    lane = next(iter(job["work_authorities"]))
    binding = {"root_permit_id": JOB_ID, "authority_id": "pay", "authority_canonical_hash": lane}
    for attributes, payload in (
        ({"work_binding_v1": {**binding, "root_permit_id": _id(1, 99)}}, {"parent_permit_id": JOB_ID}),
        ({"work_binding_v1": {**binding, "authority_id": "other"}}, {"parent_permit_id": JOB_ID}),
        ({"work_binding_v1": {**binding, "authority_canonical_hash": "sha256:" + "0" * 64}}, {"parent_permit_id": JOB_ID}),
        ({"work_binding_v1": binding}, {"parent_permit_id": _id(1, 99)}),
        ({"work_binding_v1": binding}, {"parent_permit_id": None}),
        ({"work_binding_v1": binding}, {"parent_permit_id": JOB_ID, "project_id": OTHER}),
    ):
        result, seen = _verify(_job(Child(1, attributes, check=None, **payload)))
        assert not result.ok and seen["coverage"] == "invalid", (attributes, payload)

    def another_grant(entry, record):
        first, second = _items(record)[:2]
        first["grant_digest"], second["grant_digest"] = second["grant_digest"], first["grant_digest"]
        first["agent_id"], second["agent_id"] = second["agent_id"], first["agent_id"]

    assert not _verify(_changed(tree, another_grant))[0].ok


def test_every_value_of_the_record_counts(entry):
    """Each number, time, word and flag, changed and signed again without a new answer, or with one."""

    record = entry["checks"][0]["record"]

    def leaves(value, path=()):
        pairs = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
        for key, item in pairs:
            yield from leaves(item, (*path, key)) if item and isinstance(item, (dict, list)) else [(*path, key)]

    # Only Keel says these, so a new answer that follows from them is not caught.
    keels_word = {
        "used", "revoked_at", "recorded_at", "credentials_active", "other_live_grant", "other_grants", "key_ended_at", "scope",
        "consumed_uses", "reserved_uses", "released_uses", "consumed_value_minor", "reserved_value_minor", "check_problem",
        "usd_micros", "calls", "state", "complete", "actions_under_other_grants", "ended_how", "execution_id", "request_id",
    }
    seen = 0
    for path in leaves(record):
        for rejudge in (False, True):
            def change(_entry, target, path=path):
                for key in path[:-1]:
                    target = target[key]
                old = target[path[-1]]
                target[path[-1]] = (not old if type(old) is bool else old + 1 if type(old) is int else "x" if not old
                                    else old[:-1] + ("0" if old[-1] != "0" else "1"))

            try:
                altered = _changed(entry, change, rejudge)
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            if altered["checks"][0]["record"] == record or (path[0] in ("requested_at", "recorded_at", "key_id")):
                continue
            seen += 1
            result, shown = _verify(altered)
            if result.ok:
                assert (rejudge and set(path) & keels_word) or path[-1] in (
                    "execution_id", "actions_under_other_grants", "other_grants", "other_live_grant"), (path, rejudge, shown["outcome_check"])
    assert seen > 100


def test_what_this_version_does_not_know_is_unsupported(entry):
    for change in (
        lambda _, record: record.update(rules_version="keel.outcome_rollup_rules.v3"),
        lambda _, record: record.update(kind="keel.outcome_check.v2"),
        lambda _, record: record["subject"].update(type="permit_uses"),
        lambda _, record: record.update(started_by={"by": "someone", "schedule_id": None}),
    ):
        result, seen = _verify(_changed(entry, change, rejudge=False))
        assert not result.ok and seen["coverage"] == "unsupported"
    result, seen = _verify({**entry, "subject_type": "permit_uses"})
    assert not result.ok and seen["coverage"] == "unsupported"


def test_nothing_malformed_passes_or_raises(entry):
    for value in (None, [], {}, "x", 1):
        for name in ("members", "read", "subject", "source", "started_by", "facts", "does_not_establish"):
            def change(_entry, record, name=name, value=value):
                record[name] = value

            assert not _verify(_changed(entry, change, rejudge=False))[0].ok, (name, value)
    for name in ("checks", "chain_length", "id"):
        for value in (None, [], 0):
            assert not _verify({**entry, name: value})[0].ok


def test_it_is_printed_in_plain_words(job, tree, capsys):
    import sys

    for entry in (job, tree):
        cli._print_human(_verify(entry)[0], "pack.json", sys.stdout)
    shown = capsys.readouterr().out
    assert "4 actions, list complete: 2 matches, 1 denied, 1 unused" in shown
    assert "2 agents below the first, 2 inside their grants. " + TREE_COVERS in shown
    assert "Decision record pack: verified" not in shown


def test_the_rules_name_no_action_or_provider():
    text = Path(outcome_rollups.__file__).read_text().lower()
    for word in ("refund", "stripe", "github", "merge", "okta", "slack"):
        assert word not in text, word
