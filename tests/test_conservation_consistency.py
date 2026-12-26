"""``authority.conservation.v1``: contradicting copies of a grant, exact times, and what is said of helper counts.

Each case is one export through the stock command. Only copies of a grant are changed, never the grant's own
signature, so an intact signed copy is always there as well unless the case says it is not.
"""

from __future__ import annotations

import copy
import functools
import hashlib
from datetime import datetime, timedelta, timezone

import pytest

import grant_budget_vectors as gb
import offline_fixtures as fx
import test_conservation as tc
import test_conservation_online as tco
from conftest import as_trust_root
from keel_verifier import conservation, inspection, online_calls
from test_conservation import _one_id_each  # noqa: F401 - every grant has its own id, as in Keel

GOOD = (0, "supported", "AUTHORITY_CONSERVED")
BAD = (1, "disproved", "CONSERVATION_GRANT_CONTRADICTED")
OTHER = tc.OTHER

CHANGES = {
    "calls": lambda g: g["budget_partition"].update(allocated_calls=99),
    "money": lambda g: g["budget_partition"].update(allocated_usd_micros=77),
    "holder": lambda g: g["delegate"].update(principal_id=OTHER),
    "parent": lambda g: g.update(parent_edge_digest="f" * 64),
    "actions": lambda g: g["scope"].update(action_verbs=["mcp.tool.call", "payment.execute"]),
    "tools": lambda g: g["scope"].update(constraints={}),
    "end": lambda g: g["validity"].update(not_after="2027-12-17T13:46:40.000000Z"),
    "end by a microsecond": lambda g: g["validity"].update(
        not_after=g["validity"]["not_after"].replace("Z", ".000001Z") if "." not in g["validity"]["not_after"]
        else "2026-12-17T13:46:40.000001Z"),
    "helpers": lambda g: g["creation_policy"].update(max_children=1000),
}


def edges(tree):
    return tree.root, tree.leaf, getattr(tree, "online", None)


def built_once(build):
    """Signing one tree takes longer than checking it, so each test gets its own copy of one."""
    made = functools.lru_cache(maxsize=None)(build)
    return functools.wraps(build)(lambda: copy.deepcopy(made()))


@built_once
def online():
    """No lease. The decision records and the export both carry the signed grants."""
    tree = tco._online_only(shares=2)
    tree.proof = [tree.root, tree.leaf]
    return tree


@built_once
def mixed():
    """A leased slice and one used online. Every grant is in the export's list as well."""
    tree = tco._separate()
    tree.document["budget_share_grants"] = [tree.root, tree.leaf, tree.online]
    return tree


@built_once
def leased():
    tree = tco._shared()
    tree.document["budget_share_grants"] = [tree.root, tree.leaf]
    tree.proof = [tree.root, tree.leaf]
    return tree


def answer(tree, tmp_path, capsys, **options):
    code, verdict, reason, message, detail = tco._run(tree, tmp_path, capsys, **options)
    return (code, verdict, reason), message, detail


def contradicting(edge, change, restated=False):
    other = copy.deepcopy(edge)
    CHANGES[change](other["payload"])
    assert other["payload"] != edge["payload"]
    if restated:
        other["edge_digest"] = inspection.digest(other["payload"])
    return other


def place(tree, where, edge, extra, first):
    """Add ``extra`` beside or in place of ``edge`` in one of the places a grant is supplied."""
    if where == "decision records":
        tree.proof = [extra if item == edge else item for item in tree.proof]
        return
    grants = [item for item in tree.document.get(where) or []]
    tree.document[where] = [extra, *grants] if first else [*grants, extra]


SOURCES = [
    (online, "budget_share_grants", 0), (online, "budget_share_grants", 1), (online, "offline_parent_grants", 0),
    (mixed, "budget_share_grants", 0), (mixed, "budget_share_grants", 1), (mixed, "budget_share_grants", 2),
    (mixed, "offline_parent_grants", 0), (leased, "budget_share_grants", 1), (leased, "offline_parent_grants", 1),
]


@pytest.mark.parametrize("build", [online, mixed, leased])
def test_the_trees_below_are_supported_as_they_are(build, tmp_path, capsys):
    found, message, _ = answer(build(), tmp_path, capsys)
    assert found == GOOD, message


@pytest.mark.parametrize("restated", [False, True], ids=["under its digest", "under its own digest"])
@pytest.mark.parametrize("change", CHANGES)
def test_a_copy_that_says_something_else_is_a_contradiction_in_any_order(change, restated, tmp_path):
    """The library call, since there are 324 of them. The tests around this one use the command."""
    keys = tc.fx.manifest()["keys"]
    (tmp_path / "keys.json").write_text(tco.tc.json.dumps({"keys": keys}))
    for build, where, which in SOURCES:
        for first in (True, False):
            tree = build()
            edge = edges(tree)[which]
            ask = lambda: conservation.verify_conservation(  # noqa: E731
                tree.document, reviews=[], expected_root=tree.root["edge_digest"], expected_project=fx.PROJECT,
                expected_challenge=tc.CHALLENGE, issuer_keys=keys, key_manifest_source=as_trust_root(tmp_path / "keys.json"),
                authority_keys=tco._authority_keys(), decisions=tco._pack(tree.decisions, proof=getattr(tree, "proof", ())),
            )["claims"][0]
            assert ask()["reason_code"] == "CONSERVATION_REVIEW_MISSING"  # all else holds without the change
            place(tree, where, edge, contradicting(edge, change, restated), first)
            claim = ask()
            assert (claim["verdict"], claim["reason_code"]) == BAD[1:], (build.__name__, where, which, first, claim)


@pytest.mark.parametrize("change", ["calls", "holder", "parent"])
@pytest.mark.parametrize("build", [online, leased])
def test_a_contradicting_copy_in_signed_decision_records_is_one_too(build, change, tmp_path, capsys):
    """Keel would have to sign such records itself. The claim does not depend on it never doing so."""
    tree = build()
    place(tree, "decision records", tree.leaf, contradicting(tree.leaf, change), True)
    (code, verdict, _), message, _ = answer(tree, tmp_path, capsys)
    assert (code, verdict) == (1, "disproved"), message


@pytest.mark.parametrize("change", ["calls", "holder", "parent", "end"])
def test_a_changed_lease_grant_is_a_contradiction(change, tmp_path, capsys):
    tree = leased()
    CHANGES[change](tree.document["offline_leases"][0]["bundle"]["edge"]["payload"])
    found, message, _ = answer(tree, tmp_path, capsys)
    assert found == BAD, message


@pytest.mark.parametrize("change", CHANGES)
def test_the_only_copy_of_an_unused_shares_grant_changed_is_a_contradiction_and_missing_is_a_gap(
    change, tmp_path, capsys
):
    """What switch-off and old-enforcer evidence look like: nothing but the export names the share's grant."""
    tree = online()
    tree.document["budget_share_grants"] = [
        contradicting(edge, change) if edge == tree.others[0] else edge for edge in tree.document["budget_share_grants"]]
    found, message, _ = answer(tree, tmp_path, capsys)
    assert found == BAD, message

    for left_out in (True, False):
        gap = online()
        digest = gap.others[0]["edge_digest"]
        rest = [edge for edge in gap.document["budget_share_grants"] if edge["edge_digest"] != digest]
        gap.document["budget_share_grants"] = rest if left_out else [*rest, {
            "edge_digest": digest, "payload": None, "signature": None, "unavailable": "grant_not_found"}]
        (code, verdict, _), message, _ = answer(gap, tmp_path, capsys)
        assert (code, verdict) == (2, "insufficient_evidence"), message


def test_a_contradiction_is_reported_before_a_gap(tmp_path, capsys):
    tree = online()
    place(tree, "budget_share_grants", tree.leaf, contradicting(tree.leaf, "calls"), False)
    for reviews, pack in (([], "signed"), (None, None)):
        found, message, _ = answer(tree, tmp_path, capsys, reviews=reviews, pack=pack)
        assert found == BAD, message


def test_a_lease_gap_does_not_hide_a_contradiction_in_the_decision_records(tmp_path, capsys):
    tree = leased()
    tree.document["offline_parent_grants"] = []
    found, message, _ = answer(tree, tmp_path, capsys)
    assert found == (2, "insufficient_evidence", "CONSERVATION_GRANTS_NOT_LINKED"), message
    # A second grant under the same id, properly signed: only the decision records show that there are two.
    second = gb.leaf_grant(tree.root, gb.budget(0, 3), scope=tc.SCOPE, edge_id=tree.leaf["payload"]["edge_id"])
    tree.proof = [tree.root, second]
    tree.decisions = [*tree.decisions, tco._decide(9, tree.proof)]
    found, message, _ = answer(tree, tmp_path, capsys)
    assert found == BAD, message


@pytest.mark.parametrize("shares", [1, 2])
def test_the_order_of_the_ledger_rows_in_the_export_does_not_matter(shares, tmp_path, capsys):
    tree = tco._online_only(calls=0, shares=shares)
    tree.document["budget_allocation_events"].reverse()
    found, message, _ = answer(tree, tmp_path, capsys)
    assert found == GOOD, message


def test_keys_that_cannot_check_the_grants_are_a_gap(tmp_path, capsys):
    for keys in ({**tco._authority_keys(), "project_id": OTHER}, {**tco._authority_keys(), "keys": []}):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(tco, "_authority_keys", lambda keys=keys: keys)
            found, message, _ = answer(leased(), tmp_path, capsys)
        assert found == (2, "insufficient_evidence", "CONSERVATION_GRANTS_NOT_LINKED"), message


@pytest.mark.parametrize("build", [online, mixed, leased])
def test_equal_copies_and_left_out_spare_copies_change_nothing(build, tmp_path, capsys):
    tree = build()
    plain = answer(tree, tmp_path, capsys)[2]
    for where in ("budget_share_grants", "offline_parent_grants"):
        twice = build()
        grants = [edge for edge in edges(twice) if edge]
        twice.document[where] = [*copy.deepcopy(grants), *(twice.document.get(where) or []), *reversed(grants)]
        found, message, detail = answer(twice, tmp_path, capsys)
        assert found == GOOD and detail == plain, message
    if build is not online:  # Leases, parents and records carry these grants. The list repeats them.
        less = build()
        less.proof = getattr(less, "proof", None) or [less.root, less.online]
        del less.document["budget_share_grants"]
        found, message, detail = answer(less, tmp_path, capsys)
        assert found == GOOD and detail == plain, message
    # A gap Keel states about a copy that is there anyway is not a contradiction.
    stated = build()
    stated.document["budget_share_grants"].insert(0, {
        "edge_digest": stated.leaf["edge_digest"], "payload": None, "signature": None,
        "unavailable": "signed_payload_not_reproduced"})
    assert answer(stated, tmp_path, capsys)[0] == GOOD


@pytest.mark.parametrize("first", [True, False])
def test_a_copy_with_another_signature_is_a_contradiction_in_any_order(first, tmp_path, capsys):
    tree = online()
    place(tree, "budget_share_grants", tree.leaf, {**tree.leaf, "signature": tree.others[0]["signature"]}, first)
    found, message, _ = answer(tree, tmp_path, capsys)
    assert found == BAD, message


@pytest.mark.parametrize("entry", ["grant", 7, {"edge_digest": "f" * 64, "payload": "text"}])
def test_an_entry_that_is_not_a_grant_is_not_passed_over(entry, tmp_path, capsys):
    tree = online()
    tree.document["budget_share_grants"].append(entry)
    found, message, _ = answer(tree, tmp_path, capsys)
    assert found == BAD, message


# --- Times --------------------------------------------------------------------

T = "2026-12-22T12:00:00"


@pytest.mark.parametrize("left, right, same", [
    (f"{T}Z", f"{T}+00:00", True), (f"{T}Z", f"{T}.000Z", True), (f"{T}Z", f"{T}.000000Z", True),
    (f"{T}Z", "2026-12-22T14:00:00+02:00", True), (f"{T}.5Z", f"{T}.500000Z", True),
    (f"{T}.000500Z", "2026-12-22T05:00:00.0005-07:00", True),
    (f"{T}.000050Z", f"{T}.000962Z", False),  # 912 microseconds apart, in one millisecond
    (f"{T}.000000Z", f"{T}.000001Z", False), (f"{T}Z", "2026-12-22T12:00:01Z", False),
])
def test_times_are_compared_as_exact_instants(left, right, same):
    assert (online_calls.exact_time(left) == online_calls.exact_time(right)) is same
    if left.startswith(f"{T}.000050"):
        assert inspection.timestamp(left) == inspection.timestamp(right)  # what this claim used before


@pytest.mark.parametrize("value, error", [
    (f"{T}.0000001Z", online_calls.Finding), (T, ValueError), ("2026-02-30T00:00:00Z", ValueError), (7, AttributeError)])
def test_a_time_that_cannot_be_read_exactly_is_never_rounded(value, error):
    with pytest.raises(error) as found:
        online_calls.exact_time(value)
    if error is online_calls.Finding:
        assert (found.value.verdict, found.value.code) == ("unverifiable_scope", "CONSERVATION_TIME_FORMAT")


@pytest.mark.parametrize("text", [
    f"{T}.5xZ", f"{T}.5.5Z", f"{T}.5x+00:00", "2026-12-22.0Z", "2026-12-22T12:00.5xZ", f"{T}.5"])
def test_a_malformed_fraction_is_refused(text):
    with pytest.raises(ValueError):
        inspection.timestamp(text)


def later(text: str, **delta) -> str:
    moment = datetime.fromisoformat(text.replace("Z", "+00:00")) + timedelta(**delta)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@pytest.mark.parametrize("edge_name", ["not_before", "not_after"])
@pytest.mark.parametrize("micros", [-1, 0, 1])
def test_a_helper_grant_may_not_outlast_its_parent_by_a_microsecond(edge_name, micros, tmp_path, capsys):
    top = gb.root_grant()["payload"]["validity"]
    validity = {**top, edge_name: later(top[edge_name], microseconds=micros)}
    tree = tc._tree(leaf={"validity": validity})
    code, verdict, reason, message, _ = tc._run(tree, tmp_path, capsys)
    wider = micros > 0 if edge_name == "not_after" else micros < 0
    # A lease states its own times in milliseconds, so its claim cannot see a microsecond. This one does.
    assert (reason == "CONSERVATION_GRANT_WIDENED") is wider, (verdict, reason, message)
    assert (code == 1) is wider or verdict != "supported", message


@pytest.mark.parametrize("micros, spelled, code", [
    (0, "same", "AUTHORITY_CONSERVED"), (0, "offset", "AUTHORITY_CONSERVED"),
    (1, "same", "CONSERVATION_REVIEW_MISMATCH"), (-1, "same", "CONSERVATION_REVIEW_MISMATCH"),
    (912, "same", "CONSERVATION_REVIEW_MISMATCH")])
def test_the_reviewed_end_is_the_granted_end_to_the_microsecond(micros, spelled, code, tmp_path, capsys):
    tree = tc._tree()
    end = later(tree.leaf["payload"]["validity"]["not_after"], microseconds=micros)
    if spelled == "offset":
        end = datetime.fromisoformat(end.replace("Z", "+00:00")).astimezone(timezone(timedelta(hours=-7))).isoformat()
    tree.reviews = [tc._review(tree.leaf, facts={"expires_at": end})]
    _, _, reason, message, _ = tc._run(tree, tmp_path, capsys)
    assert reason == code, message


@pytest.mark.parametrize("bound, micros, allowed", [
    ("not_after", 0, True), ("not_after", 1, False), ("signed_at", 0, True), ("signed_at", -1, False)])
def test_an_online_call_is_inside_its_grant_to_the_microsecond(bound, micros, allowed):
    root = gb.root_grant(gb.budget(0, 100), scope=tc.SCOPE)
    leaf = gb.leaf_grant(root, gb.budget(0, 10), scope=tc.SCOPE)
    grant = leaf["payload"]
    edge = grant["validity"][bound] if bound == "not_after" else max(
        grant["validity"]["not_before"], grant["signed_at"], key=online_calls.exact_time)
    decision = tco._decide(1, [root, leaf], issued_at=later(edge, microseconds=micros))
    ask = lambda: online_calls._check_call("1", decision, [root["edge_digest"], leaf["edge_digest"]],  # noqa: E731
                                           grant, fx.manifest()["keys"])
    if allowed:
        return ask()
    with pytest.raises(online_calls.Finding) as found:
        ask()
    assert found.value.code == "CONSERVATION_CALL_OUTSIDE_GRANT"


@pytest.mark.parametrize("micros, code", [(0, "AUTHORITY_CONSERVED"), (-1, "CONSERVATION_DECISIONS_WINDOW")])
def test_decision_records_reach_the_signed_ledger_to_the_microsecond(micros, code, tmp_path, capsys):
    tree = tco._shared()
    head = {k: v for k, v in tree.document["budget_partition_ledger_head"].items() if k not in ("canonical_hash", "signature")}
    head["signed_at"] = later(head["signed_at"], microseconds=500)
    canonical = fx._digest(head)
    tree.document["budget_partition_ledger_head"] = {**head, "canonical_hash": canonical,
                                                     "signature": tc._b64("issuer", canonical)}
    pack = tco._pack(tree.decisions)
    pack["record"]["to"] = later(head["signed_at"], microseconds=micros)
    pack["digest"] = "sha256:" + hashlib.sha256(tco.rfc8785.dumps(pack["record"])).hexdigest()
    pack["signature"] = tc._b64("issuer", pack["digest"])
    (_, _, reason), message, _ = answer(tree, tmp_path, capsys, pack=pack)
    assert reason == code, message


# --- Helpers ------------------------------------------------------------------


def helped(most: int | None, *, complete: bool = True, stated: int | None = None, shares: int = 2):
    """One supervisor and ``1 + shares`` helpers. Keel signs whether the ledger shows every helper."""

    tree = tco._online_only(shares=shares, top={"creation_policy": {
        "may_delegate": True, "max_children": most, "remaining_depth": 1}})
    limit, left, previous = most if stated is None else stated, None, fx.GENESIS
    for row in tree.document["budget_allocation_events"]:
        part = row.get("conservation")
        if part and complete:
            kind = part["movement"]["kind"]
            left = limit if kind == "root" else left - (kind == "allocate")
            part["root_budget"]["helpers"] = limit
            part["movement"]["helpers"] = limit if kind == "root" else int(kind == "allocate")
            part["child_remainder"]["helpers"] = limit if kind == "root" else 0
            if part["parent_remainder"]:
                part["parent_remainder"]["helpers"] = left
        row["previous_event_hash"] = previous
        row.pop("event_hash")
        row["event_hash"] = previous = fx._digest(row)
    head = tree.document["budget_partition_ledger_head"]
    head.update(head_hash=previous, helper_count_complete=complete)
    tree.document = tc._answer(tree.document, tc.CHALLENGE)
    return tree


def said(tmp_path, capsys, tree):
    """The claim's own words about helpers, as the stock command prints them."""
    seen = {}
    real = conservation.verify_conservation

    def keep(*args, **kwargs):
        seen.update(real(*args, **kwargs)["claims"][0]["epistemic_state"])
        return real(*args, **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(conservation, "verify_conservation", keep)
        found, message, detail = answer(tree, tmp_path, capsys)
    return found, message, detail, seen


def test_helper_limits_are_established_only_when_keel_signed_that_every_helper_is_shown(tmp_path, capsys):
    found, message, detail, state = said(tmp_path, capsys, helped(3))
    assert found == GOOD, message
    assert detail["helper_count"] == "recorded_and_within_each_grant"
    assert sorted((row["allowed"], row["opened_in_ledger"]) for row in detail["helpers"]) == [(0, 0)] * 3 + [(3, 3)]

    found, message, detail, _ = said(tmp_path, capsys, helped(3, complete=False))
    assert found == GOOD, message
    assert detail["helper_count"] == "not_recorded"


def test_more_helpers_than_the_grant_allows_is_a_contradiction_either_way(tmp_path, capsys):
    found, message, _ = answer(helped(2, complete=False), tmp_path, capsys)
    assert found == (1, "disproved", "CONSERVATION_HELPERS_EXCEED_GRANT"), message
    found, message, _ = answer(helped(2), tmp_path, capsys)
    assert found == (1, "disproved", "CONSERVATION_HELPERS_EXCEED_GRANT"), message
    # A ledger that balances against a larger limit than the signed grant's.
    found, message, _ = answer(helped(2, stated=3), tmp_path, capsys)
    assert found == (1, "disproved", "CONSERVATION_HELPERS_EXCEED_GRANT"), message
    found, message, _ = answer(helped(5, stated=4), tmp_path, capsys)
    assert found == (1, "disproved", "CONSERVATION_HELPERS_EXCEED_GRANT"), message


def test_a_grant_without_a_helper_limit_says_so(tmp_path, capsys):
    found, message, detail = answer(helped(None, complete=False), tmp_path, capsys)
    assert found == GOOD, message
    assert [row["opened_in_ledger"] for row in detail["helpers"] if row["allowed"] is None] == [3] and detail["helper_count"] == "not_recorded"


def test_every_result_says_what_it_does_not_establish(tmp_path, capsys):
    for tree, options in ((tco._online_only(), {}), (tco._online_only(), {"reviews": []})):
        claim = conservation.verify_conservation(
            tree.document, reviews=[], expected_root=tree.root["edge_digest"], expected_project=fx.PROJECT,
            expected_challenge=tc.CHALLENGE, issuer_keys=[], key_manifest_source=None)["claims"][0]
        assert claim["epistemic_state"]["helper_count"] == "not_recorded"
        assert claim["epistemic_state"]["distinct_tasks"] == "not_checked"
        assert claim["epistemic_state"]["unused_slice_grant"] == "joined_by_agent_envelope_parent_and_budget"
