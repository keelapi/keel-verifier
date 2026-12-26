"""``authority.conservation.v1`` and the ledger row Keel keeps for a request it refused.

Keel refuses a request for a slice that asks for more calls than its parent slice has left, and signs a row that says
so. The row moves nothing. The claim reads that one kind, checks it, and counts it. Every other refusal row is work
the claim has no rule for: it is never counted and never called a contradiction.
"""
import json

import pytest

import offline_fixtures as fx
import test_conservation as tc
from keel_verifier import conservation as c
from test_conservation import _one_id_each  # noqa: F401 - every grant has its own id, as in Keel

ROOT_GRANT, LEAF_GRANT = "the root's grant", "the slice's grant"  # their digests, filled in by ``placed``
NO_RULE = (2, "unverifiable_scope", "CONSERVATION_REFUSAL_UNEXPLAINED")


def refusal(*, limit=95, asked=96, **changes):
    """The row keel-api writes, field for field. ``changes`` to the row, or to its payload under ``part``."""

    part = {"version": c.REFUSAL, "kind": c.REFUSAL_KIND, "reason_code": c.REFUSAL_REASON, "evaluator_version": "1",
            "limit": {"calls": limit, "usd_micros": 0}, "used": None, "requested": {"calls": asked, "usd_micros": 0},
            "parent_edge_digest": ROOT_GRANT}
    part.update(changes.pop("part", {}))
    for name in changes.pop("without", ()):
        del part[name]
    row = {"allocation_id": fx.ROOT_ALLOCATION, "transition": c.REFUSAL_TRANSITION, "metric": "refused_usd_micros",
           "amount": 0, "unit": "usd_micros", "is_active": None, "idempotency_key": "r4-ledger:refused:1",
           "conservation": part}
    row.update(changes)
    return row


def placed(row):
    """``row`` with the digest of the grant it names. Grant ids are set per test, so the digests are read here."""

    part, tree = row.get("conservation"), tc._tree()
    names = {ROOT_GRANT: tree.root["edge_digest"], LEAF_GRANT: tree.leaf["edge_digest"]}
    if isinstance(part, dict) and part.get("parent_edge_digest") in names:
        row = {**row, "conservation": {**part, "parent_edge_digest": names[part["parent_edge_digest"]]}}
    return row


def run(tmp_path, capsys, row, *, early=False):
    def add(ledger):
        ledger._row(placed(row))

    tree = tc._tree(before=add) if early else tc._tree(extra=add)
    return tc._run(tree, tmp_path, capsys)


def test_a_refused_request_moves_nothing_and_is_counted(tmp_path, capsys):
    plain = tc._run(tc._tree(), tmp_path, capsys)
    code, verdict, reason, message, detail = run(tmp_path, capsys, refusal())
    assert (code, verdict, reason) == (0, "supported", "AUTHORITY_CONSERVED")
    assert detail["refused_requests"] == 1 and plain[4]["refused_requests"] == 0
    assert message == plain[3]
    assert all(detail[name] == plain[4][name] for name in ("given", "charged", "left"))


@pytest.mark.parametrize("evaluator", ["1", "2"])
def test_both_evaluators_keel_has_released_are_read(evaluator, tmp_path, capsys):
    assert c.REFUSAL_EVALUATORS == ("1", "2")
    code, verdict, reason, _, detail = run(tmp_path, capsys, refusal(part={"evaluator_version": evaluator}))
    assert (code, verdict, reason, detail["refused_requests"]) == (0, "supported", "AUTHORITY_CONSERVED", 1)


@pytest.mark.parametrize("evaluator", ["1", "2"])
def test_every_other_check_holds_under_either_evaluator(evaluator, tmp_path, capsys):
    for row in (refusal(asked=95), refusal(limit=94, asked=95), refusal(part={"parent_edge_digest": "f" * 64}),
                refusal(part={"kind": "child_grant_helper_limit"}), refusal(amount=1)):
        row = {**row, "conservation": {**row["conservation"], "evaluator_version": evaluator}}
        assert run(tmp_path, capsys, row)[:3] == NO_RULE


def test_a_refusal_may_state_any_balance_the_ledger_showed_before_it(tmp_path, capsys):
    # Keel writes the row after the refused request has ended. Here the slice returned 3 calls in between.
    for limit in (100, 95, 98):
        assert run(tmp_path, capsys, refusal(limit=limit, asked=limit + 1))[:3] == (0, "supported", "AUTHORITY_CONSERVED")


def test_a_refusal_before_any_other_work_is_read(tmp_path, capsys):
    code, verdict, reason, _, detail = run(tmp_path, capsys, refusal(), early=True)
    assert (code, verdict, reason, detail["refused_requests"]) == (0, "supported", "AUTHORITY_CONSERVED", 1)


def test_the_epistemic_state_says_what_a_refusal_row_is(tmp_path, capsys):
    tree = tc._tree(extra=lambda ledger: ledger._row(placed(refusal())))
    keys = fx.manifest()["keys"] + [{
        "key_id": tc.EXPORT_KEY[2], "algorithm": "ed25519", "public_key": "ed25519:" + tc.EXPORT_KEY[1],
        "purpose": "export_signing", "status": "active", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None}]
    result = c.verify_conservation(
        tree.document, reviews=tree.reviews, expected_root=tree.root["edge_digest"], expected_project=fx.PROJECT,
        expected_challenge=tc.CHALLENGE, issuer_keys=keys, key_manifest_source=None)
    assert result["claims"][0]["epistemic_state"]["refused_requests"] == \
        "moved_nothing_and_recorded_by_keel_after_the_refusal"


OTHER = {
    "another version": refusal(part={"version": "keel.budget_request_refusal.v2"}),
    "no payload": refusal(conservation=None),
    "a payload that is not an object": refusal(conservation="refused"),
    "another transition": refusal(transition="request_denied"),
    "a helper limit": refusal(part={"kind": "child_grant_helper_limit"}),
    "the signed remainder": refusal(part={"kind": "child_allocation_signed_remaining"}),
    "the envelope total": refusal(part={"kind": "child_allocation_envelope_total"}),
    "another reason": refusal(part={"reason_code": "agent_child_allocation_exceeds_envelope"}),
    "a later evaluator": refusal(part={"evaluator_version": "3"}),
    "an evaluator before the first": refusal(part={"evaluator_version": "0"}),
    "an evaluator written another way": refusal(part={"evaluator_version": "2.0"}),
    "an evaluator that is a number": refusal(part={"evaluator_version": 2}),
    "a list of evaluators": refusal(part={"evaluator_version": ["1", "2"]}),
    "no evaluator": refusal(part={"evaluator_version": None}),
    "a field too many": refusal(part={"note": "ignore this row"}),
    "a field too few": refusal(without=["used"]),
    "an amount": refusal(amount=1),
    "an amount that is true": refusal(amount=False),
    "a Permit": refusal(permit_id="7a1d0c2e-0000-4000-8000-0000000000ff"),
    "a hold": refusal(reservation_id="offline-lease:1"),
    "an active flag": refusal(is_active=False),
    "another metric": refusal(metric="refused_calls"),
    "another unit": refusal(unit="calls"),
    "something used": refusal(part={"used": {"calls": 5, "usd_micros": 0}}),
    "no limit": refusal(part={"limit": None}),
    "no call limit": refusal(part={"limit": {"calls": None, "usd_micros": 0}}),
    "a limit below zero": refusal(part={"limit": {"calls": -1, "usd_micros": 0}}),
    "a limit that is true": refusal(part={"limit": {"calls": True, "usd_micros": 0}}),
    "a limit with helpers": refusal(part={"limit": {"calls": 95, "usd_micros": 0, "helpers": 4}}),
    "a request with no calls": refusal(part={"requested": {"calls": None, "usd_micros": 0}}),
    "a request for money": refusal(part={"requested": {"calls": 96, "usd_micros": 1}}),
    "a request the limit allows": refusal(asked=95),
    "a smaller request": refusal(asked=1),
    "another grant": refusal(part={"parent_edge_digest": "f" * 64}),
    "no grant": refusal(part={"parent_edge_digest": None}),
    "a limit the ledger never shows": refusal(limit=94, asked=95),
    "a limit with money the ledger never shows": refusal(part={"limit": {"calls": 95, "usd_micros": 1}}),
    "a refusal payload on a movement": refusal(transition="partition_release"),
}


@pytest.mark.parametrize("name", OTHER)
def test_any_other_refusal_row_has_no_rule(name, tmp_path, capsys):
    assert run(tmp_path, capsys, OTHER[name])[:3] == NO_RULE


def test_a_limit_the_ledger_shows_only_later_is_not_enough(tmp_path, capsys):
    # 98 calls are left on the root only after the slice returns 3; this row is signed before that.
    assert run(tmp_path, capsys, refusal(limit=98, asked=99), early=True)[:3] == NO_RULE


def test_a_refusal_on_a_slice_names_that_slices_grant(tmp_path, capsys):
    # The holder's slice has 5 calls, then 4, then 3, and 0 once it returns them.
    on_slice = {"allocation_id": fx.SLICE, "limit": 3, "asked": 4}
    assert run(tmp_path, capsys, refusal(**on_slice))[:3] == NO_RULE  # names the root's grant, not the slice's
    code, verdict, reason, *_ = run(tmp_path, capsys, refusal(**on_slice, part={"parent_edge_digest": LEAF_GRANT}))
    assert (code, verdict, reason) == (0, "supported", "AUTHORITY_CONSERVED")


def test_a_refusal_row_is_under_the_ledgers_signature(tmp_path, capsys):
    tree = tc._tree(extra=lambda ledger: ledger._row(placed(refusal())))
    row = next(row for row in tree.document["budget_allocation_events"] if row["transition"] == c.REFUSAL_TRANSITION)
    row["conservation"]["requested"]["calls"] = 97
    code, verdict, reason, *_ = tc._run(tree, tmp_path, capsys)
    assert (verdict, reason) != ("supported", "AUTHORITY_CONSERVED") and code != 0
    assert reason == "CONSERVATION_LEDGER_NOT_SUPPORTED", json.dumps(reason)


def test_a_movement_this_claim_cannot_place_is_still_refused(tmp_path, capsys):
    tree = tc._tree(extra=lambda ledger: (ledger._row(placed(refusal())), ledger.permit("reserve", "r1", 0)))
    assert tc._run(tree, tmp_path, capsys)[:3] == (2, "unverifiable_scope", "CONSERVATION_LEDGER_ROW_UNEXPLAINED")
