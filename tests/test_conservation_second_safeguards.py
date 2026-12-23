"""Checks of ``authority.conservation.v1`` that an earlier check usually answers first, each shown to refuse alone.

Removing any one of them used to go unnoticed. Except for the first test, each calls the function itself with input that
the earlier layer would normally have stopped, or says which layer it replaces.
"""
import pytest

import offline_fixtures as fx
import test_conservation as tc
import test_conservation_consistency as cc
from keel_verifier import conservation as c
from test_conservation import _one_id_each  # noqa: F401 - every grant has its own id, as in Keel

ZERO = {"calls": 0, "usd_micros": 0}
SETTLED = {name: ZERO for name in ("settled", "outstanding", "charged_without_journal")}


def refused(code, verdict, call, *args):
    with pytest.raises(c.Finding) as found:
        call(*args)
    assert (found.value.code, found.value.verdict) == (code, verdict)


def test_the_ledger_must_be_for_the_expected_project(tmp_path, capsys):
    code, verdict, reason, *_ = tc._run(cc.leased(), tmp_path, capsys, reviews=[], project=cc.OTHER)
    assert (code, verdict, reason) == (1, "disproved", "CONSERVATION_PROJECT_MISMATCH")


def test_one_grant_never_opens_two_slices(tmp_path, capsys, monkeypatch):
    join = c._join

    def twice(links, root, supply, slices):
        join(links, root, supply, slices)
        slices["another slice"] = root

    monkeypatch.setattr(c, "_join", twice)
    code, verdict, reason, *_ = cc.tco._run(cc.leased(), tmp_path, capsys)
    assert (code, verdict, reason) == (1, "disproved", "CONSERVATION_GRANT_CARVED_TWICE")


@pytest.mark.parametrize("depth", [True, False, "0", None, 0.0])
@pytest.mark.parametrize("below", [True, False])
def test_a_delegation_depth_is_a_whole_number(depth, below):
    tree = cc.leased()
    grants = [tree.leaf["payload"], tree.root["payload"]]
    c._within(*grants)
    grants[0 if below else 1]["creation_policy"]["remaining_depth"] = depth
    with pytest.raises(c.Finding) as found:
        c._within(*grants)
    assert str(found.value.message) == "a grant states no readable delegation depth"


@pytest.mark.parametrize("held", [{"calls": 1, "usd_micros": 0}, {"calls": 0, "usd_micros": 1}])
def test_nothing_may_still_be_held(held):
    refused("CONSERVATION_NOT_SETTLED", "insufficient_evidence", c._settled,
            {"budget_allocation_events": []}, {**SETTLED, "outstanding": held}, {}, {}, set(), {})


def test_a_ledger_without_a_root_budget_proves_nothing():
    refused("CONSERVATION_LEDGER_ROOT_MISSING", "insufficient_evidence", c._settled,
            {"budget_allocation_events": []}, SETTLED, {}, {}, set(), {})


def test_a_row_of_another_root_is_out_of_scope():
    row = {"allocation_id": "theirs", "seq": 1, "conservation": {"root_allocation_id": "their root"}}
    refused("CONSERVATION_LEDGER_ROW_UNEXPLAINED", "unverifiable_scope", c._settled,
            {"budget_allocation_events": [row]}, SETTLED, {"ours": "grant"}, {}, set(), {})


def test_a_sum_that_does_not_close_is_a_contradiction(tmp_path, capsys, monkeypatch):
    rows = c._ledger_rows

    def one_too_many(events):
        found = list(rows(events))
        name = next(iter(found[2]))
        found[2] = {**found[2], name: {**found[2][name], "calls": found[2][name]["calls"] + 1}}
        return tuple(found)

    monkeypatch.setattr(c, "_ledger_rows", one_too_many)
    code, verdict, reason, *_ = cc.tco._run(cc.leased(), tmp_path, capsys)
    assert (code, verdict, reason) == (1, "disproved", "CONSERVATION_SUM_MISMATCH")


def test_an_unknown_lease_format_has_no_rules():
    document = cc.leased().document
    body = c._body(document)
    body["offline_leases"][0]["bundle"]["lease"]["payload"]["type"] = "inspection.lease.v9"
    refused("CONSERVATION_LEASE_FORMAT", "unverifiable_scope", c._leased, body, [], None, None)


GOOD = {name: ("supported", None) for name in (*c.REVIEW_CLAIMS, c.LINKAGE_CLAIM)}


def review(claims=GOOD, **body):
    return c.Review(claims, {
        "project_id": fx.PROJECT, "decision_state": {"decision": "allow"},
        "semantic_binding": {"semantic_id": c.DELEGATE}, "authorization_facts": {"version": c.FACTS_V2},
        "review_transition": {"signed_event": {"event_type": "permit.challenge_approved", "to_decision": "allow"}},
        "scope_evidence": [{"version": c.LINKAGE, "authority_grant": {"edge_digest": "a" * 64}}], **body})


@pytest.mark.parametrize("verdict", ["disproved", "insufficient_evidence", "unverifiable_scope"])
def test_a_review_whose_link_to_the_grant_is_not_supported_is_not_used(verdict):
    refused("CONSERVATION_REVIEW_NOT_LINKED", verdict, c._issued,
            [review({**GOOD, c.LINKAGE_CLAIM: (verdict, "SOMETHING_ELSE")})], fx.PROJECT, None)


def test_older_review_facts_do_not_state_calls_and_tools():
    refused("CONSERVATION_REVIEW_FACTS_INCOMPLETE", "insufficient_evidence", c._issued,
            [review(authorization_facts={"version": "older"})], fx.PROJECT, None)


@pytest.mark.parametrize("count", [0, 2])
def test_a_review_names_exactly_one_issued_grant(count):
    refused("CONSERVATION_REVIEW_NOT_LINKED", "insufficient_evidence", c._issued,
            [review(scope_evidence=review().body["scope_evidence"] * count)], fx.PROJECT, None)


def test_an_unsigned_link_to_a_grant_is_not_believed():
    refused("CONSERVATION_REVIEW_NOT_LINKED", "disproved", c._issued, [review()], fx.PROJECT, None)
