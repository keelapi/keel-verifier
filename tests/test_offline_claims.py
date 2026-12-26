"""Offline enforcement: lease v2 and the offline.lease, offline.journal and offline.accounting claims."""

from __future__ import annotations

import base64
import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

import offline_fixtures as fx
import offline_vectors
from conftest import as_trust_root
from keel_verifier import inspection, inspection_offline, offline_observation, offline, verifier
from keel_verifier.grant_tools import read_tool_limits

T = fx.NOT_BEFORE
VECTORS = Path(__file__).resolve().parent / "vectors" / "offline"


def _keys():
    return fx.manifest()["keys"]


def _verify(document, tmp_path):
    """Verify the export with Keel's receipts in it, as keel-api writes one."""

    source = fx.write_manifest(tmp_path)
    document = fx.witnessed(document)
    return offline.verify_offline_export(document, issuer_keys=_keys(), key_manifest_source=as_trust_root(source))


# These journals carry no receiver records, so whether their calls ran is not known.
JOURNALED = {**dict.fromkeys(offline.CLAIMS, "supported"), "offline.execution.v1": "insufficient_evidence"}


def _claims(result):
    return {claim["name"]: claim for claim in result["claims"]}


def _open_scenario(allows=2):
    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    ledger.hold("reserve", lease["id"], 0, 5)
    calls = [("database.rows.read", {"table": "orders", "row_limit": 10}), ("ticket.create", {"title": "restock"})]
    for index in range(allows):
        record, arguments = calls[index % 2]
        ledger.settle(journal.allow(record, arguments, at=T + 10_000 * (index + 1)))
    return bundle, journal, ledger


# --- offline.lease.v1 ---------------------------------------------------------


def test_lease_v2_signed_by_keel_key_supported(tmp_path):
    result = offline.verify_lease_v2(fx.lease_bundle(), _keys())
    assert result["verdict"] == "supported", result
    assert result["lease"]["type"] == "inspection.lease.v2"

    # The same key given alone, as --expected-public-key does.
    alone = offline.issuer_keys_from_public_key("ed25519:" + fx.public("issuer"))
    assert offline.verify_lease_v2(fx.lease_bundle(), alone)["verdict"] == "supported"

    bundle, journal, ledger = fx.closed_scenario()
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.lease.v1"]
    assert claim["verdict"] == "supported"
    assert claim["subjects"][0]["id"] == fx.LEASE_ID


def test_lease_v2_wrong_key_disproved(tmp_path):
    forged = offline.verify_lease_v2(fx.lease_bundle(signer="other"), _keys())
    assert (forged["verdict"], forged["reason_code"]) == ("disproved", "OFFLINE_LEASE_SIGNATURE_INVALID")

    unpinned = fx.lease_payload()
    unpinned["issuer_key_id"] = fx.key_id("other")
    result = offline.verify_lease_v2(fx.lease_bundle(unpinned, signer="other"), _keys())
    assert (result["verdict"], result["reason_code"]) == ("disproved", "OFFLINE_LEASE_ISSUER_KEY_UNKNOWN")

    # A Keel key that was not yet valid when the lease was issued does not count.
    late = fx.manifest(valid_from="2027-06-01T00:00:00+00:00")["keys"]
    assert offline.verify_lease_v2(fx.lease_bundle(), late)["reason_code"] == "OFFLINE_LEASE_ISSUER_KEY_UNKNOWN"

    bundle, journal, ledger = fx.closed_scenario()
    document = fx.export([fx.lease_bundle(signer="other")], [journal], ledger)
    claims = _claims(_verify(document, tmp_path))
    assert claims["offline.lease.v1"]["verdict"] == "disproved"
    assert claims["offline.journal.v1"]["verdict"] == "insufficient_evidence"


@pytest.mark.parametrize("case", json.loads((VECTORS / "leases.json").read_text())["cases"],
                         ids=lambda case: case["name"])
def test_lease_vectors(case):
    keys = json.loads((VECTORS / "leases.json").read_text())["issuer_keys"]
    result = offline.verify_lease_v2(case["bundle"], keys)
    assert {"verdict": result["verdict"], "reason_code": result["reason_code"]} == case["expected"]


LEASES_V3 = json.loads((VECTORS / "leases_v3.json").read_text())


def _answer(result):
    return {"verdict": result["verdict"], "reason_code": result["reason_code"]}


@pytest.mark.parametrize("case", LEASES_V3["cases"], ids=lambda case: case["name"])
def test_lease_v3_vectors(case):
    keys = LEASES_V3["issuer_keys"]
    assert _answer(offline.verify_lease(case["bundle"], keys)) == case["expected"]
    # What a component that knows only v2 says about the same bytes.
    assert _answer(offline.verify_lease_v2(case["bundle"], keys)) == case["expected_v2_reader"]


@pytest.mark.parametrize("case", json.loads((VECTORS / "leases.json").read_text())["cases"],
                         ids=lambda case: case["name"])
def test_released_v2_leases_answer_the_same_through_verify_lease(case):
    # The whole answer, message included: v3 changes nothing about a v2 lease.
    keys = json.loads((VECTORS / "leases.json").read_text())["issuer_keys"]
    assert offline.verify_lease(case["bundle"], keys) == offline.verify_lease_v2(case["bundle"], keys)


def test_verify_lease_v3_reads_only_v3():
    assert offline.verify_lease_v3(fx.lease_v3(), _keys())["verdict"] == "supported"
    result = offline.verify_lease_v3(fx.lease_bundle(), _keys())
    assert (result["verdict"], result["reason_code"]) == ("disproved", "OFFLINE_LEASE_PROFILE")


@pytest.mark.parametrize("bundle", [None, [], {}, {"lease": None}, {"lease": {"payload": []}}, {"lease": []}])
def test_verify_lease_never_raises_on_a_malformed_bundle(bundle):
    assert offline.verify_lease(bundle, _keys())["verdict"] == "disproved"


def _v3_scenario(bundle, *, slice_=(50_000, 5)):
    lease = bundle["lease"]["payload"]
    journal, ledger = fx.Journal(lease), fx.Ledger(slice_=slice_)
    ledger.hold("reserve", lease["id"], 0, 5)
    ledger.settle(journal.allow("ticket.create", {"title": "restock"}, at=T + 10_000))
    return journal, ledger


def test_v3_lease_carries_its_journal_and_charges_through_the_export(tmp_path):
    bundle = fx.lease_v3()
    journal, ledger = _v3_scenario(bundle)
    claims = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))
    assert claims["offline.lease.v1"]["verdict"] == "supported", claims["offline.lease.v1"]
    assert "scope permits every tool" in claims["offline.lease.v1"]["subjects"][0]["message"]
    assert claims["offline.journal.v1"]["verdict"] == "insufficient_evidence"  # not closed yet
    assert claims["offline.accounting.v1"]["verdict"] == "supported", claims["offline.accounting.v1"]


@pytest.mark.parametrize("group", ["decisions", "ranged_decisions"])
def test_grant_tool_limit_vectors(group):
    vectors = LEASES_V3[group]
    lease = {"offline_policy": vectors["policy"], "prices_usd_micros": fx.PRICES}
    tools = read_tool_limits(vectors["tools"])
    for case in vectors["cases"]:
        decision, rule, reason = offline._replay(lease, _vector_request(case), case["lower_time"],
                                                 case["prior_allowed_upper_times"], tools)
        assert (decision, None if rule is None else rule["index"], reason) == tuple(
            case["expected"][field] for field in ("decision", "rule_index", "reason")), case["name"]


LIMITED = {"constraints": {"tools": offline_vectors.LIMITED_TOOLS}}
ORDERS = {"table": "orders", "row_limit": 10}


def _limited_journal(edit):
    bundle = fx.lease_v3(fx.scoped_grant(scope=LIMITED))
    journal = fx.Journal(bundle["lease"]["payload"])
    edit(journal)
    return bundle, journal


def _walk(bundle, journal, edge="own"):
    return offline.check_journal(bundle["lease"]["payload"], fx.public("issuer"), journal.entries, [], _keys(),
                                 bundle["edge"]["payload"] if edge == "own" else edge)


def test_journal_under_a_tool_limit_accepts_what_the_grant_allows_and_refuses():
    def edit(journal):
        journal.allow("database.rows.read", ORDERS, at=T + 10_000)
        journal.refuse("deny", "outside_grant", "database.rows.read", {**ORDERS, "row_limit": 11}, at=T + 11_000)
    walk = _walk(*_limited_journal(edit))
    assert (walk["contiguous"], walk["highest"]) == (2, 2)


def test_journal_that_allows_a_call_outside_the_tool_limit_is_disproved():
    with pytest.raises(offline.Finding) as caught:
        _walk(*_limited_journal(
            lambda journal: journal.allow("database.rows.read", {**ORDERS, "row_limit": 11}, at=T + 10_000)))
    assert (caught.value.verdict, caught.value.code) == ("disproved", "OFFLINE_JOURNAL_DECISION_NOT_GIVEN")


@pytest.mark.parametrize("edit", [
    lambda journal: journal.refuse("deny", "outside_grant", "database.rows.read", ORDERS, at=T + 10_000),
    lambda journal: journal.refuse("deny", "policy_denied", "database.rows.read", {**ORDERS, "row_limit": 11},
                                   at=T + 10_000),
], ids=["refusal_the_grant_does_not_give", "refusal_for_another_reason"])
def test_journal_whose_refusal_the_tool_limit_does_not_give_is_not_confirmed(edit):
    walk = _walk(*_limited_journal(edit))
    assert walk["unreproduced_refusals"] == [1]
    assert offline.journal_verdict(walk)[:2] == ("insufficient_evidence", "OFFLINE_JOURNAL_REFUSAL_NOT_REPRODUCED")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


REPEATED = _b64(b'{"title":"a","title":"b"}')
BUNDLES = {"v2": fx.lease_bundle, "v3": fx.lease_v3}


def _ticket_journal(version, write, *args, **kwargs):
    bundle = BUNDLES[version]()
    journal = fx.Journal(bundle["lease"]["payload"])
    getattr(journal, write)(*args, "ticket.create", None, at=T + 10_000, **kwargs)
    return bundle, journal


@pytest.mark.parametrize("version", BUNDLES)
@pytest.mark.parametrize("reason,content", [
    ("repeated_argument", REPEATED),
    ("invalid_tool_arguments", _b64(b'{"title":"a\xff"}')),
    ("invalid_tool_arguments", _b64(b'\xef\xbb\xbf{"title":"a"}')),
    ("invalid_tool_arguments", _b64('{"title":"a"}'.encode("utf-16"))),
], ids=["repeated", "not_utf8", "byte_order_mark", "utf16"])
def test_a_refusal_of_bytes_two_readers_read_differently_is_accepted(version, reason, content):
    assert _walk(*_ticket_journal(version, "refuse", "deny", reason, content=content))["highest"] == 1


@pytest.mark.parametrize("version", BUNDLES)
def test_a_refusal_for_a_repeat_the_call_does_not_have_is_not_reproduced(version):
    walk = _walk(*_ticket_journal(version, "refuse", "deny", "repeated_argument", content=_b64(b'{"title":"a"}')))
    assert walk["unreproduced_refusals"] == [1]


def test_a_v3_site_may_not_allow_a_repeated_argument():
    with pytest.raises(offline.Finding) as caught:
        _walk(*_ticket_journal("v3", "allow", content=REPEATED))
    assert (caught.value.verdict, caught.value.code) == ("disproved", "OFFLINE_JOURNAL_DECISION_NOT_GIVEN")


def test_a_released_v2_journal_with_a_repeated_argument_keeps_its_verdict_and_says_so(tmp_path):
    bundle, journal = _ticket_journal("v2", "allow", content=REPEATED)
    journal.install_revocation(at=T + 40_000)
    ledger = fx.Ledger()
    ledger.hold("reserve", bundle["lease"]["payload"]["id"], 0, 5)
    ledger.settle(journal.entries[0])
    ledger.hold("release", bundle["lease"]["payload"]["id"], 0, 4)
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.journal.v1"]
    assert claim["verdict"] == "supported", claim
    assert "entries [1] allow calls whose arguments repeat a name" in claim["subjects"][0]["message"]


@pytest.mark.parametrize("version", BUNDLES)
def test_one_record_with_a_repeated_argument(version):
    def check(bundle, journal):
        return offline_observation._check_rules(
            {"site_time": {"lower": T + 10_000, "upper": T + 10_500}}, bundle["lease"]["payload"],
            bundle["edge"]["payload"], journal.entries[0]["payload"])
    assert "give this refusal" in check(*_ticket_journal(version, "refuse", "deny", "repeated_argument",
                                                         content=REPEATED))
    allowed = _ticket_journal(version, "allow", content=REPEATED)
    if version == "v2":
        assert "arguments repeat a name" in check(*allowed)
    else:
        with pytest.raises(offline_observation.ObservationFinding) as caught:
            check(*allowed)
        assert caught.value.code == "OFFLINE_OBSERVATION_DECISION_NOT_GIVEN"


@pytest.mark.parametrize("edge", [None, {}, fx.scoped_grant()["payload"]], ids=["missing", "empty", "another_grant"])
def test_v3_journal_is_not_checked_without_the_lease_s_own_grant(edge):
    bundle, journal = _limited_journal(lambda j: j.allow("database.rows.read", ORDERS, at=T + 10_000))
    with pytest.raises(offline.Finding) as caught:
        _walk(bundle, journal, edge)
    assert (caught.value.verdict, caught.value.code) == ("insufficient_evidence", "OFFLINE_JOURNAL_GRANT_REQUIRED")


def test_export_disproves_a_call_the_grant_does_not_allow(tmp_path):
    bundle, journal = _limited_journal(
        lambda j: j.allow("database.rows.read", {**ORDERS, "row_limit": 11}, at=T + 10_000))
    ledger = fx.Ledger()
    ledger.hold("reserve", bundle["lease"]["payload"]["id"], 0, 5)
    ledger.settle(journal.entries[0])
    claims = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))
    assert claims["offline.lease.v1"]["verdict"] == "supported"
    assert (claims["offline.journal.v1"]["verdict"], claims["offline.journal.v1"]["reason_code"]) == (
        "disproved", "OFFLINE_JOURNAL_DECISION_NOT_GIVEN")


def test_unknown_lease_version_is_unsupported_in_an_export(tmp_path):
    bundle = fx.lease_v3(version="inspection.lease.v4")
    journal, ledger = _v3_scenario(bundle)
    claims = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))
    assert (claims["offline.lease.v1"]["verdict"], claims["offline.lease.v1"]["reason_code"]) == (
        "insufficient_evidence", "OFFLINE_LEASE_VERSION_UNSUPPORTED")
    assert "supported" not in {claims[name]["verdict"] for name in ("offline.journal.v1", "offline.accounting.v1")}


def test_v2_message_never_claims_the_grant_scope_was_checked():
    assert "scope" not in offline.verify_lease(fx.lease_bundle(), _keys())["message"]


def test_lease_v1_and_v2_do_not_cross():
    trust = {"issuer": fx.public("issuer"), "project": fx.PROJECT}
    with pytest.raises(ValueError, match="unexpected signed profile"):
        inspection.verify_lease(fx.lease_bundle(), trust)
    assert offline.verify_lease_v2(fx.lease_bundle(), _keys())["verdict"] == "supported"


def test_lease_slice_must_match_signed_ledger(tmp_path):
    payload = fx.lease_payload()
    payload["allocation"]["parent_allocation_id"] = "7a1d0c2e-0000-4000-8000-00000000ffff"
    bundle = fx.lease_bundle(payload)
    _, journal, ledger = fx.closed_scenario()
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.lease.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_LEASE_SLICE_MISMATCH")


def test_calls_only_lease_needs_an_explicit_zero_price():
    # D9: a missing or null price is invalid, never read as 0. A calls-only lease prices every tool at 0.
    for price, code in ((None, "OFFLINE_LEASE_INVALID"), ("missing", "OFFLINE_LEASE_INVALID"),
                        (100, "OFFLINE_LEASE_PRICE_NOT_ZERO")):
        payload = fx.lease_payload()
        if price == "missing":
            del payload["prices_usd_micros"]["ticket.create"]
        else:
            payload["prices_usd_micros"]["ticket.create"] = price
        result = offline.verify_lease_v2(fx.lease_bundle(payload), _keys())
        assert (result["verdict"], result["reason_code"]) == ("disproved", code), (price, result)
    assert set(fx.lease_payload()["prices_usd_micros"].values()) == {0}


def test_priced_lease_is_not_checked_at_launch(tmp_path):
    payload = fx.lease_payload(hold_money=1_000)
    payload["prices_usd_micros"]["ticket.create"] = 100
    result = offline.verify_lease_v2(fx.lease_bundle(payload), _keys())
    assert (result["verdict"], result["reason_code"]) == ("insufficient_evidence",
                                                          "OFFLINE_LEASE_PRICED_MODE_UNSUPPORTED")


def test_lease_lifetimes_follow_d4():
    payload = fx.lease_payload()
    assert payload["expires"] - payload["not_before"] == 8 * 3_600_000
    payload["expires"] = payload["not_before"] + 24 * 3_600_000
    assert offline.verify_lease_v2(fx.lease_bundle(payload), _keys())["verdict"] == "supported"


# --- offline.journal.v1 -------------------------------------------------------


def test_journal_gap_reports_missing_range(tmp_path):
    bundle, journal, ledger = fx.closed_scenario()
    document = fx.export([bundle], [journal], ledger)
    document["offline_decisions"] = [document["offline_decisions"][0], document["offline_decisions"][3]]
    claim = _claims(_verify(document, tmp_path))["offline.journal.v1"]
    assert claim["verdict"] == "insufficient_evidence"
    assert claim["reason_code"] == "OFFLINE_JOURNAL_GAP"
    assert "2-3" in claim["message"]

    walk = offline.check_journal(bundle["lease"]["payload"], fx.public("issuer"),
                                 document["offline_decisions"], journal.revocations)
    assert walk["missing"] == [{"from": 2, "to": 3}]
    assert walk["contiguous"] == 1


def test_journal_without_end_marker_is_insufficient(tmp_path):
    bundle, journal, ledger = _open_scenario()
    claims = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))
    assert claims["offline.journal.v1"]["verdict"] == "insufficient_evidence"
    assert claims["offline.journal.v1"]["reason_code"] == "OFFLINE_JOURNAL_TAIL_UNKNOWN"
    assert claims["offline.accounting.v1"]["verdict"] == "supported"

    # A revocation for another target does not close the journal.
    journal.revocations.append(fx.revocation(bundle["lease"]["payload"], issued=T + 50_000, target="status"))
    journal._append({"decision": "policy", "reason": "revocation_installed", "revocation": journal.revocations[-1],
                     "lower_time": T + 60_000, "upper_time": T + 60_500})
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.journal.v1"]
    assert claim["reason_code"] == "OFFLINE_JOURNAL_TAIL_UNKNOWN"


def test_decision_not_given_by_policy_disproved(tmp_path):
    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    ledger.hold("reserve", lease["id"], 0, 5)
    # The policy denies more than 50 rows; this entry says it allowed 80.
    ledger.settle(journal.allow("database.rows.read", {"table": "orders", "row_limit": 80}, at=T + 10_000))
    claims = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))
    assert claims["offline.journal.v1"]["verdict"] == "disproved"
    assert claims["offline.journal.v1"]["reason_code"] == "OFFLINE_JOURNAL_DECISION_NOT_GIVEN"
    assert claims["offline.accounting.v1"]["verdict"] == "insufficient_evidence"

    # A refusal blamed on the policy when the policy allows the call is not confirmed. It gives nobody anything,
    # so it does not disprove the journal either.
    journal = fx.Journal(lease)
    journal.refuse("deny", "policy_denied", "database.rows.read", {"table": "orders", "row_limit": 10},
                   at=T + 10_000, rule_index=1)
    claim = _claims(_verify(fx.export([bundle], [journal], fx.Ledger()), tmp_path))["offline.journal.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("insufficient_evidence", "OFFLINE_JOURNAL_REFUSAL_NOT_REPRODUCED")
    assert claim["epistemic_state"]["refusals_not_reproduced"] == "1"


@pytest.mark.parametrize("tamper,code", [
    ("signature", "OFFLINE_JOURNAL_SIGNATURE_INVALID"),
    ("conflict", "OFFLINE_JOURNAL_CONFLICT"),
    ("counter", "OFFLINE_JOURNAL_COUNTER_REGRESSED"),
    ("time", "OFFLINE_JOURNAL_TIME_ORDER"),
    ("outside", "OFFLINE_JOURNAL_TIME_OUTSIDE_LEASE"),
    ("cost", "OFFLINE_JOURNAL_COST_INVALID"),
    ("after_close", "OFFLINE_JOURNAL_ALLOW_AFTER_REVOCATION"),
    ("forged_revocation", "OFFLINE_JOURNAL_REVOCATION_INVALID"),
])
def test_journal_breaks_are_disproved(tmp_path, tamper, code):
    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    read = ("database.rows.read", {"table": "orders", "row_limit": 10})
    journal.allow(*read, at=T + 10_000)
    entries = journal.entries
    if tamper == "signature":
        entries[0] = fx.sign("other", entries[0]["payload"])
    elif tamper == "conflict":
        entries.append(fx.sign("enforcer", dict(entries[0]["payload"], reason="other")))
    elif tamper == "counter":
        journal.counter = 0
        journal.allow(*read, at=T + 20_000)
    elif tamper == "time":
        journal.allow(*read, at=T + 5_000)
    elif tamper == "outside":
        journal.allow(*read, at=fx.EXPIRES - 100)
    elif tamper == "cost":
        journal.allow("ticket.create", {"title": "x"}, at=T + 20_000, cost=1)
    elif tamper == "after_close":
        journal.install_revocation(at=T + 20_000)
        journal.allow(*read, at=T + 30_000)
    elif tamper == "forged_revocation":
        forged = fx.sign("other", fx.revocation(lease, issued=T)["payload"])
        journal._append({"decision": "policy", "reason": "revocation_installed", "revocation": forged,
                         "lower_time": T + 20_000, "upper_time": T + 20_500})
    claim = _claims(_verify(fx.export([bundle], [journal], fx.Ledger()), tmp_path))["offline.journal.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", code), claim


def test_file_anchor_skips_counter_and_labels_are_reported(tmp_path):
    bundle, journal, ledger = fx.closed_scenario(anchor="file")
    for index, entry in enumerate(journal.entries):
        payload = dict(entry["payload"], tpm_counter=0)
        payload["predecessor"] = offline.digest(journal.entries[index - 1]) if index else ""
        journal.entries[index] = fx.sign("enforcer", payload)
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    for entry in journal.entries:
        if entry["payload"]["decision"] == "allow":
            ledger.settle(entry)
    ledger.spend(f"offline-lease:{fx.LEASE_ID}:unreported", 0, 3)
    claims = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))
    assert {name: claim["verdict"] for name, claim in claims.items()} == JOURNALED
    state = claims["offline.journal.v1"]["epistemic_state"]
    assert state["anchor_file"] == "1" and state["anchor_tpm"] == "0"
    assert state["decided_after_revocation"] == "0"
    assert state["no_receipt"] == "not_checked"


def test_decision_after_keel_revoked_is_charged_and_counted(tmp_path):
    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    ledger.hold("reserve", lease["id"], 0, 5)
    ledger.settle(journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 30_000))
    journal.install_revocation(at=T + 40_000, issued=T + 20_000)
    ledger.hold("release", lease["id"], 0, 4)
    claims = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))
    assert claims["offline.journal.v1"]["verdict"] == "supported"
    assert claims["offline.journal.v1"]["epistemic_state"]["decided_after_revocation"] == "1"
    assert claims["offline.accounting.v1"]["verdict"] == "supported"


# --- offline.accounting.v1 ----------------------------------------------------


def test_closed_lease_supports_all_three_claims(tmp_path):
    bundle, journal, ledger = fx.closed_scenario()
    result = _verify(fx.export([bundle], [journal], ledger), tmp_path)
    assert {claim["name"]: claim["verdict"] for claim in result["claims"]} == JOURNALED
    detail, = result["leases"]
    assert detail["state"] == "closed"
    assert detail["settled"] == {"usd_micros": 0, "calls": 2}
    assert detail["released"] == {"usd_micros": 0, "calls": 3}
    assert result["totals"]["outstanding"] == {"usd_micros": 0, "calls": 0}


def test_accounting_missing_charge_disproved(tmp_path):
    bundle, journal, _ = fx.closed_scenario()
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    ledger.settle(journal.entries[0])  # the second allowed entry (sequence 3) is never charged
    ledger.hold("release", fx.LEASE_ID, 0, 3)
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.accounting.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_ACCOUNTING_MISSING_CHARGE")
    assert "[3]" in claim["message"]


def test_accounting_extra_charge_disproved(tmp_path):
    bundle, journal, ledger = fx.closed_scenario()
    ledger.spend("inspection:" + "ab" * 32, 0)  # a charge no journal entry accounts for
    claims = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))
    assert claims["offline.lease.v1"]["verdict"] == "supported"
    claim = claims["offline.accounting.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_ACCOUNTING_CHARGE_WITHOUT_ENTRY")


@pytest.mark.parametrize("tamper,code", [
    ("charge_amount", "OFFLINE_ACCOUNTING_CHARGE_MISMATCH"),
    ("hold", "OFFLINE_ACCOUNTING_HOLD_MISMATCH"),
    ("release", "OFFLINE_ACCOUNTING_RELEASE_MISMATCH"),
    ("released_open", "OFFLINE_ACCOUNTING_RELEASED_WITHOUT_CLOSE"),
    ("unknown_lease", "OFFLINE_ACCOUNTING_UNKNOWN_LEASE"),
])
def test_accounting_mismatches_are_disproved(tmp_path, tamper, code):
    bundle, journal, _ = fx.closed_scenario()
    first, second = (entry for entry in journal.entries if entry["payload"]["decision"] == "allow")
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 4 if tamper == "hold" else 5)
    ledger.settle(first)
    if tamper == "charge_amount":
        ledger.spend("inspection:" + offline.digest(second), 1)  # charges money for a calls-only entry
    else:
        ledger.settle(second)
    if tamper == "released_open":
        journal.entries.pop()
        journal.revocations.clear()
    ledger.hold("release", fx.LEASE_ID, 0, 2 if tamper == "release" else 3)
    if tamper == "unknown_lease":
        ledger.hold("reserve", "7a1d0c2e-0000-4000-8000-00000000dead", 0, 0)
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.accounting.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", code), claim


def test_open_lease_reports_outstanding_never_available(tmp_path):
    bundle, journal, ledger = _open_scenario(allows=2)
    result = _verify(fx.export([bundle], [journal], ledger), tmp_path)
    claim = _claims(result)["offline.accounting.v1"]
    assert claim["verdict"] == "supported"
    detail, = result["leases"]
    assert detail["state"] == "open"
    assert detail["settled"] == {"usd_micros": 0, "calls": 2}
    assert detail["outstanding"] == {"usd_micros": 0, "calls": 3}
    # The signed ledger still shows the slice's unspent remainder. All its calls are held by the lease.
    assert detail["slice_signed_remainder"] == {"usd_micros": 50_000, "calls": 3}
    assert detail["available_outside_lease"] == {"usd_micros": 50_000, "calls": 0}
    assert result["totals"]["outstanding"] == {"usd_micros": 0, "calls": 3}
    assert claim["epistemic_state"]["outstanding"] == "never_counted_as_available"
    assert claim["epistemic_state"]["outstanding_calls"] == "3"
    assert "available" not in result["totals"]


def test_closed_unreported_shows_charge_without_journal(tmp_path):
    bundle, journal, _ = _open_scenario(allows=1)
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    ledger.settle(journal.entries[0])
    # An admin closed the lease after it expired: the remaining 4 calls are charged, at a price of 0 (D9).
    ledger.spend(f"offline-lease:{fx.LEASE_ID}:unreported", 0, 4)
    ledger.hold("release", fx.LEASE_ID, 0, 0)
    # The rest of the journal turns up later. It is history and charges nothing more.
    journal.allow("ticket.create", {"title": "late"}, at=T + 50_000)
    result = _verify(fx.export([bundle], [journal], ledger), tmp_path)
    claim = _claims(result)["offline.accounting.v1"]
    assert claim["verdict"] == "supported", claim
    detail, = result["leases"]
    assert detail["state"] == "closed_unreported"
    assert detail["settled"] == {"usd_micros": 0, "calls": 1}
    assert detail["charged_without_journal"] == {"usd_micros": 0, "calls": 4}
    assert detail["outstanding"] == {"usd_micros": 0, "calls": 0}
    assert detail["history_after_close"] == 1
    assert claim["epistemic_state"]["charged_without_journal_calls"] == "4"

    short = fx.Ledger()
    short.hold("reserve", fx.LEASE_ID, 0, 5)
    short.settle(journal.entries[0])
    short.spend(f"offline-lease:{fx.LEASE_ID}:unreported", 0, 3)
    short.hold("release", fx.LEASE_ID, 0, 0)
    claim = _claims(_verify(fx.export([bundle], [journal], short), tmp_path))["offline.accounting.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_ACCOUNTING_UNREPORTED_MISMATCH")


def test_calls_only_hold_writes_explicit_zero_money_row(tmp_path):
    bundle, journal, _ = fx.closed_scenario()
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    for entry in journal.entries:
        if entry["payload"]["decision"] == "allow":
            ledger.settle(entry)
    ledger.hold("release", fx.LEASE_ID, 0, 3)
    money_row = next(row for row in ledger.rows if row["transition"] == "reserve" and row["unit"] == "usd_micros")
    assert money_row["amount"] == 0
    assert _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))[
        "offline.accounting.v1"]["verdict"] == "supported"
    without = [row for row in ledger.rows if row is not money_row]
    claim = _claims(_verify(fx.export([bundle], [journal], ledger, without), tmp_path))["offline.accounting.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_ACCOUNTING_HOLD_MISMATCH")


def test_close_unreported_charges_zero_money_in_calls_only(tmp_path):
    bundle, journal, _ = _open_scenario(allows=1)
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    ledger.settle(journal.entries[0])
    ledger.spend(f"offline-lease:{fx.LEASE_ID}:unreported", 1, 4)  # money charged for a calls-only lease
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.accounting.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_ACCOUNTING_UNREPORTED_MISMATCH")


def test_file_mode_close_charges_the_remainder(tmp_path):
    # D14: a file-mode lease frees nothing at close; its unused calls are charged like close-unreported.
    bundle, journal, ledger = fx.closed_scenario(anchor="file")
    assert bundle["lease"]["payload"]["anchor"] == "file"
    result = _verify(fx.export([bundle], [journal], ledger), tmp_path)
    assert {claim["name"]: claim["verdict"] for claim in result["claims"]} == JOURNALED
    detail, = result["leases"]
    assert detail["state"] == "closed_remainder_charged"
    assert detail["settled"] == {"usd_micros": 0, "calls": 2}
    assert detail["charged_without_journal"] == {"usd_micros": 0, "calls": 3}
    assert detail["released"] == {"usd_micros": 0, "calls": 0}
    assert detail["outstanding"] == {"usd_micros": 0, "calls": 0}


def test_file_mode_release_of_calls_disproved(tmp_path):
    bundle, journal, _ = fx.closed_scenario(anchor="file")
    released = fx.Ledger()  # the same charges, but the close frees 3 calls instead of charging them
    released.hold("reserve", fx.LEASE_ID, 0, 5)
    for entry in journal.entries:
        if entry["payload"]["decision"] == "allow":
            released.settle(entry)
    released.hold("release", fx.LEASE_ID, 0, 3)
    claim = _claims(_verify(fx.export([bundle], [journal], released), tmp_path))["offline.accounting.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_ACCOUNTING_FILE_MODE_RELEASE")


def test_tpm_mode_close_may_free_the_remainder(tmp_path):
    bundle, journal, ledger = fx.closed_scenario(anchor="tpm")
    detail, = _verify(fx.export([bundle], [journal], ledger), tmp_path)["leases"]
    assert detail["state"] == "closed" and detail["released"] == {"usd_micros": 0, "calls": 3}


def test_accounting_requires_supported_ledger(tmp_path):
    bundle, journal, ledger = fx.closed_scenario()
    document = fx.export([bundle], [journal], ledger)
    document["budget_allocation_events"][2]["amount"] += 1  # breaks the signed chain
    claims = _claims(_verify(document, tmp_path))
    assert claims["offline.accounting.v1"]["verdict"] == "disproved"
    assert claims["offline.accounting.v1"]["reason_code"] == "OFFLINE_ACCOUNTING_LEDGER_NOT_SUPPORTED"
    assert claims["offline.lease.v1"]["reason_code"] == "OFFLINE_LEASE_SLICE_UNVERIFIED"

    del document["budget_partition_ledger_head"]
    claims = _claims(_verify(document, tmp_path))
    assert claims["offline.accounting.v1"]["verdict"] == "insufficient_evidence"


# --- Policy vectors -----------------------------------------------------------


def _vector_request(case):
    content = case.get("content_b64")
    if content is None:
        content = base64.b64encode(json.dumps(case["arguments"]).encode()).decode()
    return {"record": case["record"], "content": content}


def test_go_python_policy_vectors_agree():
    vectors = json.loads((VECTORS / "decisions.json").read_text())
    assert vectors["profile"] == inspection_offline.PRODUCT
    assert vectors["cases"]
    for case in vectors["cases"]:
        policy = vectors["policies"][case["policy"]]
        request = _vector_request(case)
        decision, rule, reason = offline._replay({"offline_policy": policy}, request, case["lower_time"],
                                                 case["prior_allowed_upper_times"])
        facts = None
        if offline._arguments_valid(policy, request):
            facts = inspection_offline._product_facts(request["record"], offline._arguments(request),
                                                      policy["schemas"][request["record"]])
        observed = {"decision": decision, "rule_index": None if rule is None else rule["index"],
                    "reason": reason, "facts": facts}
        assert observed == case["expected"], case["name"]


def test_offline_vectors_are_reproducible_and_pinned():
    built = offline_vectors.build()
    assert sorted(path.name for path in VECTORS.iterdir()) == sorted(built)
    for name, data in built.items():
        assert (VECTORS / name).read_bytes() == data, f"{name} drifted; run python tests/offline_vectors.py"
    for index in ("digests.json", "digests_v3.json", "digests_witness.json"):
        for name, expected in json.loads((VECTORS / index).read_text())["files"].items():
            assert hashlib.sha256((VECTORS / name).read_bytes()).hexdigest() == expected
    # Released with 3.50.0 and copied by keel-sidecar. Lease v3 changes none of it.
    assert hashlib.sha256((VECTORS / "digests.json").read_bytes()).hexdigest() == (
        "e03efefeb8023924c641f24b86871389b1c5f3f881ec233c85336ed0203e45df")


def test_request_vectors():
    vectors = json.loads((VECTORS / "requests.json").read_text())
    for case in vectors["cases"]:
        request = case["request"]
        assert inspection.request_digest(request) == case["expected"]["request_digest"]
        try:
            valid = offline._holder_proof(request, vectors["lease"]) == case["expected"]["request_digest"]
        except Exception:
            valid = False
        assert valid is case["expected"]["holder_proof_valid"], case["name"]


# --- Released behaviour is unchanged ------------------------------------------


def _rehearsal_export(*, closed=True):
    """A v1 rehearsal export in the released profile, without an offline policy."""

    sign = fx.sign
    project, approver, holder, enforcer = "rehearsal-project", "approver-1", "holder-1", "enforcer-1"
    trust = {"issuer": fx.public("issuer"), "operator": fx.public("other"), "approver": approver,
             "project": project, "monitor": fx.public("monitor"), "service": fx.public("service"),
             "budget": 6, "records": ["note"], "sources": ["west"],
             "holders": {holder: {"holder_key": fx.public("holder"), "enforcer_key": fx.public("enforcer"),
                                  "enforcer": enforcer}}}
    edge = {"type": "authority_edge.v1",
            "signing_key": {"key_id": inspection.key_digest(trust["operator"]), "custody_tier": "org_key"},
            "delegator": {"principal_id": approver, "principal_type": "user"},
            "delegate": {"principal_id": holder, "principal_type": "agent"}, "project_id": project,
            "parent_edge_digest": None, "creation_policy": {"may_delegate": False, "remaining_depth": 0},
            "budget_partition": None,
            "scope": {"constraints": {}, "action_verbs": ["mcp.tool.call"], "action_classes": ["tool_call"],
                      "data_classes": ["synthetic"], "resources": {"project_id": project}},
            "validity": {"not_before": fx.iso(T - 3_600_000), "not_after": fx.iso(fx.EXPIRES + 3_600_000)},
            "signed_at": fx.iso(T - 3_600_000), "policy_version": "p1"}
    lease = {"type": inspection.LEASE, "id": "lease-1", "project": project, "audience": inspection.AUDIENCE,
             "operation": inspection.OPERATION, "holder": holder, "holder_key": fx.public("holder"),
             "enforcer_key": fx.public("enforcer"), "enforcer": enforcer, "monitor_key": fx.public("monitor"),
             "service_key": fx.public("service"), "edge_digest": inspection.digest(edge), "not_before": T,
             "expires": fx.EXPIRES, "epoch": 1, "uses": 6, "approved_by": approver, "review_required": True,
             "audit_required": True, "policy": "p1", "records": ["note"], "sources": ["west"]}
    status = {"type": inspection.STATUS, "lease_id": "lease-1", "holder": holder, "project": project,
              "holder_key": lease["holder_key"], "epoch": 1, "operation": "lease.status", "not_before": T,
              "expires": fx.EXPIRES, "audit_required": True}
    body = {"id": "r1", "operation": inspection.OPERATION, "audience": inspection.AUDIENCE, "record": "note",
            "source": "west", "content": base64.b64encode(b"hello").decode()}
    proof = {"type": inspection.HOLDER, "id": "r1", "digest": inspection.request_digest(body),
             "lease_id": "lease-1", "holder": holder, "epoch": 1, "audience": inspection.AUDIENCE}
    request = {**body, "proof": sign("holder", proof)}
    baseline = {"blocked": None, "deferred": None, "review": True, "audit": True, "status": True}
    report = sign("enforcer", {
        "type": inspection.DECISION, "lease_id": "lease-1", "enforcer": enforcer, "holder": holder, "epoch": 1,
        "lease_policy": "p1", "edge_digest": lease["edge_digest"], "provenance": "agent_reported",
        "sequence": 1, "decision": "deny", "reason": "revoked", "predecessor": "", "before": 6, "after": 6,
        "policy_digest": inspection.digest(baseline), "request": request,
        "request_digest": inspection.request_digest(body), "proof_valid": True})
    history = sign("service", {"type": inspection.SERVICE, "project": project, "operator": "Keel",
                               "audience": inspection.AUDIENCE, "closed": closed, "arrivals": [],
                               "history": [], "installations": []})
    export = sign("issuer", {"type": inspection.EXPORT, "project": project, "unallocated": 0,
                             "leases": [{"lease": sign("issuer", lease), "edge": sign("other", edge),
                                         "status": sign("issuer", status)}],
                             "revocations": [], "reports": [report], "collections": {}, "history": history})
    return export, trust


@pytest.mark.parametrize("closed,verdict", [(True, "verified"), (False, "incomplete")])
def test_rehearsal_bundles_verify_unchanged(closed, verdict):
    export, trust = _rehearsal_export(closed=closed)
    assert inspection.verify_inspection_export(export, trust) == {
        "verdict": verdict, "coverage": {"lease-1": {"contiguous": 1, "missing": [], "tail": "unknown"}},
        "actions": [], "observation_closed": closed, "unbound_service_arrivals": [],
        "clock_evidence_missing": [], "rejected_service_snapshots": [],
    }
    # The rehearsal replay keeps its released semantics where the product profile follows Go.
    vectors = json.loads((VECTORS / "decisions.json").read_text())
    differing = {"empty_all_matches_nothing": "allow", "null_fact_is_absent": "deny",
                 "zero_window_always_throttles": "allow"}
    for case in vectors["cases"]:
        if case["name"] in differing:
            policy = vectors["policies"][case["policy"]]
            decision, _rule = inspection_offline.outcome(
                policy, {"record": case["record"]}, case["arguments"], lambda _window: 0)
            assert decision == differing[case["name"]], case["name"]
    with pytest.raises(ValueError, match="unknown offline policy profile"):
        inspection_offline.outcome({}, {"record": "x"}, {}, lambda _window: 0, profile="other")


def test_ledger_claim_unchanged_with_hold_and_release_entries(tmp_path):
    bundle, journal, ledger = fx.closed_scenario()
    with_holds = ledger.document()
    assert {row["transition"] for row in with_holds["budget_allocation_events"]} >= {"reserve", "release"}
    without = ledger.document([row for row in ledger.rows if row["transition"] not in {"reserve", "release"}])
    source = str(fx.write_manifest(tmp_path))
    first = verifier._adjudicate_budget_partition_ledger_v2(with_holds, key_manifest_source=as_trust_root(source))
    second = verifier._adjudicate_budget_partition_ledger_v2(without, key_manifest_source=as_trust_root(source))
    assert len(first) == len(second) == 1
    assert first[0].to_dict() == second[0].to_dict()
    assert first[0].to_dict()["verdict"] == "supported"


# --- Keel's receipts and the receiver's records (F-07) ------------------------


def _vector_result(case, manifest, tmp_path):
    source = tmp_path / "keel-keys.json"
    source.write_text(json.dumps(manifest), encoding="utf-8")
    return offline.verify_offline_export(case["export"], issuer_keys=manifest["keys"], key_manifest_source=as_trust_root(source))


@pytest.mark.parametrize("name", ["witness", "execution"])
def test_witness_vectors(name, tmp_path):
    file = json.loads((VECTORS / f"{name}.json").read_text())
    for case in file["cases"]:
        result = _vector_result(case, file["issuer_manifest"], tmp_path)
        expected = dict(case["expected"])
        calls = expected.pop("calls", None)
        [subject] = _claims(result)[file["claim"]]["subjects"]
        assert {key: subject[key] for key in expected} == expected, (case["name"], subject)
        if calls is not None:
            assert result["execution"] == [{"lease_id": fx.LEASE_ID, **calls}], case["name"]


@pytest.mark.parametrize("name", ["pins", "rotation", "revocation_timing"])
def test_vectors_from_before_receipts_are_unwitnessed_as_written(name, tmp_path):
    file = json.loads((VECTORS / f"{name}.json").read_text())
    changed = 0
    for case in file["cases"]:
        [subject] = _claims(_vector_result(case, file["issuer_manifest"], tmp_path))["offline.journal.v1"]["subjects"]
        assert subject["verdict"] != "supported"
        changed += subject["reason_code"] == "OFFLINE_JOURNAL_UNWITNESSED"
    assert changed


def test_unwitnessed_message_names_the_entries(tmp_path):
    bundle, journal, ledger = fx.closed_scenario()
    document = fx.export([bundle], [journal], ledger)
    for receipts, text in (([], "entries 1 to 4;"), ([fx.collection_receipt(journal.entries[2])], "entry 4;")):
        document["offline_leases"][0]["receipts"] = receipts
        source = str(fx.write_manifest(tmp_path))
        result = offline.verify_offline_export(document, issuer_keys=_keys(), key_manifest_source=as_trust_root(source))
        assert text in _claims(result)["offline.journal.v1"]["message"]
        assert _claims(result)["offline.accounting.v1"]["verdict"] == "supported"  # the charges are still joined


def test_journal_without_calls_needs_keels_receipt(tmp_path):
    # Nothing but the revocation is what a holder of the enforcer key would write to hide every call.
    bundle = fx.lease_bundle()
    journal = fx.Journal(bundle["lease"]["payload"])
    journal.install_revocation(at=T + 40_000)
    document = fx.export([bundle], [journal], fx.Ledger())
    source = str(fx.write_manifest(tmp_path))
    claim = _claims(offline.verify_offline_export(document, issuer_keys=_keys(), key_manifest_source=as_trust_root(source)))[
        "offline.execution.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("insufficient_evidence", "OFFLINE_EXECUTION_NO_CALLS_SHOWN")
    assert _claims(_verify(document, tmp_path))["offline.execution.v1"]["verdict"] == "supported"


def test_ingest_checks_do_not_ask_for_receipts():
    # keel-api runs these two on each upload, before it signs a receipt.
    bundle, journal, _ = fx.closed_scenario()
    walk = offline.check_journal(bundle["lease"]["payload"], fx.public("issuer"), journal.entries, journal.revocations)
    assert offline.journal_verdict(walk)[:2] == ("supported", "OFFLINE_JOURNAL_CLOSED")


@pytest.mark.parametrize("change", [
    {"status": "compromised", "compromised_at": fx.iso(T)},
    {"status": "revoked", "revoked_at": fx.iso(T + 90_000_000)},
    {"compromised_at": fx.iso(T)},  # still "active"
    {"revoked_at": fx.iso(T + 90_000_000)},
])
def test_receipt_from_a_withdrawn_key_proves_nothing_either_way(change):
    # The receipt has no time, so nothing says it was signed before the key was withdrawn, or after.
    bundle, journal, _ = fx.closed_scenario()
    lease = bundle["lease"]["payload"]
    walk = offline.check_journal(lease, fx.public("issuer"), journal.entries, journal.revocations)
    receipts = [fx.collection_receipt(journal.entries[-1], signer="issuer_next", named="issuer_next")]
    entry = fx.manifest("issuer_next")["keys"][0]
    assert offline.check_collection_receipts(receipts, lease, fx.public("issuer"), [entry], walk) == 4
    withdrawn = [dict(entry, **change)]
    assert offline.check_collection_receipts(receipts, lease, fx.public("issuer"), withdrawn, walk) == 0
    # Nor can whoever took the key disprove an honest journal with it.
    conflict = [fx.collection_receipt(journal.entries[-1], signer="issuer_next", named="issuer_next", sequence=9)]
    assert offline.check_collection_receipts(conflict, lease, fx.public("issuer"), withdrawn, walk) == 0
    # The same for the lease's own key, in a receipt that names none.
    unnamed = [fx.collection_receipt(journal.entries[-1], named=None)]
    own = [dict(fx.manifest()["keys"][0], **change)]
    assert offline.check_collection_receipts(unnamed, lease, fx.public("issuer"), own, walk) == 0
    # One the key did not sign is still a false receipt.
    forged = [fx.collection_receipt(journal.entries[-1], signer="other", named="issuer_next")]
    with pytest.raises(offline.Finding) as caught:
        offline.check_collection_receipts(forged, lease, fx.public("issuer"), withdrawn, walk)
    assert (caught.value.verdict, caught.value.code) == ("disproved", "OFFLINE_JOURNAL_RECEIPT_INVALID")


def test_dropped_call_that_keel_charged_stays_disproved_in_accounting(tmp_path):
    case = next(case for case in offline_vectors.witness()["cases"] if case["name"] == "one_allow_dropped_file")
    _bundle, _journal, ledger = fx.closed_scenario(anchor="file")
    claims = _claims(_vector_result({"export": {**case["export"], **ledger.document()}}, fx.manifest(), tmp_path))
    assert claims["offline.accounting.v1"]["reason_code"] == "OFFLINE_ACCOUNTING_CHARGE_WITHOUT_ENTRY"
    assert claims["offline.execution.v1"]["reason_code"] == "OFFLINE_EXECUTION_JOURNAL_UNVERIFIED"


# --- Command line -------------------------------------------------------------


def test_offline_cli(tmp_path, capsys):
    from keel_verifier.cli import main

    bundle, journal, ledger = fx.closed_scenario(answered=True)
    path = tmp_path / "export.json"
    document = fx.witnessed(fx.export([bundle], [journal], ledger))
    path.write_text(json.dumps(document), encoding="utf-8")
    manifest = fx.write_manifest(tmp_path)

    assert main(["offline", str(path), "--trust-root", str(manifest)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert [claim["name"] for claim in printed["claims"]] == list(offline.CLAIMS)

    assert main(["offline", str(path), "--expected-public-key", "ed25519:" + fx.public("issuer")]) == 0
    capsys.readouterr()
    assert main(["offline", str(path), "--expected-public-key", "ed25519:" + fx.public("other")]) == 1
    capsys.readouterr()

    open_bundle, open_journal, open_ledger = _open_scenario()
    path.write_text(json.dumps(fx.export([open_bundle], [open_journal], open_ledger)), encoding="utf-8")
    assert main(["offline", str(path), "--trust-root", str(manifest)]) == 2
    capsys.readouterr()

    wrapped = {"body": document}
    path.write_text(json.dumps(wrapped), encoding="utf-8")
    assert main(["offline", str(path), "--trust-root", str(manifest)]) == 0


# --- Regressions from the 2026-12-17 review ----------------------------------

SECOND_LEASE = "7a1d0c2e-0000-4000-8000-0000000000f2"


def _signed_grant(**changes):
    envelope = fx.grant()
    payload = deepcopy(envelope["payload"])
    for path, value in changes.items():
        target = payload
        *parents, name = path.split("__")
        for parent in parents:
            target = target[parent]
        if value is _DELETE:
            del target[name]
        else:
            target[name] = value
    signed = fx.sign("issuer", payload)
    signed["signature"] = "ed25519:" + signed["signature"]
    return signed


_DELETE = object()


def _lease(**changes):
    payload = fx.lease_payload()
    payload.update(changes)
    return payload


def test_review_2_two_open_leases_cannot_claim_the_same_calls(tmp_path):
    first = fx.lease_bundle()
    second = fx.lease_bundle(fx.lease_payload(lease_id=SECOND_LEASE))
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    ledger.hold("reserve", SECOND_LEASE, 0, 5)  # five calls held twice on a five-call slice
    journals = [fx.Journal(first["lease"]["payload"]), fx.Journal(second["lease"]["payload"])]
    claims = _claims(_verify(fx.export([first, second], journals, ledger), tmp_path))
    lease_verdicts = {subject["id"]: (subject["verdict"], subject["reason_code"])
                      for subject in claims["offline.lease.v1"]["subjects"]}
    assert lease_verdicts[SECOND_LEASE] == ("disproved", "OFFLINE_LEASE_SLICE_ALREADY_HELD")
    # The first lease's calls are also claimed by a lease that did not verify, so its accounting is
    # not supported either: the slice may be held twice over.
    accounting = {subject.get("id"): (subject["verdict"], subject["reason_code"])
                  for subject in claims["offline.accounting.v1"]["subjects"]}
    assert accounting[fx.LEASE_ID] == ("insufficient_evidence", "OFFLINE_ACCOUNTING_SLICE_UNRESOLVED")
    assert accounting[SECOND_LEASE][0] == "insufficient_evidence"
    assert claims["offline.accounting.v1"]["verdict"] != "supported"


def test_review_2_slice_sum_disproves_overcommitted_joined_leases():
    # Both leases joined to the ledger: their outstanding calls together exceed the slice.
    first, second = fx.lease_payload(), fx.lease_payload(lease_id=SECOND_LEASE)
    details = [(lease, lease["id"], {"lease_id": lease["id"], "outstanding": {"usd_micros": 0, "calls": 5}}, None)
               for lease in (first, second)]
    offline._check_slices(details, {}, {fx.SLICE: {"usd_micros": 50_000, "calls": 5}})
    assert [finding.code for *_rest, finding in details] == ["OFFLINE_ACCOUNTING_OUTSTANDING_EXCEEDS_SLICE"] * 2
    assert all(finding.verdict == "disproved" for *_rest, finding in details)


def test_review_2_renewal_never_reports_the_new_lease_calls_as_available(tmp_path):
    bundle, journal, ledger = fx.closed_scenario()  # tpm: the close frees 3 calls back to the slice
    renewed = fx.lease_payload(uses=3, lease_id=SECOND_LEASE)
    renewed["allocation"]["cap_calls"] = 5
    renewed["parent_lease_id"] = fx.LEASE_ID
    renewal = fx.lease_bundle(renewed)
    ledger.hold("reserve", SECOND_LEASE, 0, 3)
    result = _verify(fx.export([bundle, renewal], [journal, fx.Journal(renewed)], ledger), tmp_path)
    claims = _claims(result)
    assert claims["offline.lease.v1"]["verdict"] == "supported", claims["offline.lease.v1"]
    assert claims["offline.accounting.v1"]["verdict"] == "supported", claims["offline.accounting.v1"]
    old, new = result["leases"]
    assert old["state"] == "closed" and new["state"] == "open"
    assert new["outstanding"] == {"usd_micros": 0, "calls": 3}
    # The slice's 3 calls are held by the renewed lease, so none are available, seen from either lease.
    assert old["available_outside_lease"]["calls"] == 0
    assert new["available_outside_lease"]["calls"] == 0


@pytest.mark.parametrize("anchor", ["file", "tpm"])
def test_review_13_closed_journal_without_close_row_is_not_supported(tmp_path, anchor):
    bundle, journal, _ = fx.closed_scenario(anchor=anchor)
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    for entry in journal.entries:
        if entry["payload"]["decision"] == "allow":
            ledger.settle(entry)
    # No release and no remainder charge: what the three unused calls became is not in the ledger.
    result = _verify(fx.export([bundle], [journal], ledger), tmp_path)
    claims = _claims(result)
    assert claims["offline.journal.v1"]["verdict"] == "supported"
    accounting = claims["offline.accounting.v1"]
    assert (accounting["verdict"], accounting["reason_code"]) == (
        "insufficient_evidence", "OFFLINE_ACCOUNTING_CLOSE_NOT_RECORDED")
    detail, = result["leases"]
    assert detail["state"] == "journal_closed_hold_open"
    assert detail["outstanding"] == {"usd_micros": 0, "calls": 3}


def test_review_6_review_or_throttle_with_unknown_reason_is_unchecked(tmp_path):
    for kind in ("review", "throttle"):
        bundle = fx.lease_bundle()
        journal = fx.Journal(bundle["lease"]["payload"])
        journal.refuse(kind, "site_quota", "ticket.create", {"title": "x"}, at=T + 10_000)
        journal.install_revocation(at=T + 20_000)
        ledger = fx.Ledger()
        ledger.hold("reserve", fx.LEASE_ID, 0, 5)
        ledger.hold("release", fx.LEASE_ID, 0, 5)
        claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.journal.v1"]
        assert (claim["verdict"], claim["reason_code"]) == ("insufficient_evidence",
                                                            "OFFLINE_JOURNAL_ENTRY_UNCHECKED"), kind


@pytest.mark.parametrize("field,value", [("site", "site-b"), ("anchor", "file")])
def test_review_6_entry_site_and_anchor_must_match_the_lease(tmp_path, field, value):
    bundle, journal, ledger = fx.closed_scenario()
    lease = journal.lease
    journal.entries.clear()
    journal.remaining, journal.counter = lease["uses"], 0
    journal.lease = dict(lease, **{field: value})
    journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 10_000)
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.journal.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_JOURNAL_IDENTITY")


def test_review_6_one_request_admitted_twice_is_disproved(tmp_path):
    bundle = fx.lease_bundle()
    journal = fx.Journal(bundle["lease"]["payload"])
    journal.allow("ticket.create", {"title": "a"}, at=T + 10_000, request_id="same")
    journal.allow("ticket.create", {"title": "a"}, at=T + 20_000, request_id="same")
    claim = _claims(_verify(fx.export([bundle], [journal], fx.Ledger()), tmp_path))["offline.journal.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_JOURNAL_REQUEST_REPEATED")


@pytest.mark.parametrize("report", [
    "not a report",
    {"payload": "not a payload"},
    {"payload": {"sequence": 1}},
    {"payload": {"lease_id": ["unhashable"]}},
    {"payload": {"lease_id": {"also": "unhashable"}}},
    {"payload": {"lease_id": ""}},
])
def test_review_6_reports_without_a_lease_id_fail_closed(tmp_path, report):
    bundle, journal, ledger = fx.closed_scenario()
    document = fx.export([bundle], [journal], ledger)
    document["offline_decisions"].append(report)
    claim = _claims(_verify(document, tmp_path))["offline.journal.v1"]
    assert claim["verdict"] == "disproved"
    assert any(subject["reason_code"] == "OFFLINE_JOURNAL_MALFORMED" and subject.get("id") is None
               for subject in claim["subjects"])


def test_review_6_accounting_stops_at_a_journal_gap(tmp_path):
    bundle = fx.lease_bundle()
    journal = fx.Journal(bundle["lease"]["payload"])
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    first = journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 10_000)
    journal.allow("ticket.create", {"title": "a"}, at=T + 20_000)
    third = journal.allow("ticket.create", {"title": "b"}, at=T + 30_000)
    ledger.settle(first)
    ledger.settle(third)
    del journal.entries[1]  # entry 2 never arrived; entry 3 was not replayed
    result = _verify(fx.export([bundle], [journal], ledger), tmp_path)
    claims = _claims(result)
    assert claims["offline.journal.v1"]["reason_code"] == "OFFLINE_JOURNAL_GAP"
    accounting = claims["offline.accounting.v1"]
    assert (accounting["verdict"], accounting["reason_code"]) == (
        "insufficient_evidence", "OFFLINE_ACCOUNTING_JOURNAL_INCOMPLETE")
    detail, = result["leases"]
    assert detail["settled"]["calls"] == 1  # only the replayed prefix is joined


def test_review_4_request_from_a_source_outside_the_lease_is_disproved(tmp_path):
    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(dict(lease, sources=["site-z"]))  # the holder signs a request from site-z
    journal.allow("ticket.create", {"title": "a"}, at=T + 10_000)
    claim = _claims(_verify(fx.export([bundle], [journal], fx.Ledger()), tmp_path))["offline.journal.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_JOURNAL_HOLDER_PROOF")


def test_review_5_refusal_after_close_keeps_the_journal_open(tmp_path):
    bundle, journal, ledger = fx.closed_scenario()
    journal.refuse("deny", "revoked", "ticket.create", {"title": "late"}, at=T + 50_000)
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.journal.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("insufficient_evidence",
                                                        "OFFLINE_JOURNAL_ENTRIES_AFTER_CLOSE")


def test_review_10_lease_longer_than_24_hours_disproved():
    payload = _lease(expires=T + 25 * 3_600_000)
    result = offline.verify_lease_v2(fx.lease_bundle(payload), _keys())
    assert (result["verdict"], result["reason_code"]) == ("disproved", "OFFLINE_LEASE_LIFETIME_EXCEEDED")


@pytest.mark.parametrize("rule", [
    {"index": 0, "action": "allow"},  # missing condition: never read as "always"
    {"index": 0, "action": "allow", "condition": None},
    {"index": 0, "action": "allow", "condition": {}},
    {"index": 0, "action": "allow", "condition": {"all": []}},
    {"index": 0, "action": "allow", "condition": {"field": "action.name", "op": "matches", "value": "x"}},
    {"index": 0, "action": "allow", "condition": {"field": "action.name", "op": "eq"}},
    {"index": 0, "action": "allow", "condition": {"field": "a", "op": "gt", "value": "1"}},
    {"index": 0, "action": "allow", "condition": {"field": "a", "op": "eq", "value": 1, "any": []}},
    {"index": 0, "action": "allow", "condition": {"not": None}},
    {"index": 0, "action": "allow", "on_site": True, "condition": {"field": "a", "op": "eq", "value": 1}},
    {"index": 0, "action": "deny", "limit": 1, "condition": {"field": "a", "op": "eq", "value": 1}},
])
def test_review_10_rule_conditions_are_validated(rule):
    policy = fx.offline_policy([rule])
    payload = _lease(offline_policy=policy)
    result = offline.verify_lease_v2(fx.lease_bundle(payload), _keys())
    assert (result["verdict"], result["reason_code"]) == ("disproved", "OFFLINE_LEASE_INVALID"), rule


@pytest.mark.parametrize("change", [
    {"budget_partition__allocated_usd_micros": 10_000},  # smaller than the lease's slice
    {"budget_partition__parent_budget_envelope_id": _DELETE},
    {"budget_partition__budget_envelope_id": 7},
    {"budget_partition__allocated_usd_micros": 0},
    {"budget_partition__extra": "term"},
    {"budget_partition__allocated_calls": _DELETE},  # an offline slice always has a call limit
    {"budget_partition__allocated_calls": None},
    {"budget_partition__allocated_calls": 0},
    {"budget_partition__allocated_calls": True},
    {"budget_partition__allocated_calls": 4},  # fewer calls than the lease's slice
])
def test_review_10_grant_budget_terms_are_compared(change):
    edge = _signed_grant(**change)
    result = offline.verify_lease_v2(fx.lease_bundle(fx.lease_payload(edge=edge), edge=edge), _keys())
    assert (result["verdict"], result["reason_code"]) == ("disproved", "OFFLINE_LEASE_GRANT_MISMATCH"), change


def test_review_10_policy_digest_is_a_label_and_the_claim_says_so(tmp_path):
    # Two compiled rule sets under one digest label each verify: the digest names the source document,
    # which the export does not carry. The claim states that it does not tie the digest to the rules.
    other_rules = deepcopy(fx.RULES)
    other_rules[1]["condition"]["value"] = 10
    for rules in (fx.RULES, other_rules):
        payload = fx.lease_payload(rules=rules)
        assert payload["policy"] == fx.POLICY_DIGEST
        assert offline.verify_lease_v2(fx.lease_bundle(payload), _keys())["verdict"] == "supported"
    bundle, journal, ledger = fx.closed_scenario()
    claim = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.lease.v1"]
    assert any("not computed from the compiled rules" in item for item in claim["does_not_establish"])


def test_grant_shaped_like_keel_api_is_supported(tmp_path):
    # keel-api's budget_partition: two envelope ids as strings and both amounts as integers.
    edge = _signed_grant(budget_partition={
        "budget_envelope_id": "0b0c6d55-3f4e-4b8a-9a51-6a3c1d2e7f10",
        "parent_budget_envelope_id": "5e2f8a91-7c4d-4e6b-8f30-2d1a9b0c4e77",
        "allocated_usd_micros": 5_000, "allocated_calls": 5,
    })
    payload = fx.lease_payload(edge=edge)
    payload["allocation"]["cap_usd_micros"] = 5_000
    result = offline.verify_lease_v2(fx.lease_bundle(payload, edge=edge), _keys())
    assert result["verdict"] == "supported", result


def test_helper_may_share_its_parent_envelope():
    # keel-api allows one allocation per agent per envelope, so a parent and its helper may share one.
    # Envelope ids are not joined to the signed ledger, so sharing one changes nothing the claim checks.
    edge = _signed_grant(budget_partition__parent_budget_envelope_id=fx.ENVELOPE)
    assert edge["payload"]["budget_partition"]["budget_envelope_id"] == fx.ENVELOPE
    result = offline.verify_lease_v2(fx.lease_bundle(fx.lease_payload(edge=edge), edge=edge), _keys())
    assert result["verdict"] == "supported", result


@pytest.mark.parametrize("name", ["allocated_calls", "allocated_usd_micros"])
def test_grant_amount_beyond_safe_integers_fails_closed(name):
    # RFC 8785 cannot encode 2**53, so no such grant can be signed or digested: it is disproved, never raised.
    bundle = fx.lease_bundle()
    bundle["edge"]["payload"]["budget_partition"][name] = 2**53
    result = offline.verify_lease_v2(bundle, _keys())
    assert result["verdict"] == "disproved", result


# --- D15: no online spend on a slice while a lease on it is open ------------


@pytest.mark.parametrize("case", json.loads((VECTORS / "accounting.json").read_text())["cases"],
                         ids=lambda case: case["name"])
def test_accounting_vectors(case, tmp_path):
    result = _verify(case["export"], tmp_path)
    claims = _claims(result)
    assert claims["offline.lease.v1"]["verdict"] == "supported"
    [subject] = claims["offline.accounting.v1"]["subjects"]
    expected = dict(case["expected"])
    state = expected.pop("state", None)
    assert {"verdict": subject["verdict"], "reason_code": subject["reason_code"]} == expected
    if state is not None:
        [detail] = result["leases"]
        assert detail["state"] == state


def _partial_lease():
    bundle = fx.lease_bundle(fx.lease_payload(uses=2, cap_calls=5, anchor="file"))
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    return bundle, lease, journal, ledger


def _close(lease, journal, ledger):
    ledger.settle(journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 10_000))
    journal.install_revocation(at=T + 40_000)
    ledger.spend(f"offline-lease:{lease['id']}:unreported", 0, 1)


def test_online_spend_of_the_unheld_part_is_disproved(tmp_path):
    # The Phase 5 reproduction: a 2-call lease on a 5-call slice, 3 calls spent online, then closed.
    # The slice-wide sum cannot see it (outstanding is 0 and the slice was not overdrawn).
    bundle, lease, journal, ledger = _partial_lease()
    ledger.hold("reserve", lease["id"], 0, 2)
    ledger.online_spend(3)
    _close(lease, journal, ledger)
    result = _verify(fx.export([bundle], [journal], ledger), tmp_path)
    claims = _claims(result)
    assert result["ledger"]["verdict"] == "supported"
    assert claims["offline.accounting.v1"]["verdict"] == "disproved"
    assert claims["offline.accounting.v1"]["subjects"][0]["reason_code"] == "OFFLINE_ACCOUNTING_ONLINE_SPEND_WHILE_LEASED"
    assert result["totals"]["outstanding"]["calls"] == 0


def test_one_prior_reservation_settles_only_one_spend(tmp_path):
    bundle, lease, journal, ledger = _partial_lease()
    ledger.permit("reserve", "permit-reservation-1", 1000)
    ledger.hold("reserve", lease["id"], 0, 2)
    ledger.online_spend(0, 1000)
    ledger.permit("commit", "permit-reservation-1", 1000)
    ledger.online_spend(0, 500)
    _close(lease, journal, ledger)
    subject = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.accounting.v1"]["subjects"][0]
    assert (subject["verdict"], subject["reason_code"]) == ("disproved", "OFFLINE_ACCOUNTING_ONLINE_SPEND_WHILE_LEASED")


def test_prior_reservation_does_not_cover_a_calls_spend(tmp_path):
    bundle, lease, journal, ledger = _partial_lease()
    ledger.permit("reserve", "permit-reservation-1", 1000)
    ledger.hold("reserve", lease["id"], 0, 2)
    ledger.online_spend(1)
    ledger.permit("commit", "permit-reservation-1", 0)
    _close(lease, journal, ledger)
    subject = _claims(_verify(fx.export([bundle], [journal], ledger), tmp_path))["offline.accounting.v1"]["subjects"][0]
    assert subject["reason_code"] == "OFFLINE_ACCOUNTING_ONLINE_SPEND_WHILE_LEASED"


# --- The two close kinds: a charged close and an admin close-unreported ------


def _marked_close(kind, *, anchor="tpm"):
    bundle, journal, _ = fx.closed_scenario(anchor=anchor)
    ledger = fx.Ledger()
    ledger.hold("reserve", fx.LEASE_ID, 0, 5)
    for entry in journal.entries:
        if entry["payload"]["decision"] == "allow":
            ledger.settle(entry)
    ledger.close_charge(fx.LEASE_ID, 3, kind)
    return bundle, journal, ledger


@pytest.mark.parametrize("anchor", ["tpm", "file"])
def test_marked_closes_are_told_apart_from_signed_data(anchor, tmp_path):
    for kind, state in (("closed", "closed_remainder_charged"), ("unreported", "closed_unreported")):
        bundle, journal, ledger = _marked_close(kind, anchor=anchor)
        result = _verify(fx.export([bundle], [journal], ledger), tmp_path)
        assert _claims(result)["offline.accounting.v1"]["verdict"] == "supported"
        detail, = result["leases"]
        assert (detail["state"], detail["close_kind"], detail["close_kind_source"]) == (
            state, kind, "signed_ledger_marker")
        assert detail["charged_without_journal"] == {"usd_micros": 0, "calls": 3}


def test_unmarked_close_keeps_the_journal_inference(tmp_path):
    bundle, journal, ledger = _marked_close(None)
    detail, = _verify(fx.export([bundle], [journal], ledger), tmp_path)["leases"]
    assert (detail["state"], detail["close_kind_source"]) == ("closed_remainder_charged", "inferred_from_journal")


def test_close_marker_is_covered_by_the_signed_chain(tmp_path):
    bundle, journal, ledger = _marked_close("unreported")
    rows = deepcopy(ledger.rows)
    rows[-1]["reservation_id"] = f"offline-lease:{fx.LEASE_ID}:closed"  # edited after signing, chain not rebuilt
    document = fx.export([bundle], [journal], ledger)
    document["budget_allocation_events"] = rows
    result = _verify(document, tmp_path)
    assert result["ledger"]["verdict"] == "disproved"
    assert _claims(result)["offline.accounting.v1"]["verdict"] == "disproved"


# --- Allows against the revocation's issue time (reporting only) -------------


@pytest.mark.parametrize("case", json.loads((VECTORS / "revocation_timing.json").read_text())["cases"],
                         ids=lambda case: case["name"])
def test_revocation_timing_vectors(case, tmp_path):
    result = _verify(case["export"], tmp_path)
    [row] = result["revocation_timing"]["leases"]
    expected = case["expected"]
    assert {key: row[key] for key in expected} == expected
    assert result["revocation_timing"]["totals"] == {key: expected[key] for key in offline.REVOCATION_TIMING}
    state = _claims(result)["offline.journal.v1"]["epistemic_state"]
    assert state["decided_after_revocation"] == state["at_or_after_revocation"] == str(expected["at_or_after_revocation"])
    if expected["revocation_issued"] is not None:
        assert sum(expected[key] for key in offline.REVOCATION_TIMING) == row["allows"]


def test_overlapping_allows_do_not_change_the_verdicts(tmp_path):
    # An allow whose interval contains the issue time was reported as not after the revocation (0).
    # It is now counted as overlapping; the verdicts are unchanged.
    case = next(case for case in json.loads((VECTORS / "revocation_timing.json").read_text())["cases"]
                if case["name"] == "interval_contains_issue_time")
    result = _verify(case["export"], tmp_path)
    assert {claim["name"]: claim["verdict"] for claim in result["claims"]} == JOURNALED
    assert result["revocation_timing"]["totals"]["overlaps_revocation"] == 1
    assert _claims(result)["offline.journal.v1"]["epistemic_state"]["decided_after_revocation"] == "0"


def test_revocation_timing_without_a_time():
    assert offline._revocation_timing(None, T, T) == "time_unavailable"
    assert offline._revocation_timing(T, None, T) == "time_unavailable"


# --- D18: tools pinned to a connector, schema and destination ----------------


@pytest.mark.parametrize("case", json.loads((VECTORS / "pins.json").read_text())["cases"],
                         ids=lambda case: case["name"])
def test_pin_vectors(case, tmp_path):
    result = _verify(case["export"], tmp_path)
    got = {}
    for claim in result["claims"][:3]:  # the vectors are from before offline.execution.v1
        [subject] = claim["subjects"]
        got[claim["name"]] = [subject["verdict"], subject["reason_code"]]
    assert got == case["expected"]


@pytest.mark.parametrize("case", json.loads((VECTORS / "rotation.json").read_text())["cases"],
                         ids=lambda case: case["name"])
def test_rotation_vectors(case, tmp_path):
    manifest = json.loads((VECTORS / "rotation.json").read_text())["issuer_manifest"]
    source = tmp_path / "keel-keys.json"
    source.write_text(json.dumps(manifest), encoding="utf-8")
    result = offline.verify_offline_export(fx.witnessed(case["export"], signer="issuer_next"), issuer_keys=manifest["keys"],
                                           key_manifest_source=as_trust_root(source))
    got = {}
    for claim in result["claims"][:3]:  # the vectors are from before offline.execution.v1
        [subject] = claim["subjects"]
        got[claim["name"]] = [subject["verdict"], subject["reason_code"]]
    assert got == case["expected"]


def test_lease_still_verifies_only_against_its_own_key():
    # A lease signed by the rotated-in key while naming the retired one does not verify.
    bundle = fx.lease_bundle(signer="issuer_next")
    keys = fx.rotated_manifest(offline_vectors.ROTATED_AT)["keys"]
    assert offline.verify_lease_v2(bundle, keys)["verdict"] == "disproved"


def test_refusing_a_rotated_in_revocation_is_hidden(tmp_path):
    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    revoke = fx.revocation(lease, issued=offline_vectors.ROTATED_AT + 1_000, signer="issuer_next",
                           named="issuer_next")
    journal._append({"decision": "deny", "reason": "invalid_revocation", "refused_revocation": revoke,
                     "lower_time": fx.NOT_BEFORE + 40_000, "upper_time": fx.NOT_BEFORE + 40_500})
    keys = fx.rotated_manifest(offline_vectors.ROTATED_AT)["keys"]
    with pytest.raises(offline.Finding) as caught:
        offline.check_journal(lease, fx.public("issuer"), journal.entries, [], keys)
    assert caught.value.code == "OFFLINE_JOURNAL_REVOCATION_HIDDEN"
    # Without the manifest the named key cannot be resolved, so the refusal stands.
    offline.check_journal(lease, fx.public("issuer"), journal.entries, [])


def _manifest_entry(**changes):
    entry = dict(fx.manifest()["keys"][0])
    entry.update(changes)
    return entry


@pytest.mark.parametrize("entries", [
    [_manifest_entry(algorithm="ecdsa-p256")],
    [_manifest_entry(purpose="decision_refusal_signing")],
    [_manifest_entry(status="compromised", compromised_at="2026-01-02T00:00:00+00:00")],
    [_manifest_entry(), _manifest_entry()],  # two entries for one id: ambiguous
    [_manifest_entry(key_id=fx.key_id("other"))],  # the right key under another id
], ids=["other_algorithm", "other_purpose", "compromised", "ambiguous", "listed_under_another_id"])
def test_lease_key_must_resolve_to_one_trusted_ed25519_permit_key(entries):
    result = offline.verify_lease_v2(fx.lease_bundle(), entries)
    assert (result["verdict"], result["reason_code"]) == ("disproved", "OFFLINE_LEASE_ISSUER_KEY_UNKNOWN")


def test_named_revocation_key_needs_the_permit_purpose(tmp_path):
    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    revoke = fx.revocation(lease, issued=fx.NOT_BEFORE + 39_000, signer="issuer_next", named="issuer_next")
    wrong_purpose = dict(fx.manifest("issuer_next")["keys"][0], purpose="decision_refusal_signing")
    keys = [*fx.manifest()["keys"], wrong_purpose]
    with pytest.raises(offline.Finding) as caught:
        offline.check_journal(lease, fx.public("issuer"), [], [revoke], keys)
    assert caught.value.code == "OFFLINE_JOURNAL_REVOCATION_INVALID"


def test_pinned_lease_reports_tools_pinned():
    pinned = offline.verify_lease_v2(fx.lease_bundle(), _keys())
    unpinned = offline.verify_lease_v2(fx.lease_bundle(fx.lease_payload(pinned=False)), _keys())
    assert (pinned["verdict"], pinned["tools_pinned"]) == ("supported", True)
    assert (unpinned["verdict"], unpinned["tools_pinned"]) == ("insufficient_evidence", False)



# --- #151 review: slice remainders after a carve, validated closes, rate history -------------


def _carved_export(uses):
    """A TPM lease of ``uses`` calls on a 5-call slice from which 2 calls were carved first, then released."""

    bundle = fx.lease_bundle(fx.lease_payload(uses=uses, cap_calls=5, anchor="tpm"))
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    ledger.carve(fx.HELPER_SLICE, (0, 2))
    ledger.hold("reserve", lease["id"], 0, uses)
    journal.install_revocation(at=T + 40_000)
    ledger.hold("release", lease["id"], 0, uses)
    return fx.export([bundle], [journal], ledger)


def test_hold_larger_than_the_slice_left_after_a_carve_is_disproved(tmp_path):
    claims = _claims(_verify(_carved_export(4), tmp_path))
    [subject] = claims["offline.lease.v1"]["subjects"]
    assert (subject["verdict"], subject["reason_code"]) == ("disproved", "OFFLINE_LEASE_SLICE_EXCEEDED")


def test_hold_that_fits_the_slice_left_after_a_carve_reports_the_carved_remainder(tmp_path):
    result = _verify(_carved_export(3), tmp_path)
    claims = _claims(result)
    assert claims["offline.lease.v1"]["verdict"] == "supported"
    [detail] = result["leases"]
    assert detail["slice_signed_remainder"] == {"usd_micros": 50_000, "calls": 3}
    assert detail["available_outside_lease"]["calls"] == 3  # released: the slice's 3 calls are free again


def test_unvalidated_close_row_does_not_end_an_earlier_hold():
    first = fx.lease_payload(lease_id="7a1d0c2e-0000-4000-8000-0000000000fa", uses=2, cap_calls=5)
    second = fx.lease_payload(uses=2, cap_calls=5)
    ledger = fx.Ledger()
    ledger.hold("reserve", first["id"], 0, 2)
    row = ledger.permit("note", f"offline-lease:{first['id']}", 0)
    row["idempotency_key"] = f"offline-lease:{first['id']}:unreported"
    ledger.hold("reserve", second["id"], 0, 2)
    with pytest.raises(offline.Finding) as caught:
        offline._check_slice(second, ledger.rows)
    assert caught.value.code == "OFFLINE_LEASE_SLICE_ALREADY_HELD"


def test_rate_history_counts_exactly_with_unsorted_bounds():
    import random

    rng = random.Random(151)
    uppers = []
    history = offline.RateHistory()
    lower = 0
    for _ in range(2_000):
        upper = rng.randint(lower - 5_000, lower + 5_000)
        history.add(upper)
        uppers.append(upper)
        lower += rng.choice([0, 0, 1, 250, 1_000])
        for window in (0, 1, 1_000, 10_000):
            assert history.count(lower, window) == sum(value >= lower - window for value in uppers)
    # A cutoff below the last one for a window still counts exactly.
    assert history.count(lower - 50_000, 1_000) == sum(value >= lower - 51_000 for value in uppers)


def test_rate_history_is_not_quadratic():
    import time

    history = offline.RateHistory()
    started = time.perf_counter()
    for position in range(100_000):
        history.add(position * 10 + (position % 7))
        history.count(position * 10, 60_000)
    # A full rescan per entry is about 5 * 10**9 comparisons; the indexed count is well under a second.
    assert time.perf_counter() - started < 10


def test_offline_cli_reads_the_key_manifest_url_once(tmp_path, capsys, monkeypatch):
    """--key-manifest-url: the lease and ledger checks share one snapshot; a second fetch is never made."""

    from keel_verifier import verifier as verifier_module
    from keel_verifier.cli import main

    bundle, journal, ledger = fx.closed_scenario(answered=True)
    path = tmp_path / "export.json"
    path.write_text(json.dumps(fx.witnessed(fx.export([bundle], [journal], ledger))), encoding="utf-8")
    manifest = fx.write_manifest(tmp_path)
    url = "https://keys.example.test/keel-keys.json"
    real = verifier_module._load_key_manifest
    fetches = []

    def load(source):
        if source == url:
            fetches.append(source)
            if len(fetches) > 1:
                raise OSError("timed out")  # a second fetch fails, as a flaky network would
            source = str(manifest)
        return real(source)

    monkeypatch.setattr(verifier_module, "_load_key_manifest", load)
    assert main(["offline", str(path), "--key-manifest-url", url, "--trust-root", str(manifest)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert {claim["verdict"] for claim in printed["claims"]} == {"supported"}
    assert fetches == [url]


def test_offline_cli_trust_root_failure_is_an_error_not_a_verdict(tmp_path, capsys, monkeypatch):
    from keel_verifier import verifier as verifier_module
    from keel_verifier.cli import main

    bundle, journal, ledger = fx.closed_scenario()
    path = tmp_path / "export.json"
    path.write_text(json.dumps(fx.export([bundle], [journal], ledger)), encoding="utf-8")

    def load(source):
        raise OSError("timed out")

    monkeypatch.setattr(verifier_module, "_load_key_manifest", load)
    assert main(["offline", str(path), "--key-manifest-url", "https://keys.example.test/keel-keys.json"]) == 1
    printed = json.loads(capsys.readouterr().out)
    assert "error" in printed and "claims" not in printed
