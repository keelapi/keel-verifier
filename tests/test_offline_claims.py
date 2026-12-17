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
from keel_verifier import inspection, inspection_offline, offline, verifier

T = fx.NOT_BEFORE
VECTORS = Path(__file__).resolve().parent / "vectors" / "offline"


def _keys():
    return fx.manifest()["keys"]


def _verify(document, tmp_path):
    source = fx.write_manifest(tmp_path)
    return offline.verify_offline_export(document, issuer_keys=_keys(), key_manifest_source=str(source))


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

    # A refusal blamed on the policy when the policy allows the call is also not given by it.
    journal = fx.Journal(lease)
    journal.refuse("deny", "policy_denied", "database.rows.read", {"table": "orders", "row_limit": 10},
                   at=T + 10_000, rule_index=1)
    claim = _claims(_verify(fx.export([bundle], [journal], fx.Ledger()), tmp_path))["offline.journal.v1"]
    assert claim["reason_code"] == "OFFLINE_JOURNAL_DECISION_NOT_GIVEN"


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
    assert {name: claim["verdict"] for name, claim in claims.items()} == dict.fromkeys(offline.CLAIMS, "supported")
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
    assert {claim["name"]: claim["verdict"] for claim in result["claims"]} == dict.fromkeys(offline.CLAIMS, "supported")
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
    assert {claim["name"]: claim["verdict"] for claim in result["claims"]} == dict.fromkeys(offline.CLAIMS, "supported")
    detail, = result["leases"]
    assert detail["state"] == "closed_remainder_charged"
    assert detail["settled"] == {"usd_micros": 0, "calls": 2}
    assert detail["charged_without_journal"] == {"usd_micros": 0, "calls": 3}
    assert detail["released"] == {"usd_micros": 0, "calls": 0}
    assert detail["outstanding"] == {"usd_micros": 0, "calls": 0}


def test_file_mode_release_of_calls_disproved(tmp_path):
    bundle, journal, _ = fx.closed_scenario(anchor="file")
    _, _, released = fx.closed_scenario(anchor="tpm")  # the same ledger, closed by freeing 3 calls
    assert any(row["transition"] == "release" and row["unit"] == "calls" and row["amount"] == 3
               for row in released.rows)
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
    pins = json.loads((VECTORS / "digests.json").read_text())["files"]
    for name, expected in pins.items():
        assert hashlib.sha256((VECTORS / name).read_bytes()).hexdigest() == expected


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
    first = verifier._adjudicate_budget_partition_ledger_v2(with_holds, key_manifest_source=source)
    second = verifier._adjudicate_budget_partition_ledger_v2(without, key_manifest_source=source)
    assert len(first) == len(second) == 1
    assert first[0].to_dict() == second[0].to_dict()
    assert first[0].to_dict()["verdict"] == "supported"


# --- Command line -------------------------------------------------------------


def test_offline_cli(tmp_path, capsys):
    from keel_verifier.cli import main

    bundle, journal, ledger = fx.closed_scenario()
    path = tmp_path / "export.json"
    path.write_text(json.dumps(fx.export([bundle], [journal], ledger)), encoding="utf-8")
    manifest = fx.write_manifest(tmp_path)

    assert main(["offline", str(path), "--key-manifest", str(manifest)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert [claim["name"] for claim in printed["claims"]] == list(offline.CLAIMS)

    assert main(["offline", str(path), "--expected-public-key", "ed25519:" + fx.public("issuer")]) == 0
    capsys.readouterr()
    assert main(["offline", str(path), "--expected-public-key", "ed25519:" + fx.public("other")]) == 1
    capsys.readouterr()

    open_bundle, open_journal, open_ledger = _open_scenario()
    path.write_text(json.dumps(fx.export([open_bundle], [open_journal], open_ledger)), encoding="utf-8")
    assert main(["offline", str(path), "--key-manifest", str(manifest)]) == 2
    capsys.readouterr()

    wrapped = {"body": deepcopy(fx.export([bundle], [journal], ledger))}
    path.write_text(json.dumps(wrapped), encoding="utf-8")
    assert main(["offline", str(path), "--key-manifest", str(manifest)]) == 0
