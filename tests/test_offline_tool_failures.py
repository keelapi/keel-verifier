"""A tool that reports an error may still have acted.

Two journals written by the real keel-enforcer and its receiver (keel-sidecar,
``TestExportToolFailuresForVerifier``) with a synthetic MCP tool that writes a ticket to disk
before it answers. ``observed`` in each file is what the tool did, read back from disk by that
test. It is not evidence; it is what the verdicts are held to here.

    call  what the tool did                          before the fix   after the fix
    a     wrote, reported success                    committed        committed
    b     wrote, then answered isError               tool_refused     tool_failed
    c     wrote, then answered HTTP 409              tool_refused     tool_failed
    d     never got tools/call (handshake failed)    tool_refused     tool_not_called
    e     wrote, answer lost; operator resolved it   (resolution)     (resolution)
    f     wrote, reported success                    committed        committed

``enforcer_before_fix.json`` is signed by the receiver as it was before keel-enforcer 0.3.0. Its
three ``tool_refused`` receipts cannot be told apart, and two of those calls left a ticket.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from keel_verifier import offline
from conftest import as_trust_root

import offline_fixtures as fx

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "offline_tool_failures"
# The files are signed evidence and are never rewritten.
PINNED = {
    "enforcer_before_fix.json": "cab7627d0cd0699a84d8925e5306364935c76b2bb148819555023976e8181d4a",
    "enforcer_after_fix.json": "b27942060e87e0acff0d5dbecabeb4f9b8e4cef9c7de4359096c8df080b9c7d2",
}
LISTS = ("confirmed_run", "confirmed_not_run", "tool_reported_failure", "tool_refused_stage_unknown",
         "resolved_by_operator", "without_receipt")


def _load(name: str) -> dict:
    raw = (FIXTURES / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PINNED[name], f"{name} was changed"
    return json.loads(raw)


def _verify(export: dict, tmp_path: Path) -> dict:
    source = tmp_path / "keel-keys.json"
    source.write_text(json.dumps({"keys": export["issuer_keys"]}), encoding="utf-8")
    return offline.verify_offline_export(export, issuer_keys=export["issuer_keys"],
                                         key_manifest_source=as_trust_root(source))


def _claims(result: dict) -> dict:
    return {claim["name"]: claim for claim in result["claims"]}


def _calls(result: dict) -> dict:
    [row] = result["execution"]
    return row


def _sequences(fixture: dict, *ids: str) -> list[int]:
    return [fixture["observed"]["calls"][name]["sequence"] for name in ids]


def _wrote(fixture: dict) -> list[int]:
    return sorted(call["sequence"] for call in fixture["observed"]["calls"].values() if call["ticket_on_disk"])


@pytest.mark.parametrize("name", sorted(PINNED))
def test_the_signatures_verify_and_the_journal_is_whole(name, tmp_path):
    fixture = _load(name)
    claims = _claims(_verify(fixture["export"], tmp_path))
    assert (claims["offline.journal.v1"]["verdict"], claims["offline.journal.v1"]["reason_code"]) == (
        "supported", "OFFLINE_JOURNAL_CLOSED")
    # Every receiver record in it is signed by the lease's receiver key: nothing is disproved.
    assert claims["offline.execution.v1"]["verdict"] == "insufficient_evidence"
    assert claims["offline.execution.v1"]["reason_code"] == "OFFLINE_EXECUTION_UNCONFIRMED"


@pytest.mark.parametrize("name", sorted(PINNED))
def test_no_call_that_left_a_ticket_is_reported_as_not_run(name, tmp_path):
    fixture = _load(name)
    assert _wrote(fixture) == _sequences(fixture, "a", "b", "c", "e", "f")
    calls = _calls(_verify(fixture["export"], tmp_path))
    assert not set(calls["confirmed_not_run"]) & set(_wrote(fixture)), calls


def test_older_tool_refused_receipts_are_kept_and_settle_nothing(tmp_path):
    fixture = _load("enforcer_before_fix.json")
    assert fixture["observed"]["receipt_dispositions"] == {
        "a": "committed", "b": "tool_refused", "c": "tool_refused", "d": "tool_refused", "f": "committed"}
    result = _verify(fixture["export"], tmp_path)
    calls = _calls(result)
    assert {name: calls[name] for name in LISTS} == {
        "confirmed_run": _sequences(fixture, "a", "f"),
        "confirmed_not_run": [],
        "tool_reported_failure": [],
        # b and c wrote a ticket and d was never sent: the three receipts are the same, so none is settled.
        "tool_refused_stage_unknown": _sequences(fixture, "b", "c", "d"),
        "resolved_by_operator": _sequences(fixture, "e"),
        "without_receipt": [],
    }
    claim = _claims(result)["offline.execution.v1"]
    assert "0 not run" in claim["message"]
    assert "does not say whether the tool was sent the call" in claim["message"]
    assert claim["epistemic_state"]["tool_refused_stage_unknown"] == "3"
    assert claim["epistemic_state"]["confirmed_not_run"] == "0"


def test_new_receipts_keep_a_tool_failure_apart_from_a_call_never_sent(tmp_path):
    fixture = _load("enforcer_after_fix.json")
    assert fixture["observed"]["receipt_dispositions"] == {
        "a": "committed", "b": "tool_failed", "c": "tool_failed", "d": "tool_not_called", "f": "committed"}
    result = _verify(fixture["export"], tmp_path)
    calls = _calls(result)
    assert {name: calls[name] for name in LISTS} == {
        "confirmed_run": _sequences(fixture, "a", "f"),
        # d: the receiver never sent tools/call, and the tool wrote nothing.
        "confirmed_not_run": _sequences(fixture, "d"),
        "tool_reported_failure": _sequences(fixture, "b", "c"),
        "tool_refused_stage_unknown": [],
        "resolved_by_operator": _sequences(fixture, "e"),
        "without_receipt": [],
    }
    assert not fixture["observed"]["calls"]["d"]["ticket_on_disk"]
    claim = _claims(result)["offline.execution.v1"]
    assert "which does not show that it did nothing" in claim["message"]
    assert claim["epistemic_state"]["tool_reported_failure"] == "2"


def _receipts(export: dict) -> list[dict]:
    return [record for entry in export["body"]["offline_decisions"]
            for record in entry["payload"].get("receiver_records", [])
            if record["payload"]["type"] == "inspection.service_receipt.v1"]


@pytest.mark.parametrize("name", sorted(PINNED))
def test_a_changed_receipt_is_still_disproved(name, tmp_path):
    """Reading an older disposition with less certainty does not loosen the signature check."""

    export = deepcopy(_load(name)["export"])
    target = next(receipt for receipt in _receipts(export) if receipt["payload"]["disposition"] != "committed")
    target["payload"]["disposition"] = "stale_sequence"  # an edit that would turn it into "not forwarded"
    claim = _claims(_verify(export, tmp_path))["offline.execution.v1"]
    # The receipt is inside a signed entry, so the entry no longer verifies either.
    assert claim["verdict"] != "supported"
    assert _claims(_verify(export, tmp_path))["offline.journal.v1"]["verdict"] == "disproved"


@pytest.mark.parametrize("disposition", ["tool_failed", "tool_not_called", "tool_refused"])
def test_a_receipt_for_a_call_the_journal_does_not_allow_is_disproved(disposition, tmp_path):
    bundle, journal, ledger = fx.closed_scenario(answered=True)
    ghost = fx.Journal(journal.lease)
    ghost.entries = list(journal.entries[:2])
    unlisted = ghost.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=fx.NOT_BEFORE + 25_000,
                           request_id="ghost")
    late = fx.Journal(journal.lease)
    late.entries, late.revocations, late.order = list(journal.entries[:-1]), journal.revocations, 9
    late.remaining = journal.entries[-1]["payload"]["before"]
    late.counter = journal.entries[-1]["payload"]["tpm_counter"] - 1
    late.answer(unlisted, disposition)
    late.install_revocation(at=fx.NOT_BEFORE + 40_000)
    document = fx.witnessed(fx.export([bundle], [late], ledger))
    source = fx.write_manifest(tmp_path)
    result = offline.verify_offline_export(document, issuer_keys=fx.manifest()["keys"],
                                           key_manifest_source=as_trust_root(source))
    claim = _claims(result)["offline.execution.v1"]
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "OFFLINE_EXECUTION_CALL_NOT_JOURNALED"), claim


@pytest.mark.parametrize("name,exit_code", [("enforcer_before_fix.json", 2), ("enforcer_after_fix.json", 2)])
def test_the_command_reports_the_same(name, exit_code, tmp_path):
    fixture = _load(name)
    path = tmp_path / "export.json"
    path.write_text(json.dumps(fixture["export"]), encoding="utf-8")
    done = subprocess.run([sys.executable, "-m", "keel_verifier", "offline", str(path), "--expected-public-key",
                           fixture["export"]["expected_public_key"]], capture_output=True, text=True, check=False)
    assert done.returncode == exit_code, done.stderr
    report = json.loads(done.stdout)
    [row] = report["execution"]
    assert not set(row["confirmed_not_run"]) & set(_wrote(fixture))
    assert set(LISTS) <= set(row)
