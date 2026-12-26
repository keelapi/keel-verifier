from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import rfc8785
import pytest

from conftest import as_trust_root
from keel_verifier import verifier


PROJECT_ID = "00000000-0000-0000-0000-000000000684"
ROOT_ID = "10000000-0000-0000-0000-000000000001"
ROOT_AGENT = "20000000-0000-0000-0000-000000000001"
GENESIS = "sha256:" + "0" * 64
SIGNED_AT = "2026-12-14T12:00:00+00:00"


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def _event(
    *,
    seq: int,
    previous_hash: str,
    allocation_id: str,
    parent_allocation_id: str | None,
    parent_agent_id: str | None,
    child_agent_id: str,
    kind: str,
    money: int,
    calls: int,
    parent_money: int | None,
    parent_calls: int | None,
    child_money: int,
    child_calls: int,
    root_helpers: int | None = None,
    moved_helpers: int | None = None,
    parent_helpers: int | None = None,
    child_helpers: int | None = None,
) -> dict:
    row = {
        "id": str(uuid.UUID(int=seq)),
        "project_id": PROJECT_ID,
        "allocation_id": allocation_id,
        "envelope_id": "30000000-0000-0000-0000-000000000001",
        "permit_id": None,
        "reservation_id": None,
        "is_active": kind != "release",
        "seq": seq,
        "transition": f"partition_{kind}",
        "metric": "conserved_limits",
        "amount": money,
        "unit": "limits",
        "idempotency_key": f"fixture:{seq}",
        "ts": f"2026-12-14T12:00:0{seq}+00:00",
        "previous_event_hash": previous_hash,
        "conservation": {
            "version": "keel.budget_partition_event.v2",
            "root_allocation_id": ROOT_ID,
            "root_budget_envelope_id": "30000000-0000-0000-0000-000000000001",
            "root_budget": {"usd_micros": 100, "calls": 10},
            "parent_allocation_id": parent_allocation_id,
            "child_allocation_id": allocation_id,
            "parent_agent_id": parent_agent_id,
            "child_agent_id": child_agent_id,
            "movement": {
                "kind": kind,
                "usd_micros": money,
                "calls": calls,
            },
            "parent_remainder": (
                {"usd_micros": parent_money, "calls": parent_calls}
                if parent_money is not None and parent_calls is not None
                else None
            ),
            "child_remainder": {
                "usd_micros": child_money,
                "calls": child_calls,
            },
        },
    }
    conservation = row["conservation"]
    if root_helpers is not None:
        conservation["root_budget"]["helpers"] = root_helpers
    if moved_helpers is not None:
        conservation["movement"]["helpers"] = moved_helpers
    if parent_helpers is not None and conservation["parent_remainder"] is not None:
        conservation["parent_remainder"]["helpers"] = parent_helpers
    if child_helpers is not None:
        conservation["child_remainder"]["helpers"] = child_helpers
    row["event_hash"] = _digest(row)
    return row


def _private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(b"l" * 32)


def _key_id(private: Ed25519PrivateKey) -> str:
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def _trust_root(tmp_path: Path, private: Ed25519PrivateKey) -> Path:
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    path = tmp_path / "permit-binding-keys.json"
    path.write_text(
        json.dumps(
            {
                "keys": [
                    {
                        "key_id": _key_id(private),
                        "purpose": "permit_binding_signing",
                        "public_key": "ed25519:" + base64.b64encode(raw).decode(),
                        "valid_from": "2026-01-01T00:00:00+00:00",
                        "valid_to": None,
                        "status": "active",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


def _head(
    events: list[dict],
    private: Ed25519PrivateKey,
    *,
    freshness_challenge: str | None = None,
) -> dict:
    unsigned = {
        "version": "keel.budget_partition_ledger_head.v2",
        "project_id": PROJECT_ID,
        "first_seq": 1,
        "last_seq": events[-1]["seq"],
        "event_count": len(events),
        "head_hash": events[-1]["event_hash"],
        "signed_at": SIGNED_AT,
        "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
        "issuer_key_id": _key_id(private),
    }
    if freshness_challenge is not None:
        unsigned["freshness_challenge"] = freshness_challenge
    partition_events = [
        event
        for event in events
        if event.get("conservation", {}).get("version")
        == "keel.budget_partition_event.v2"
    ]
    if partition_events and all(
        "helpers" in event["conservation"].get("root_budget", {})
        for event in partition_events
    ):
        unsigned["helper_count_complete"] = True
    canonical_hash = _digest(unsigned)
    return {
        **unsigned,
        "canonical_hash": canonical_hash,
        "signature": "ed25519:"
        + base64.b64encode(private.sign(canonical_hash.encode("utf-8"))).decode(),
    }


def _sibling_document() -> tuple[dict, Ed25519PrivateKey]:
    private = _private_key()
    root = _event(
        seq=1,
        previous_hash=GENESIS,
        allocation_id=ROOT_ID,
        parent_allocation_id=None,
        parent_agent_id=None,
        child_agent_id=ROOT_AGENT,
        kind="root",
        money=100,
        calls=10,
        parent_money=None,
        parent_calls=None,
        child_money=100,
        child_calls=10,
    )
    first = _event(
        seq=2,
        previous_hash=root["event_hash"],
        allocation_id="10000000-0000-0000-0000-000000000002",
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id="20000000-0000-0000-0000-000000000002",
        kind="allocate",
        money=60,
        calls=6,
        parent_money=40,
        parent_calls=4,
        child_money=60,
        child_calls=6,
    )
    second = _event(
        seq=3,
        previous_hash=first["event_hash"],
        allocation_id="10000000-0000-0000-0000-000000000003",
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id="20000000-0000-0000-0000-000000000003",
        kind="allocate",
        money=40,
        calls=4,
        parent_money=0,
        parent_calls=0,
        child_money=40,
        child_calls=4,
    )
    events = [root, first, second]
    return {
        "budget_allocation_events": events,
        "budget_partition_ledger_head": _head(events, private),
    }, private


def _helper_document() -> tuple[dict, Ed25519PrivateKey]:
    private = _private_key()
    root = _event(
        seq=1,
        previous_hash=GENESIS,
        allocation_id=ROOT_ID,
        parent_allocation_id=None,
        parent_agent_id=None,
        child_agent_id=ROOT_AGENT,
        kind="root",
        money=100,
        calls=10,
        parent_money=None,
        parent_calls=None,
        child_money=100,
        child_calls=10,
        root_helpers=3,
        moved_helpers=3,
        child_helpers=3,
    )
    events = [root]
    for index, (money, calls) in enumerate(((20, 2), (20, 2), (20, 2)), start=1):
        event = _event(
            seq=index + 1,
            previous_hash=events[-1]["event_hash"],
            allocation_id=f"10000000-0000-0000-0000-00000000000{index + 1}",
            parent_allocation_id=ROOT_ID,
            parent_agent_id=ROOT_AGENT,
            child_agent_id=f"20000000-0000-0000-0000-00000000000{index + 1}",
            kind="allocate",
            money=money,
            calls=calls,
            parent_money=100 - (20 * index),
            parent_calls=10 - (2 * index),
            child_money=money,
            child_calls=calls,
            root_helpers=3,
            moved_helpers=1,
            parent_helpers=3 - index,
            child_helpers=0,
        )
        events.append(event)
    return {
        "budget_allocation_events": events,
        "budget_partition_ledger_head": _head(events, private),
    }, private


def _claim(
    document: dict,
    trust_root: Path,
    *,
    expected_freshness_challenge: str | None = None,
    minimum_last_sequence: int | None = None,
):
    adjudicate = getattr(verifier, "_adjudicate_budget_partition_ledger_v2")
    claims = adjudicate(
        document,
        key_manifest_source=as_trust_root(trust_root),
        expected_freshness_challenge=expected_freshness_challenge,
        minimum_last_sequence=minimum_last_sequence,
    )
    assert len(claims) == 1
    return claims[0].to_dict()


def test_c1_sibling_slices_pass_v2(tmp_path: Path) -> None:
    document, private = _sibling_document()
    claim = _claim(document, _trust_root(tmp_path, private))
    assert claim["name"] == "budget.partition_ledger.v2"
    assert claim["verdict"] == "supported"


def test_c2_missing_event_names_sequence(tmp_path: Path) -> None:
    document, private = _sibling_document()
    del document["budget_allocation_events"][1]
    claim = _claim(document, _trust_root(tmp_path, private))
    assert claim["verdict"] == "disproved"
    assert claim["reason_code"] == "BUDGET_PARTITION_LEDGER_V2_SEQUENCE_MISSING"
    assert "2" in claim["message"]


def test_c3_changed_amount_breaks_signed_chain(tmp_path: Path) -> None:
    document, private = _sibling_document()
    document["budget_allocation_events"][1]["conservation"]["movement"][
        "usd_micros"
    ] = 61
    claim = _claim(document, _trust_root(tmp_path, private))
    assert claim["verdict"] == "disproved"
    assert claim["reason_code"] == "BUDGET_PARTITION_LEDGER_V2_SIGNED_HEAD_MISMATCH"


def test_c4_child_cannot_exceed_parent_remainder(tmp_path: Path) -> None:
    document, private = _sibling_document()
    root, parent = document["budget_allocation_events"][:2]
    over = _event(
        seq=3,
        previous_hash=parent["event_hash"],
        allocation_id="10000000-0000-0000-0000-000000000004",
        parent_allocation_id=parent["allocation_id"],
        parent_agent_id=parent["conservation"]["child_agent_id"],
        child_agent_id="20000000-0000-0000-0000-000000000004",
        kind="allocate",
        money=61,
        calls=7,
        parent_money=0,
        parent_calls=0,
        child_money=61,
        child_calls=7,
    )
    document["budget_allocation_events"] = [root, parent, over]
    document["budget_partition_ledger_head"] = _head([root, parent, over], private)
    claim = _claim(document, _trust_root(tmp_path, private))
    assert claim["verdict"] == "disproved"
    assert claim["reason_code"] == "BUDGET_PARTITION_LEDGER_V2_PARENT_EXHAUSTED"
    assert "parent remainder" in claim["message"]


def test_c5_revoked_child_returns_only_unused_slice(tmp_path: Path) -> None:
    document, private = _sibling_document()
    root, child = document["budget_allocation_events"][:2]
    spend = _event(
        seq=3,
        previous_hash=child["event_hash"],
        allocation_id=child["allocation_id"],
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id=child["conservation"]["child_agent_id"],
        kind="spend",
        money=20,
        calls=2,
        parent_money=40,
        parent_calls=4,
        child_money=40,
        child_calls=4,
    )
    release = _event(
        seq=4,
        previous_hash=spend["event_hash"],
        allocation_id=child["allocation_id"],
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id=child["conservation"]["child_agent_id"],
        kind="release",
        money=40,
        calls=4,
        parent_money=80,
        parent_calls=8,
        child_money=0,
        child_calls=0,
    )
    events = [root, child, spend, release]
    document["budget_allocation_events"] = events
    document["budget_partition_ledger_head"] = _head(events, private)
    claim = _claim(document, _trust_root(tmp_path, private))
    assert claim["verdict"] == "supported"
    assert release["conservation"]["movement"] == {
        "kind": "release",
        "usd_micros": 40,
        "calls": 4,
    }


def test_v1_adjudicator_is_unchanged() -> None:
    source = verifier._adjudicate_budget_partition_ledger_v1
    document = {
        "budget_allocation_events": [
            {
                "transition": "cap_allocate",
                "metric": "cap_usd_micros",
                "amount": 1,
            }
        ]
    }
    claim = source(deepcopy(document))[0].to_dict()
    assert claim["name"] == "budget.partition_ledger.v1"
    assert claim["verdict"] == "supported"


def test_signed_slices_require_matching_inspection_evidence(tmp_path):
    import pytest
    from keel_verifier.inspection import verify_allowance

    document, private = _sibling_document()
    with pytest.raises(ValueError):
        verify_allowance(document, {}, {}, str(_trust_root(tmp_path, private)))


def test_f1_matching_export_challenge_proves_freshness(tmp_path: Path) -> None:
    document, private = _sibling_document()
    challenge = "f1_ledger_freshness_challenge_0123456789abcdef"
    document["budget_partition_ledger_head"] = _head(
        document["budget_allocation_events"],
        private,
        freshness_challenge=challenge,
    )

    claim = _claim(
        document,
        _trust_root(tmp_path, private),
        expected_freshness_challenge=challenge,
    )

    assert claim["verdict"] == "supported"
    assert claim["epistemic_state"]["freshness"] == "proven"


def test_f2_different_export_challenge_is_rejected(tmp_path: Path) -> None:
    document, private = _sibling_document()
    document["budget_partition_ledger_head"] = _head(
        document["budget_allocation_events"],
        private,
        freshness_challenge="f2_original_challenge_0123456789abcdef",
    )

    claim = _claim(
        document,
        _trust_root(tmp_path, private),
        expected_freshness_challenge="f2_different_challenge_0123456789abcdef",
    )

    assert claim["verdict"] == "disproved"
    assert (
        claim["reason_code"]
        == "BUDGET_PARTITION_LEDGER_V2_FRESHNESS_CHALLENGE_MISMATCH"
    )


def test_f2_expected_challenge_requires_a_signed_head(tmp_path: Path) -> None:
    _document, private = _sibling_document()

    claim = _claim(
        {},
        _trust_root(tmp_path, private),
        expected_freshness_challenge="f2_missing_head_challenge_0123456789abcdef",
    )

    assert claim["verdict"] == "insufficient_evidence"
    assert claim["reason_code"] == "BUDGET_PARTITION_LEDGER_V2_HEAD_MISSING"


def test_f3_older_signed_export_rejects_a_new_challenge(tmp_path: Path) -> None:
    old, private = _sibling_document()
    old["budget_partition_ledger_head"] = _head(
        old["budget_allocation_events"],
        private,
        freshness_challenge="f3_old_challenge_0123456789abcdef",
    )
    root, first, second = old["budget_allocation_events"]
    spend_first = _event(
        seq=4,
        previous_hash=second["event_hash"],
        allocation_id=first["allocation_id"],
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id=first["conservation"]["child_agent_id"],
        kind="spend",
        money=1,
        calls=1,
        parent_money=0,
        parent_calls=0,
        child_money=59,
        child_calls=5,
    )
    spend_second = _event(
        seq=5,
        previous_hash=spend_first["event_hash"],
        allocation_id=second["allocation_id"],
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id=second["conservation"]["child_agent_id"],
        kind="spend",
        money=1,
        calls=1,
        parent_money=0,
        parent_calls=0,
        child_money=39,
        child_calls=3,
    )
    newer_events = [root, first, second, spend_first, spend_second]
    newer_head = _head(
        newer_events,
        private,
        freshness_challenge="f3_current_challenge_0123456789abcdef",
    )
    assert (
        newer_head["last_seq"]
        == old["budget_partition_ledger_head"]["last_seq"] + 2
    )

    claim = _claim(
        old,
        _trust_root(tmp_path, private),
        expected_freshness_challenge="f3_current_challenge_0123456789abcdef",
    )

    assert claim["verdict"] == "disproved"
    assert (
        claim["reason_code"]
        == "BUDGET_PARTITION_LEDGER_V2_FRESHNESS_CHALLENGE_MISMATCH"
    )


def test_f4_export_without_challenge_reports_not_checked(tmp_path: Path) -> None:
    document, private = _sibling_document()

    claim = _claim(document, _trust_root(tmp_path, private))

    assert claim["verdict"] == "supported"
    assert claim["epistemic_state"]["freshness"] == "not_checked"
    assert claim["epistemic_state"]["freshness"] != "proven"


def test_f5_minimum_last_sequence_floor(tmp_path: Path) -> None:
    document, private = _sibling_document()
    trust = _trust_root(tmp_path, private)

    met = _claim(document, trust, minimum_last_sequence=3)
    assert met["verdict"] == "supported"
    assert met["epistemic_state"]["freshness"] == "floor_met"

    below = _claim(document, trust, minimum_last_sequence=4)
    assert below["verdict"] == "disproved"
    assert (
        below["reason_code"]
        == "BUDGET_PARTITION_LEDGER_V2_FRESHNESS_FLOOR_NOT_MET"
    )


def test_g1_three_helpers_verify_as_three_of_three_used(tmp_path: Path) -> None:
    document, private = _helper_document()

    claim = _claim(document, _trust_root(tmp_path, private))

    assert claim["verdict"] == "supported"
    assert claim["epistemic_state"]["helper_count"] == "recorded"
    assert claim["epistemic_state"]["helper_count_summary"] == "3 of 3 used"


@pytest.mark.parametrize("tamper", ["hide_helper", "raise_limit"])
def test_g4_helper_tampering_is_rejected(tmp_path: Path, tamper: str) -> None:
    document, private = _helper_document()
    if tamper == "hide_helper":
        del document["budget_allocation_events"][2]
    else:
        document["budget_allocation_events"][0]["conservation"]["root_budget"][
            "helpers"
        ] = 4

    claim = _claim(document, _trust_root(tmp_path, private))

    assert claim["verdict"] == "disproved"
    assert claim["reason_code"] in {
        "BUDGET_PARTITION_LEDGER_V2_SEQUENCE_MISSING",
        "BUDGET_PARTITION_LEDGER_V2_SIGNED_HEAD_MISMATCH",
    }


def test_g5_grandchild_cannot_exceed_its_parent_helper_limit(tmp_path: Path) -> None:
    document, private = _helper_document()
    root = document["budget_allocation_events"][0]
    child = _event(
        seq=2,
        previous_hash=root["event_hash"],
        allocation_id="10000000-0000-0000-0000-000000000002",
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id="20000000-0000-0000-0000-000000000002",
        kind="allocate",
        money=20,
        calls=2,
        parent_money=80,
        parent_calls=8,
        child_money=20,
        child_calls=2,
        root_helpers=3,
        moved_helpers=1,
        parent_helpers=2,
        child_helpers=1,
    )
    first_grandchild = _event(
        seq=3,
        previous_hash=child["event_hash"],
        allocation_id="10000000-0000-0000-0000-000000000010",
        parent_allocation_id=child["allocation_id"],
        parent_agent_id=child["conservation"]["child_agent_id"],
        child_agent_id="20000000-0000-0000-0000-000000000010",
        kind="allocate",
        money=20,
        calls=2,
        parent_money=0,
        parent_calls=0,
        child_money=20,
        child_calls=2,
        root_helpers=3,
        moved_helpers=1,
        parent_helpers=0,
        child_helpers=0,
    )
    second_grandchild = _event(
        seq=4,
        previous_hash=first_grandchild["event_hash"],
        allocation_id="10000000-0000-0000-0000-000000000011",
        parent_allocation_id=child["allocation_id"],
        parent_agent_id=child["conservation"]["child_agent_id"],
        child_agent_id="20000000-0000-0000-0000-000000000011",
        kind="allocate",
        money=0,
        calls=0,
        parent_money=0,
        parent_calls=0,
        child_money=0,
        child_calls=0,
        root_helpers=3,
        moved_helpers=1,
        parent_helpers=0,
        child_helpers=0,
    )
    events = [root, child, first_grandchild, second_grandchild]
    document["budget_allocation_events"] = events
    document["budget_partition_ledger_head"] = _head(events, private)

    claim = _claim(document, _trust_root(tmp_path, private))

    assert claim["verdict"] == "disproved"
    assert (
        claim["reason_code"]
        == "BUDGET_PARTITION_LEDGER_V2_HELPER_LIMIT_EXCEEDED"
    )


def test_g6_pre_change_export_reports_helper_count_not_recorded(
    tmp_path: Path,
) -> None:
    document, private = _sibling_document()

    claim = _claim(document, _trust_root(tmp_path, private))

    assert claim["verdict"] == "supported"
    assert claim["epistemic_state"]["helper_count"] == "not_recorded"


def test_g6_revoked_helper_slot_stays_charged(tmp_path: Path) -> None:
    document, private = _helper_document()
    root = document["budget_allocation_events"][0]
    child = _event(
        seq=2,
        previous_hash=root["event_hash"],
        allocation_id="10000000-0000-0000-0000-000000000002",
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id="20000000-0000-0000-0000-000000000002",
        kind="allocate",
        money=20,
        calls=2,
        parent_money=80,
        parent_calls=8,
        child_money=20,
        child_calls=2,
        root_helpers=3,
        moved_helpers=1,
        parent_helpers=2,
        child_helpers=1,
    )
    release = _event(
        seq=3,
        previous_hash=child["event_hash"],
        allocation_id=child["allocation_id"],
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id=child["conservation"]["child_agent_id"],
        kind="release",
        money=20,
        calls=2,
        parent_money=100,
        parent_calls=10,
        child_money=0,
        child_calls=0,
        root_helpers=3,
        moved_helpers=0,
        parent_helpers=2,
        child_helpers=0,
    )
    events = [root, child, release]
    document["budget_allocation_events"] = events
    document["budget_partition_ledger_head"] = _head(events, private)

    claim = _claim(document, _trust_root(tmp_path, private))

    assert claim["verdict"] == "supported"
    assert claim["epistemic_state"]["helper_count_summary"] == "1 of 4 used"

    recredited = _event(
        seq=3,
        previous_hash=child["event_hash"],
        allocation_id=child["allocation_id"],
        parent_allocation_id=ROOT_ID,
        parent_agent_id=ROOT_AGENT,
        child_agent_id=child["conservation"]["child_agent_id"],
        kind="release",
        money=20,
        calls=2,
        parent_money=100,
        parent_calls=10,
        child_money=0,
        child_calls=0,
        root_helpers=3,
        moved_helpers=0,
        parent_helpers=3,
        child_helpers=0,
    )
    document["budget_allocation_events"] = [root, child, recredited]
    document["budget_partition_ledger_head"] = _head(
        document["budget_allocation_events"], private
    )

    claim = _claim(document, _trust_root(tmp_path, private))

    assert claim["verdict"] == "disproved"
    assert (
        claim["reason_code"]
        == "BUDGET_PARTITION_LEDGER_V2_HELPER_BALANCE_INVALID"
    )


@pytest.mark.parametrize("case", ["project", "first", "row", "integer", "float", "short", "long", "missing"])
def test_ledger_input_boundaries(tmp_path, case):
    doc, private = _sibling_document()
    head = doc["budget_partition_ledger_head"]
    rows = doc["budget_allocation_events"]
    expected = None
    if case == "project":
        doc["project_id"] = ROOT_ID
    elif case == "first":
        head["first_seq"] = True
        digest = _digest({k: v for k, v in head.items() if k not in ("signature", "canonical_hash")})
        head.update(canonical_hash=digest, signature="ed25519:" + base64.b64encode(private.sign(digest.encode())).decode())
    elif case == "row":
        rows.append(None)
    elif case == "integer":
        head["extra"] = 2**64
    elif case == "float":
        rows[0]["amount"] = float("inf")
    elif case == "missing":
        doc = {"budget_allocation_events": []}
        expected = "a" * 16
    else:
        expected = "a" * (15 if case == "short" else 257)
        doc["budget_partition_ledger_head"] = _head(rows, private, freshness_challenge=expected)
    claim = _claim(doc, _trust_root(tmp_path, private), expected_freshness_challenge=expected)
    assert claim["verdict"] == ("insufficient_evidence" if case == "missing" else "disproved")


@pytest.mark.parametrize("case", ["pass", "mismatch", "missing", "floor", "edit", "truncate", "missing_project", "wrong_project"])
def test_export_cli_requested_ledger(tmp_path, capsys, case):
    from keel_verifier.cli import main
    from test_self_attesting_bundle import _bundle, _ledger_body, _signing_material, _write, _artifact_ref

    doc, private = _sibling_document()
    rows = doc["budget_allocation_events"]
    challenge = "x" * 16
    doc["budget_partition_ledger_head"] = _head(rows, private, freshness_challenge=challenge)
    if case == "missing":
        doc = {"budget_allocation_events": []}
    elif case == "edit":
        rows[0]["amount"] += 1
    elif case == "truncate":
        rows.pop()
    body = dict(_ledger_body(), **doc)
    body.pop("artifact_ref")
    body["project_id"] = ROOT_ID if case == "wrong_project" else PROJECT_ID
    if case == "missing_project":
        body.pop("project_id")
    body["artifact_ref"] = _artifact_ref(artifact_type="compliance_export", artifact_id=body["export_id"], body=body)
    key, public, kid = _signing_material()
    path = _write(tmp_path / "export.json", _bundle(body, key, public, kid))
    trust = _trust_root(tmp_path, private)
    manifest = json.loads(trust.read_text())
    manifest["keys"].append(dict(manifest["keys"][0], key_id=kid, public_key="ed25519:" + public, purpose="export_signing"))
    _write(trust, manifest)
    flags = ["--ledger-minimum-last-sequence", "4"] if case == "floor" else [
        "--ledger-freshness-challenge", "y" * 16 if case == "mismatch" else challenge]
    code = main(["export", str(path), "--trust-root", str(trust), *flags])
    output = capsys.readouterr()
    assert code == (0 if case == "pass" else 1), output
    if case != "pass":
        assert "BUDGET_PARTITION_LEDGER_V2_" in output.out + output.err
