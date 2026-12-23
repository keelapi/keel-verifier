"""Vectors for budget.grant_ledger_link.v1 and the grant chains under it.

    python tests/grant_budget_vectors.py    # rewrites tests/vectors/grant_budget/cases.json

Keys come from offline_fixtures' fixed seeds, so the file is reproducible byte for
byte. "other" plays a customer's own key: the root approver signs with it, and it
is trusted only through ``authority_keys``.
"""

from __future__ import annotations

import base64
import json
import uuid
from copy import deepcopy
from pathlib import Path
from typing import Any

import offline_fixtures as fx
from keel_verifier import inspection

PATH = Path(__file__).resolve().parent / "vectors" / "grant_budget" / "cases.json"
MIDDLE_AGENT = "7a1d0c2e-0000-4000-8000-0000000000b4"
MIDDLE_SLICE = "7a1d0c2e-0000-4000-8000-0000000000a4"
OTHER = "7a1d0c2e-0000-4000-8000-00000000ffff"
ROOT = (1_000_000, 100)  # what the person approved: money, calls
SLICE = (50_000, 5)
CUSTOMER_KEY = "customer-root-key-1"
ONE_ID_EACH = False  # Keel never gives two grants one id. The stored vectors were made before that mattered here.


def budget(money: Any, calls: Any, **changes: Any) -> dict[str, Any]:
    return {"budget_envelope_id": fx.ENVELOPE, "parent_budget_envelope_id": fx.ENVELOPE,
            "allocated_usd_micros": money, "allocated_calls": calls, **changes}


def authority_keys(**changes: Any) -> dict[str, Any]:
    """GET /v1/authority/verifier-keys, as the person verifying would fetch it."""

    return {"project_id": fx.PROJECT, "keys": [{
        "key_id": CUSTOMER_KEY, "algorithm": "ed25519", "public_key_bytes": "ed25519:" + fx.public("other"),
        "signer_id": fx.ORG_USER, "custody_tier": "org_key", "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": None, "revoked_at": None, "compromised_at": None, **changes}]}


def edge(giver: tuple[str, str], holder: str, partition: Any, parent: dict | None, *,
         customer: bool = False, signer: str | None = None, **changes: Any) -> dict[str, Any]:
    """One signed grant as keel-api exports it. Keel's key signs unless ``customer``."""

    payload = deepcopy(fx.grant()["payload"])
    payload.update({
        "delegator": {"principal_id": giver[0], "principal_type": giver[1]},
        "delegate": {"principal_id": holder, "principal_type": "agent"},
        "parent_edge_digest": parent["edge_digest"] if parent else None, "budget_partition": partition,
        "creation_policy": {"may_delegate": holder != fx.HOLDER, "max_children": 0, "remaining_depth": 0},
        "signing_key": {"key_id": CUSTOMER_KEY, "custody_tier": "org_key"} if customer else {
            "key_id": fx.custodied_id(principal_id=giver[0], principal_type=giver[1]),
            "custody_tier": "keel_custodied"},
        **changes})
    if ONE_ID_EACH and "edge_id" not in changes:
        payload["edge_id"] = str(uuid.uuid5(uuid.NAMESPACE_OID, inspection.digest(payload)))
    signed = fx.sign(signer or ("other" if customer else "issuer"), payload)
    return {"edge_digest": inspection.digest(payload), "payload": payload, "signature": "ed25519:" + signed["signature"]}


DEFAULT = object()


def root_grant(partition: Any = DEFAULT, *, customer: bool = True, giver: str = "user", **changes: Any) -> dict[str, Any]:
    return edge((fx.ORG_USER, giver), fx.ROOT_AGENT, budget(*ROOT) if partition is DEFAULT else partition, None,
                customer=customer, **changes)


def leaf_grant(parent: dict, partition: Any = DEFAULT, giver: str = fx.ROOT_AGENT, **changes: Any) -> dict[str, Any]:
    return edge((giver, "agent"), fx.HOLDER, budget(*SLICE) if partition is DEFAULT else partition, parent, **changes)


def rows(*slices: tuple[str, str, tuple[int, int]], root: tuple[int, int] = ROOT) -> list[dict[str, Any]]:
    """Ledger rows: the top budget, then each (allocation, agent, limits) carved from the one before."""

    ledger = fx.Ledger(root=root, slice_=(0, 0))
    out = ledger.rows[:1]
    template, parent, parent_agent, left = ledger.rows[1], fx.ROOT_ALLOCATION, fx.ROOT_AGENT, root
    for allocation, agent, limits in slices:
        row = deepcopy(template)
        left = (left[0] - limits[0], left[1] - limits[1])
        row.update(allocation_id=allocation, amount=limits[0], idempotency_key=f"slice:{allocation}")
        row["conservation"].update(
            parent_allocation_id=parent, parent_agent_id=parent_agent, child_allocation_id=allocation,
            child_agent_id=agent, movement={"kind": "allocate", "usd_micros": limits[0], "calls": limits[1]},
            parent_remainder={"usd_micros": left[0], "calls": left[1]},
            child_remainder={"usd_micros": limits[0], "calls": limits[1]})
        out.append(row)
        parent, parent_agent, left = allocation, agent, limits
    return fx.rechain(out)


def document(chain: list[dict], ledger_rows: list[dict] | None = None, *, parents: Any = "all",
             lease: dict | None = None) -> dict[str, Any]:
    """An offline export. ``chain`` is root to leaf; ``parents`` None leaves the section out (an older export)."""

    chain = deepcopy(chain)  # a case that edits its document must not reach the next one
    leaf = chain[-1]
    bundle_edge = {"payload": leaf["payload"], "signature": leaf["signature"]}
    payload = fx.lease_payload(edge=bundle_edge)
    if len(chain) == 3:
        payload["allocation"]["parent_allocation_id"] = MIDDLE_SLICE
    payload.update(lease or {})
    out = {"project_id": fx.PROJECT, "offline_leases": [
        {"bundle": fx.lease_bundle(payload, edge=bundle_edge), "revocations": []}], "offline_decisions": [],
        **fx.Ledger().document(ledger_rows if ledger_rows is not None else rows((fx.SLICE, fx.HOLDER, SLICE)))}
    if parents is not None:
        out["offline_parent_grants"] = deepcopy(chain[:-1] if parents == "all" else parents)
    return out


def three_levels(middle: tuple[Any, Any] = (100_000, 20), ledger_middle: tuple[int, int] = (100_000, 20)) -> dict:
    root = root_grant()
    mid = edge((fx.ROOT_AGENT, "agent"), MIDDLE_AGENT, budget(*middle), root)
    leaf = leaf_grant(mid, giver=MIDDLE_AGENT)
    return document([root, mid, leaf], rows((MIDDLE_SLICE, MIDDLE_AGENT, ledger_middle), (fx.SLICE, fx.HOLDER, SLICE)))


def cases() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def add(name: str, doc: dict, verdict: str, code: str, keys: dict | None = None) -> None:
        out.append({"name": name, "document": doc, "authority_keys": authority_keys() if keys is None else keys,
                    "expected": {"verdict": verdict, "reason_code": code}})

    ok, no, unknown = "supported", "disproved", "insufficient_evidence"
    linked = "GRANT_LEDGER_LINKED"
    root = root_grant()
    valid = [root, leaf_grant(root)]

    # Valid
    add("valid_customer_signed_root", document(valid), ok, linked)
    add("valid_three_levels", three_levels(), ok, linked)
    keel_root = root_grant(customer=False, giver="service_principal")
    add("valid_keel_custodied_service_principal_root", document([keel_root, leaf_grant(keel_root)]), ok, linked,
        keys={})
    add("valid_ledger_root_below_grant", document(valid, rows((fx.SLICE, fx.HOLDER, SLICE), root=(900_000, 60))),
        ok, linked)
    add("valid_lease_v3", document(valid, lease={"type": "inspection.lease.v3"}), ok, linked)

    # Zero money (calls-only grants)
    zero = root_grant(budget(0, 100))
    zero_leaf = leaf_grant(zero, budget(0, 5))
    zero_rows = rows((fx.SLICE, fx.HOLDER, (0, 5)), root=(0, 100))
    add("zero_money_chain", document([zero, zero_leaf], zero_rows), ok, linked)
    add("zero_money_parent_child_with_money", document([zero, leaf_grant(zero)]), no, "GRANT_MONEY_EXCEEDS_PARENT")
    add("zero_money_grant_ledger_root_with_money", document([zero, zero_leaf], rows((fx.SLICE, fx.HOLDER, (0, 5)))),
        no, "LEDGER_ROOT_EXCEEDS_GRANT")
    no_limit = root_grant(budget(0, None))
    add("zero_money_without_calls", document([no_limit, leaf_grant(no_limit, budget(0, 5))], zero_rows), no,
        "GRANT_BUDGET_MALFORMED")

    # Over-allocated
    for name, calls in (("child_more_calls_than_parent", 101), ("child_without_call_limit", None)):
        add(name, document([root, leaf_grant(root, budget(50_000, calls))]), no, "GRANT_CALLS_EXCEED_PARENT")
    add("middle_grant_more_calls_than_root", three_levels(middle=(100_000, 1000)), no, "GRANT_CALLS_EXCEED_PARENT")
    add("ledger_root_more_calls_than_approved",
        document(valid, rows((fx.SLICE, fx.HOLDER, SLICE), root=(1_000_000, 1000))), no, "LEDGER_ROOT_EXCEEDS_GRANT")
    add("ledger_slice_more_calls_than_grant", document(valid, rows((fx.SLICE, fx.HOLDER, (50_000, 6)))), no,
        "LEDGER_AMOUNT_MISMATCH")
    add("ledger_slice_more_calls_than_grant_and_missing_parent",
        document(valid, rows((fx.SLICE, fx.HOLDER, (50_000, 6))), parents=[]), no, "LEDGER_AMOUNT_MISMATCH")

    # Tampered
    raised = deepcopy(root)
    raised["payload"]["budget_partition"]["allocated_calls"] = 100_000
    add("tampered_root_grant", document(valid, parents=[raised]), no, "GRANT_DIGEST_MISMATCH")
    unsigned = deepcopy(root)
    unsigned["signature"] = "ed25519:" + base64.b64encode(bytes(64)).decode()
    add("root_grant_signature_invalid", document(valid, parents=[unsigned]), no, "GRANT_SIGNATURE_INVALID")
    forged = root_grant(signer="enforcer")
    add("root_grant_signed_by_another_key", document([forged, leaf_grant(forged)]), no, "GRANT_SIGNATURE_INVALID")
    edited = document(valid)
    edited["budget_allocation_events"][0]["conservation"]["root_budget"]["calls"] = 10
    add("tampered_ledger", edited, no, "LEDGER_NOT_SUPPORTED")
    swapped = document(valid)
    swapped["offline_leases"][0]["bundle"]["edge"]["payload"]["budget_partition"]["allocated_calls"] = 50
    add("tampered_lease_grant", swapped, no, "GRANT_DIGEST_MISMATCH")
    released = document(valid)
    released["offline_leases"][0]["bundle"]["lease"]["payload"]["edge_digest"] = root["edge_digest"]
    add("tampered_lease", released, no, "LEASE_NOT_VERIFIED")

    # Missing parent, and exports from before the section existed
    missing = "GRANT_PARENTS_MISSING"
    add("missing_parent", document(valid, parents=[]), unknown, missing)
    three = three_levels()
    three["offline_parent_grants"].pop(0)
    add("missing_root_of_three", three, unknown, missing)
    add("parent_payload_unavailable", document(valid, parents=[
        {"edge_digest": root["edge_digest"], "payload": None, "signature": None}]), unknown, missing)
    add("historical_export_without_parent_grants", document(valid, parents=None), unknown, missing)
    bundle, journal, ledger = fx.closed_scenario()
    add("historical_export_root_grant_only", fx.export([bundle], [journal], ledger), unknown, "LEDGER_ROOT_NOT_REACHED")
    add("customer_key_not_supplied", document(valid), unknown, "GRANT_SIGNER_UNVERIFIED", keys={})

    # Wrong ledger. The amounts match in each one; only signed identities differ.
    def other_ledger(**fields: Any) -> list[dict[str, Any]]:
        changed = rows((fx.SLICE, fx.HOLDER, SLICE))
        for row in changed:
            row.update({name: value for name, value in fields.items() if name in row})
            for name, value in fields.items():
                if name in row["conservation"]:
                    row["conservation"][name] = value
        return changed

    agent = other_ledger()
    agent[0]["conservation"]["child_agent_id"] = agent[1]["conservation"]["parent_agent_id"] = OTHER
    add("wrong_ledger_other_agent_same_amounts", document(valid, agent), no, "LEDGER_IDENTITY_MISMATCH")
    add("wrong_ledger_other_envelope_same_amounts",
        document(valid, other_ledger(envelope_id=OTHER, root_budget_envelope_id=OTHER)), no, "LEDGER_IDENTITY_MISMATCH")
    add("wrong_ledger_other_project", document(valid, lease={"project": OTHER}), no, "LEDGER_PROJECT_MISMATCH")
    add("ledger_without_the_slice", document(valid, rows((MIDDLE_SLICE, MIDDLE_AGENT, SLICE))), unknown,
        "LEDGER_ENTRY_MISSING")
    headless = document(valid)
    del headless["budget_partition_ledger_head"]
    add("ledger_without_signed_head", headless, unknown, "LEDGER_NOT_SUPPORTED")

    # Budgets that do not say what is needed
    open_root = root_grant(budget(1_000_000, None))
    add("root_grant_without_call_limit", document([open_root, leaf_grant(open_root)]), unknown,
        "ROOT_GRANT_CALLS_NOT_STATED")
    bare = root_grant(None)
    add("root_grant_without_budget", document([bare, leaf_grant(bare)]), no, "GRANT_BUDGET_WITHOUT_PARENT")
    missing_money = budget(None, 100)
    del missing_money["allocated_usd_micros"]
    for name, partition in (
        ("money_missing", missing_money), ("money_null", budget(None, 100)), ("money_text", budget("1000000", 100)),
        ("money_boolean", budget(True, 100)), ("money_negative", budget(-1, 100)), ("calls_zero", budget(1_000_000, 0)),
        ("calls_text", budget(1_000_000, "100")), ("calls_boolean", budget(1_000_000, True)),
        ("calls_fraction", budget(1_000_000, 100.5)), ("not_an_object", [1_000_000, 100]),
    ):
        broken = root_grant(partition)
        add(f"malformed_{name}", document([broken, leaf_grant(broken)]), no, "GRANT_BUDGET_MALFORMED")
    return out


def build() -> dict[str, Any]:
    return {"claim": "budget.grant_ledger_link.v1", "issuer_manifest": fx.manifest(), "cases": cases()}


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    PATH.parent.mkdir(parents=True, exist_ok=True)
    PATH.write_text(render(), encoding="utf-8")
