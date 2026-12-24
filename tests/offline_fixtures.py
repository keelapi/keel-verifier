"""Deterministic builders for offline enforcement evidence (lease v2, journal, ledger).

Every key comes from a fixed seed, so the same calls produce the same bytes. The
shared vectors in ``tests/vectors/offline/`` are generated from this module.
"""

from __future__ import annotations

import base64
import hashlib
import json
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keel_verifier import inspection
from keel_verifier.offline import LEASE_V2, LEASE_V3, PINNED_POLICY_VERSION, POLICY_VERSION

PROJECT = "7a1d0c2e-0000-4000-8000-000000000001"
ROOT_ALLOCATION = "7a1d0c2e-0000-4000-8000-0000000000a1"
SLICE = "7a1d0c2e-0000-4000-8000-0000000000a2"
ROOT_AGENT = "7a1d0c2e-0000-4000-8000-0000000000b1"
HOLDER = "7a1d0c2e-0000-4000-8000-0000000000b2"
HELPER_AGENT = "7a1d0c2e-0000-4000-8000-0000000000b3"
HELPER_SLICE = "7a1d0c2e-0000-4000-8000-0000000000a3"
ORG_USER = "7a1d0c2e-0000-4000-8000-0000000000c1"
ENFORCER = "7a1d0c2e-0000-4000-8000-0000000000d1"
ENVELOPE = "7a1d0c2e-0000-4000-8000-0000000000e1"
PARENT_ENVELOPE = "7a1d0c2e-0000-4000-8000-0000000000e0"
LEASE_ID = "7a1d0c2e-0000-4000-8000-0000000000f1"
NOT_BEFORE = 1_797_400_000_000
EXPIRES = NOT_BEFORE + 28_800_000  # the 8 h default lifetime (D4)
GENESIS = "sha256:" + "0" * 64
SEEDS = {"issuer": 0x31, "enforcer": 0x32, "holder": 0x33, "service": 0x34, "monitor": 0x35, "other": 0x36,
         "issuer_next": 0x37}

TOOL_SCHEMAS = {
    "database.rows.read": {
        "type": "object",
        "additionalProperties": False,
        "required": ["table", "row_limit"],
        "properties": {
            "table": {"type": "string", "enum": ["orders", "payroll"]},
            "row_limit": {"type": "integer", "minimum": 1, "maximum": 100},
        },
    },
    "ticket.create": {
        "type": "object",
        "additionalProperties": False,
        "required": ["title"],
        "properties": {"title": {"type": "string", "minLength": 1, "maxLength": 80}},
    },
}
RULES = [
    {"index": 0, "action": "allow", "condition": {"any": [
        {"field": "action.name", "op": "eq", "value": "database.rows.read"},
        {"field": "action.name", "op": "eq", "value": "ticket.create"},
    ]}},
    {"index": 1, "action": "deny",
     "condition": {"field": "action.attributes.trusted_facts.row_limit", "op": "gt", "value": 50}},
    {"index": 2, "action": "throttle", "window_ms": 60_000, "limit": 2,
     "condition": {"field": "action.name", "op": "eq", "value": "ticket.create"}},
    {"index": 3, "action": "review",
     "condition": {"field": "action.attributes.trusted_facts.table", "op": "eq", "value": "payroll"}},
]
PRICES = {"database.rows.read": 0, "ticket.create": 0}  # calls only (D9)
POLICY_DIGEST = hashlib.sha256(b"source policy document for the offline vectors").hexdigest()


CONNECTORS = {"database.rows.read": "mcp:records-db", "ticket.create": "mcp:ticket-desk"}
DESTINATIONS = {"database.rows.read": "https://records.site-a.test:443/mcp",
                "ticket.create": "https://tickets.site-a.test:443/mcp"}


def pins(schemas: dict[str, Any] | None = None) -> dict[str, dict[str, str]]:
    """D18 pins: each tool's connector, the digest of its pinned schema, and its destination."""

    schemas = TOOL_SCHEMAS if schemas is None else schemas
    return {name: {"connector": CONNECTORS[name], "schema_digest": inspection.digest(schemas[name]),
                   "destination": DESTINATIONS[name]} for name in sorted(schemas)}


def offline_policy(rules: list | None = None, *, pinned: bool = True) -> dict[str, Any]:
    """The compiled policy: keel-offline-policy-v2 with pins (D18), or v1 without them."""

    policy = {"version": PINNED_POLICY_VERSION if pinned else POLICY_VERSION, "digest": POLICY_DIGEST,
              "model": "", "provider": "", "officer": "",
              "rules": deepcopy(RULES if rules is None else rules), "schemas": deepcopy(TOOL_SCHEMAS)}
    if pinned:
        policy["pins"] = pins()
    return policy


def private(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([SEEDS[name]]) * 32)


def public(name: str) -> str:
    return base64.b64encode(private(name).public_key().public_bytes_raw()).decode()


def key_id(name: str) -> str:
    return hashlib.sha256(private(name).public_key().public_bytes_raw()).hexdigest()[:16]


def sign(name: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {"payload": payload,
            "signature": base64.b64encode(private(name).sign(inspection.canonical(payload))).decode()}


def manifest(name: str = "issuer", **window: Any) -> dict[str, Any]:
    return {"keys": [{"key_id": key_id(name), "purpose": "permit_binding_signing",
                      "public_key": "ed25519:" + public(name),
                      "valid_from": window.get("valid_from", "2026-01-01T00:00:00+00:00"),
                      "valid_to": window.get("valid_to"), "status": "active"}]}


def rotated_manifest(at: int) -> dict[str, Any]:
    """Keel rotated its Permit key at ``at``: ``issuer`` was active until then, ``issuer_next`` from then on."""

    retired = manifest("issuer", valid_to=iso(at))["keys"]
    current = manifest("issuer_next", valid_from=iso(at))["keys"]
    return {"keys": retired + current}


def write_manifest(directory: Path, name: str = "issuer", **window: Any) -> Path:
    path = directory / "keel-keys.json"
    path.write_text(json.dumps(manifest(name, **window)), encoding="utf-8")
    return path


def iso(milliseconds: int) -> str:
    return datetime.fromtimestamp(milliseconds / 1000, timezone.utc).isoformat().replace("+00:00", "Z")


def custodied_id(name: str = "issuer", *, project: str | None = None, principal_id: str | None = None,
                 principal_type: str = "user") -> str:
    """keel-api's per-delegator id for its server key ``name`` (keel_custodied_authority_key_id)."""

    from keel_verifier.offline import custodied_key_id

    return custodied_key_id(public(name), project or PROJECT,
                            {"principal_id": principal_id or ORG_USER, "principal_type": principal_type})


def grant(*, signer: str = "issuer", named: str | None = None, custody: str = "keel_custodied",
          unnamed: bool = False, named_id: str | None = None, delegator_type: str = "user") -> dict[str, Any]:
    """The holder's signed grant. ``named`` names a key other than the signer; ``unnamed`` names none;
    ``named_id`` names the signer by that id (keel-api's per-delegator id for a keel_custodied grant)."""

    payload = {
        "edge_version": "authority_edge.v1", "edge_id": "7a1d0c2e-0000-4000-8000-000000000e01",
        "org_id": "7a1d0c2e-0000-4000-8000-000000000e02", "project_id": PROJECT,
        "delegator": {"principal_id": ORG_USER, "principal_type": delegator_type},
        "delegate": {"principal_id": HOLDER, "principal_type": "agent"},
        "parent_edge_digest": None, "workflow_root_id": None,
        "scope": {"action_verbs": ["mcp.tool.call"], "action_classes": ["tool_call"], "constraints": {}},
        "budget_partition": {"budget_envelope_id": ENVELOPE, "parent_budget_envelope_id": PARENT_ENVELOPE,
                             "allocated_usd_micros": 50_000, "allocated_calls": 5},
        "creation_policy": {"may_delegate": False, "max_children": 0, "remaining_depth": 0},
        "validity": {"not_before": iso(NOT_BEFORE - 3_600_000), "not_after": iso(EXPIRES + 86_400_000)},
        "signing_key": {"key_id": named_id or key_id(named or signer), "custody_tier": custody},
        "policy_version": None, "signed_at": iso(NOT_BEFORE - 3_600_000),
    }
    if unnamed:
        del payload["signing_key"]
    envelope = sign(signer, payload)
    envelope["signature"] = "ed25519:" + envelope["signature"]
    return envelope


SCOPE = {"action_verbs": ["mcp.tool.call"], "action_classes": ["tool_call"], "resources": {}, "data_classes": [],
         "constraints": {}}


def scoped_grant(*, scope: Any = None, partition: dict | None = None, signer: str = "issuer",
                 **named: Any) -> dict[str, Any]:
    """A grant with keel-api's full five-field scope (lease v3). ``scope`` replaces the fields it names, or
    the whole scope when it is not a dict; a ``KeyError`` value drops the field, there and in ``partition``."""

    payload = deepcopy(grant(signer=signer, **named)["payload"])
    if scope is None or isinstance(scope, dict):
        payload["scope"] = {**deepcopy(SCOPE), **(scope or {})}
    else:
        payload["scope"] = scope
    payload["budget_partition"].update(partition or {})
    for fields in (payload["scope"], payload["budget_partition"]):
        for field in [name for name in fields if fields[name] is KeyError] if isinstance(fields, dict) else []:
            del fields[field]
    envelope = sign(signer, payload)
    envelope["signature"] = "ed25519:" + envelope["signature"]
    return envelope


def lease_v3(edge: dict | None = None, *, version: str = LEASE_V3, cap_money: int | None = None,
             **options: Any) -> dict[str, Any]:
    """A signed v3 bundle. The payload is v2's, field for field, under the v3 type."""

    edge = edge or scoped_grant()
    payload = {**lease_payload(edge=edge, **options), "type": version}
    if cap_money is not None:
        payload["allocation"]["cap_usd_micros"] = cap_money
    return lease_bundle(payload, edge=edge)


def lease_payload(*, uses: int = 5, hold_money: int = 0, anchor: str = "tpm", lease_id: str = LEASE_ID,
                  rules: list | None = None, edge: dict | None = None, cap_calls: int | None = None,
                  pinned: bool = True) -> dict[str, Any]:
    edge = edge or grant()
    return {
        "type": LEASE_V2, "id": lease_id, "project": PROJECT, "issuer_key_id": key_id("issuer"),
        "holder": HOLDER, "holder_key": public("holder"), "enforcer": ENFORCER,
        "enforcer_key": public("enforcer"), "service_key": public("service"), "monitor_key": public("issuer"),
        "site": "site-a", "anchor": anchor, "audience": "site-a-tools", "operation": "tool.call",
        "edge_digest": inspection.digest(edge["payload"]), "approved_by": ORG_USER, "epoch": 1,
        "uses": uses, "not_before": NOT_BEFORE, "expires": EXPIRES, "issued_at": NOT_BEFORE,
        "policy": POLICY_DIGEST, "policy_source_version": None,
        "records": sorted(TOOL_SCHEMAS), "sources": ["site-a"], "review_required": False,
        "audit_required": True, "offline_policy": offline_policy(rules, pinned=pinned),
        "allocation": {"allocation_id": SLICE, "parent_allocation_id": ROOT_ALLOCATION,
                       "cap_usd_micros": 50_000, "cap_calls": uses if cap_calls is None else cap_calls},
        "hold": {"usd_micros": hold_money, "calls": uses}, "prices_usd_micros": dict(PRICES),
    }


def lease_bundle(payload: dict | None = None, *, signer: str = "issuer", edge: dict | None = None) -> dict[str, Any]:
    edge = edge or grant()
    payload = payload or lease_payload(edge=edge)
    status = {"type": inspection.STATUS, "lease_id": payload["id"], "holder": payload["holder"],
              "project": payload["project"], "holder_key": payload["holder_key"], "epoch": payload["epoch"],
              "operation": "lease.status", "not_before": payload["not_before"], "expires": payload["expires"],
              "audit_required": True}
    return {"lease": sign(signer, payload), "edge": edge, "status": sign(signer, status)}


def request(lease: dict[str, Any], record: str, arguments: Any, *, request_id: str,
            content: str | None = None) -> dict[str, Any]:
    body = {"id": request_id, "operation": "tool.call", "audience": lease["audience"], "record": record,
            "source": lease["sources"][0],
            "content": content if content is not None else base64.b64encode(
                json.dumps(arguments, separators=(",", ":")).encode()).decode()}
    proof = {"type": inspection.HOLDER, "id": request_id, "digest": inspection.request_digest(body),
             "lease_id": lease["id"], "holder": lease["holder"], "epoch": lease["epoch"],
             "audience": lease["audience"]}
    return {**body, "proof": sign("holder", proof)}


def revocation(lease: dict[str, Any], *, issued: int, target: str = "write", signer: str = "issuer",
               named: str | None = None) -> dict[str, Any]:
    """Keel's revocation. ``named`` writes ``issuer_key_id`` (the key a revocation after rotation names)."""

    payload = {"type": inspection.REVOCATION, "project": lease["project"], "lease_id": lease["id"],
               "target": target, "epoch": lease["epoch"], "issued": issued}
    if named is not None:
        payload["issuer_key_id"] = key_id(named)
    return sign(signer, payload)


def collection_receipt(envelope: dict[str, Any], *, signer: str = "issuer", named: str | None = "issuer",
                       **changes: Any) -> dict[str, Any]:
    """Keel's receipt for an upload that ended with ``envelope``, as keel-api's ``sign_receipt`` writes it.

    ``named`` is the key it names in ``issuer_key_id`` (None: names none)."""

    row = envelope["payload"]
    payload = {"type": "inspection.collection.v1", "lease_id": row["lease_id"], "sequence": row["sequence"],
               "head": inspection.digest(envelope)}
    if named is not None:
        payload["issuer_key_id"] = key_id(named)
    return sign(signer, {**payload, **changes})


def witnessed(document: dict[str, Any], *, signer: str = "issuer") -> dict[str, Any]:
    """The export as Keel writes it: each lease with Keel's receipt for the last entry of its journal."""

    out = deepcopy(document)
    last: dict[str, dict[str, Any]] = {}
    for envelope in out.get("offline_decisions", []):
        row = envelope.get("payload") if isinstance(envelope, dict) else None
        if isinstance(row, dict) and isinstance(row.get("lease_id"), str) and type(row.get("sequence")) is int and row["sequence"] >= last.get(row["lease_id"], envelope)["payload"]["sequence"]:
            last[row["lease_id"]] = envelope
    for entry in out["offline_leases"]:
        envelope = last.get(entry["bundle"]["lease"]["payload"]["id"])
        entry["receipts"] = [] if envelope is None else [collection_receipt(envelope, signer=signer, named=signer)]
    return out


class Journal:
    """The enforcer's signed, hash-chained decisions for one lease."""

    def __init__(self, lease: dict[str, Any]) -> None:
        self.lease = lease
        self.entries: list[dict[str, Any]] = []
        self.remaining = lease["uses"]
        self.counter = 0
        self.revocations: list[dict[str, Any]] = []
        self.waiting: list[dict[str, Any]] = []  # the receiver's records, for the next entry
        self.order = 0

    def _append(self, fields: dict[str, Any], *, charge: int = 0, signer: str = "enforcer") -> dict[str, Any]:
        self.counter += 1
        lease = self.lease
        payload = {
            "type": inspection.DECISION, "lease_id": lease["id"], "enforcer": lease["enforcer"],
            "holder": lease["holder"], "epoch": lease["epoch"], "lease_policy": lease["policy"],
            "edge_digest": lease["edge_digest"], "site": lease["site"], "anchor": lease["anchor"],
            "provenance": "agent_reported", "sequence": len(self.entries) + 1,
            "predecessor": inspection.digest(self.entries[-1]) if self.entries else "",
            "before": self.remaining, "after": self.remaining - charge, "tpm_counter": self.counter, **fields,
        }
        if self.waiting:
            payload["receiver_records"], self.waiting = self.waiting, []
        self.remaining -= charge
        envelope = sign(signer, payload)
        self.entries.append(envelope)
        return envelope

    def answer(self, allow: dict[str, Any], disposition: str = "committed", *, signer: str = "service",
               without: tuple[str, ...] = (), **changes: Any) -> None:
        """The receiver's receipt for an allowed call, as keel-enforcer writes it. The next entry carries it."""

        self.order += 1
        row = allow["payload"]
        payload = {"type": "inspection.service_receipt.v1", "lease_id": self.lease["id"], "id": row["request"]["id"],
                   "digest": row["request_digest"], "disposition": disposition, "order": self.order,
                   "revision": self.order, "sequence": row["sequence"], "decision_digest": inspection.digest(allow),
                   "output_sha256": hashlib.sha256(b"output").hexdigest(), **changes}
        self.waiting.append(sign(signer, {name: value for name, value in payload.items() if name not in without}))

    def resolve(self, allow: dict[str, Any], outcome: str = "executed", **changes: Any) -> None:
        """An operator's statement on a call whose outcome the receiver did not learn."""

        self.order += 1
        row = allow["payload"]
        self.waiting.append(sign("service", {
            "type": "inspection.receiver_resolution.v1", "lease_id": self.lease["id"], "id": row["request"]["id"],
            "digest": row["request_digest"], "outcome": outcome, "operator": "site operator",
            "statement": "checked the tool's own log", "resolved_at": NOT_BEFORE, "order": self.order, **changes}))

    def state(self, **changes: Any) -> None:
        """What the receiver holds for the lease."""

        self.waiting.append(sign("service", {
            "type": "inspection.receiver_state.v1", "lease_id": self.lease["id"], "nonce": "0" * 32, "known": True,
            "pending": "", "used": 0, "revoked": False, "highest_epoch": 1, "highest_sequence": 0, "resolutions": [],
            **changes}))

    def _request_fields(self, record: str, arguments: Any, request_id: str, **extra: Any) -> dict[str, Any]:
        body = request(self.lease, record, arguments, request_id=request_id, **extra)
        return {"request": body, "request_digest": inspection.request_digest(body), "proof_valid": True}

    def allow(self, record: str, arguments: Any, *, at: int, rule_index: int = 0, cost: int | None = None,
              request_id: str | None = None, pin: dict[str, Any] | None = None,
              content: str | None = None) -> dict[str, Any]:
        """An allow entry. ``pin`` replaces the pin fields written (a None value leaves that field out)."""

        fields = self._request_fields(record, arguments, request_id or f"call-{len(self.entries) + 1}",
                                      content=content)
        written = dict(pin) if pin is not None else None
        pin = self.lease["offline_policy"].get("pins", {}).get(record)
        if pin is not None:  # D18: the enforcer writes the pin it forwarded under
            fields.update(destination=pin["destination"], schema_digest=pin["schema_digest"])
        for field, value in (written or {}).items():
            fields.pop(field, None)
            if value is not None:
                fields[field] = value
        return self._append({**fields, "decision": "allow", "reason": "eligible", "rule_index": rule_index,
                             "cost_usd_micros": PRICES[record] if cost is None else cost,
                             "lower_time": at, "upper_time": at + 500, "deadline": at + 60_000}, charge=1)

    def refuse(self, kind: str, reason: str, record: str, arguments: Any, *, at: int,
               rule_index: int | None = None, request_id: str | None = None,
               proof_valid: bool = True, content: str | None = None) -> dict[str, Any]:
        fields = self._request_fields(record, arguments, request_id or f"call-{len(self.entries) + 1}",
                                      content=content)
        fields["proof_valid"] = proof_valid
        if rule_index is not None:
            fields["rule_index"] = rule_index
        return self._append({**fields, "decision": kind, "reason": reason, "lower_time": at, "upper_time": at + 500})

    def install_revocation(self, *, at: int, issued: int | None = None, signer: str = "issuer",
                           named: str | None = None) -> dict[str, Any]:
        revoke = revocation(self.lease, issued=issued if issued is not None else at - 1_000, signer=signer,
                            named=named)
        self.revocations.append(revoke)
        return self._append({"decision": "policy", "reason": "revocation_installed", "revocation": revoke,
                             "lower_time": at, "upper_time": at + 500})


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


class Ledger:
    """Keel's signed, hash-chained budget ledger for one root budget and the holder's slice."""

    def __init__(self, *, root: tuple[int, int] = (1_000_000, 1000), slice_: tuple[int, int] = (50_000, 5)) -> None:
        self.rows: list[dict[str, Any]] = []
        self.root = root
        self.parent_left = (root[0] - slice_[0], root[1] - slice_[1])
        self.slice_left = slice_
        self._partition("root", ROOT_ALLOCATION, None, ROOT_AGENT, root, None, root, key="root")
        self._partition("allocate", SLICE, ROOT_ALLOCATION, HOLDER, slice_, self.parent_left, slice_, key="slice")

    def _row(self, row: dict[str, Any]) -> dict[str, Any]:
        seq = len(self.rows) + 1
        base = {"id": f"7a1d0c2e-0000-4000-8000-{seq:012d}", "project_id": PROJECT, "envelope_id": ENVELOPE,
                "permit_id": None, "reservation_id": None, "is_active": True, "seq": seq,
                "ts": iso(NOT_BEFORE + seq * 1000),
                "previous_event_hash": self.rows[-1]["event_hash"] if self.rows else GENESIS}
        base.update(row)
        base["event_hash"] = _digest(base)
        self.rows.append(base)
        return base

    def _partition(self, kind: str, allocation: str, parent: str | None, agent: str, moved: tuple[int, int],
                   parent_left: tuple[int, int] | None, child_left: tuple[int, int], *, key: str) -> dict:
        return self._row({
            "allocation_id": allocation, "transition": f"partition_{kind}", "metric": "conserved_limits",
            "amount": moved[0], "unit": "limits", "idempotency_key": key,
            "conservation": {
                "version": "keel.budget_partition_event.v2", "root_allocation_id": ROOT_ALLOCATION,
                "root_budget_envelope_id": ENVELOPE, "root_budget": {"usd_micros": self.root[0], "calls": self.root[1]},
                "parent_allocation_id": parent, "child_allocation_id": allocation,
                "parent_agent_id": ROOT_AGENT if parent else None, "child_agent_id": agent,
                "movement": {"kind": kind, "usd_micros": moved[0], "calls": moved[1]},
                "parent_remainder": ({"usd_micros": parent_left[0], "calls": parent_left[1]}
                                     if parent_left is not None else None),
                "child_remainder": {"usd_micros": child_left[0], "calls": child_left[1]},
            },
        })

    def hold(self, transition: str, lease_id: str, money: int, calls: int, *, allocation: str = SLICE) -> None:
        for unit, amount in (("usd_micros", money), ("calls", calls)):
            self._row({"allocation_id": allocation, "reservation_id": f"offline-lease:{lease_id}",
                       "transition": transition, "metric": f"{'reserved' if transition == 'reserve' else 'released'}_{unit}",
                       "amount": amount, "unit": unit, "is_active": transition == "reserve",
                       "idempotency_key": f"offline-lease:{lease_id}:{transition}:{unit}"})

    def spend(self, key: str, money: int, calls: int = 1, *, agent: str = HOLDER,
              marker: str | None = None) -> dict[str, Any]:
        self.slice_left = (self.slice_left[0] - money, self.slice_left[1] - calls)
        row = self._partition("spend", SLICE, ROOT_ALLOCATION, agent, (money, calls), self.parent_left,
                              self.slice_left, key=key)
        if marker is not None:  # keel-api names which close wrote a remainder charge in reservation_id
            row["reservation_id"] = marker
            row.pop("event_hash")
            row["event_hash"] = _digest(row)
        return row

    def close_charge(self, lease_id: str, calls: int, kind: str | None) -> dict[str, Any]:
        """The remainder charge of a close: kind "closed", "unreported", or None (a ledger before the marker)."""

        marker = None if kind is None else f"offline-lease:{lease_id}:{kind}"
        return self.spend(f"offline-lease:{lease_id}:unreported", 0, calls, marker=marker)

    def online_spend(self, calls: int, money: int = 0) -> dict[str, Any]:
        """An online spend as keel-api signs it: calls via the agent counter, money via a settlement."""

        kind = "calls" if calls else "money"
        return self.spend(f"r4-ledger:partition-spend-{kind}:{SLICE}:{len(self.rows)}", money, calls)

    def permit(self, transition: str, reservation_id: str, amount: int) -> dict[str, Any]:
        """An online Permit's reserve or commit row on the slice."""

        return self._row({"allocation_id": SLICE, "reservation_id": reservation_id, "transition": transition,
                          "metric": f"permit_{transition}", "amount": amount, "unit": "usd_micros",
                          "idempotency_key": f"r4-ledger:permit:{reservation_id}:{transition}:{len(self.rows)}"})

    def carve(self, helper: str, moved: tuple[int, int]) -> dict[str, Any]:
        """A helper slice carved out of the holder's slice."""

        self.slice_left = (self.slice_left[0] - moved[0], self.slice_left[1] - moved[1])
        row = self._partition("allocate", helper, SLICE, HELPER_AGENT, moved, self.slice_left, moved, key=f"carve:{helper}")
        row["conservation"]["parent_agent_id"] = HOLDER
        row.pop("event_hash")
        row["event_hash"] = _digest(row)
        return row

    def settle(self, envelope: dict[str, Any]) -> dict[str, Any]:
        return self.spend("inspection:" + inspection.digest(envelope), envelope["payload"]["cost_usd_micros"])

    def document(self, rows: list[dict[str, Any]] | None = None, signer: str = "issuer") -> dict[str, Any]:
        rows = self.rows if rows is None else rechain(rows)
        unsigned = {"version": "keel.budget_partition_ledger_head.v2", "project_id": PROJECT, "first_seq": 1,
                    "last_seq": rows[-1]["seq"], "event_count": len(rows), "head_hash": rows[-1]["event_hash"],
                    "signed_at": iso(NOT_BEFORE + 172_800_000), "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
                    "issuer_key_id": key_id(signer)}
        canonical_hash = _digest(unsigned)
        head = {**unsigned, "canonical_hash": canonical_hash,
                "signature": "ed25519:" + base64.b64encode(private(signer).sign(canonical_hash.encode())).decode()}
        return {"budget_allocation_events": deepcopy(rows), "budget_partition_ledger_head": head}


def rechain(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Renumber and rehash rows after a test removes or edits one, as a dishonest signer would."""

    out: list[dict[str, Any]] = []
    for seq, row in enumerate(deepcopy(rows), 1):
        row.pop("event_hash", None)
        row["seq"] = seq
        row["previous_event_hash"] = out[-1]["event_hash"] if out else GENESIS
        row["event_hash"] = _digest(row)
        out.append(row)
    return out


def export(bundles: list[dict[str, Any]], journals: list[Journal], ledger: Ledger,
           rows: list[dict[str, Any]] | None = None, ledger_signer: str = "issuer") -> dict[str, Any]:
    leases = [{"bundle": bundle, "revocations": journal.revocations}
              for bundle, journal in zip(bundles, journals)]
    return {"project_id": PROJECT, "offline_leases": leases,
            "offline_decisions": [entry for journal in journals for entry in journal.entries],
            **ledger.document(rows, ledger_signer)}


def closed_scenario(*, anchor: str = "tpm", answered: bool = False) -> tuple[dict, Journal, Ledger]:
    """A lease that allowed two calls, refused one, then installed Keel's revocation and was closed.

    With ``answered`` the journal carries the receiver's receipt for each call, as keel-enforcer writes it."""

    bundle = lease_bundle(lease_payload(anchor=anchor))
    lease = bundle["lease"]["payload"]
    journal = Journal(lease)
    ledger = Ledger()
    ledger.hold("reserve", lease["id"], 0, 5)
    first = journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=NOT_BEFORE + 10_000)
    if answered:
        journal.answer(first)
    journal.refuse("deny", "policy_denied", "database.rows.read", {"table": "orders", "row_limit": 80},
                   at=NOT_BEFORE + 20_000, rule_index=1)
    second = journal.allow("ticket.create", {"title": "restock"}, at=NOT_BEFORE + 30_000)
    if answered:
        journal.answer(second)
    journal.install_revocation(at=NOT_BEFORE + 40_000)
    ledger.settle(first)
    ledger.settle(second)
    if anchor == "tpm":
        ledger.hold("release", lease["id"], 0, 3)
    else:  # D14: a file-mode close charges what was not used
        ledger.spend(f"offline-lease:{lease['id']}:unreported", 0, 3)
    return bundle, journal, ledger
