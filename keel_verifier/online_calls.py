"""Online calls in ``authority.conservation.v1``: each charge joined to Keel's signed decision for the call.

The signed ledger says which slice a charge is on and which Permit it was for. The signed decision of that
Permit (in the pack of ``GET /v1/permits/decision-records``) names the grant it was allowed under, every grant
above it, the agent and the tool. The Permit's id is signed on both sides and is the only link used: a number
of charges that happens to equal a number of calls never makes one.

keel-api charges one call for each call it allows, in the transaction that stores the Permit. So on each slice
the calls charged, the Permits the ledger names and the calls allowed under the slice's grant are the same set.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, Mapping

from .grant_budget import (
    PARTITION_EVENT,
    _climb,
    _descend_check,
    _entries,
    _principal,
    _same_id,
    _Supply,
    authority_records,
    check_attenuation,
    grant_budget,
)
from .grant_tools import read_tool_limits
from .inspection import digest, timestamp
from .offline import TOOLS_CONSTRAINT, Finding, _disproved, _insufficient, _int, _issuer_key

CALLS_SPENT = "r4-ledger:partition-spend-calls:"
MONEY_SPENT = "r4-ledger:partition-spend-money:"
CALLS_COUNTED = "r4-ledger:spent-calls:"
PERMIT_ROW = "r4-ledger:permit:"
CALL = "mcp.tool.call"
# Keel allows an agent to create a helper, or asks for a review of a grant, without charging a call for it.
NOT_CHARGED = frozenset({"agent.create_child", "authority.grant"})


@dataclass(frozen=True)
class Decisions:
    """One verified pack: its decisions by Permit id, the grants its proofs carry and the time it covers."""

    by_permit: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    grants: tuple[Mapping[str, Any], ...] = ()
    start: datetime = datetime.min.replace(tzinfo=timezone.utc)
    end: datetime = datetime.min.replace(tzinfo=timezone.utc)


def exact_time(value: Any) -> datetime:
    """The instant a signed time states, to the microsecond, however it is spelled.

    The same reading as ``authority.chain``. ``timestamp`` drops what is below a millisecond, so it is used only
    where Keel's own field is in milliseconds: the times a pinned key was active.
    """

    from .verifier import _authority_instant

    instant = _authority_instant(value)
    if instant is None:
        timestamp(value)  # raises when it is not a time at all
        raise Finding("unverifiable_scope", "CONSERVATION_TIME_FORMAT",
                      f"this claim cannot read the time {value!r} exactly")
    return instant


@dataclass
class OnlineSlice:
    """What the signed ledger says was charged online on one slice."""

    calls: int = 0  # as signed movements of the slice's budget
    usd_micros: int = 0
    counted: int = 0  # as the slice's own counter, which keel-api moves first
    permits: dict[str, dict[str, int]] = field(default_factory=dict)  # Permit id -> money held and spent

    def held(self) -> int:
        return sum(permit["held"] for permit in self.permits.values())


def online_rows(events: Iterable[Mapping[str, Any]]) -> tuple[dict[str, OnlineSlice], set[int]]:
    """The online charges by slice, and the sequence numbers of the rows that make them up."""

    slices: dict[str, OnlineSlice] = {}
    explained: set[int] = set()
    for row in events:
        name, key, amount = row.get("allocation_id"), str(row.get("idempotency_key")), row.get("amount")
        kind, metric, permit, part = (row.get(field_) for field_ in ("transition", "metric", "permit_id",
                                                                      "conservation"))
        found = OnlineSlice() if name not in slices else slices[name]
        if isinstance(part, Mapping) and part.get("version") == PARTITION_EVENT:
            move = part["movement"]
            if move["kind"] != "spend" or part["child_allocation_id"] != name:
                continue
            if key.startswith(f"{CALLS_SPENT}{name}:") and move["usd_micros"] == 0:
                found.calls += move["calls"]
            elif key.startswith(f"{MONEY_SPENT}{name}:") and move["calls"] == 0:
                found.usd_micros += move["usd_micros"]
            else:
                continue
        elif type(amount) is not int:
            continue
        elif (kind, metric, row.get("unit")) == ("commit", "spent_calls", "calls") \
                and key.startswith(f"{CALLS_COUNTED}{name}:"):
            found.counted += amount
        elif permit is not None and key.startswith(f"{PERMIT_ROW}{permit}:") and row.get("unit") == "usd_micros":
            if not _permit_row(found.permits.setdefault(permit, {"held": 0, "spent": 0}), kind, metric, amount, key):
                continue
        else:
            continue
        slices[name] = found
        explained.add(row["seq"])
    return slices, explained


def _permit_row(permit: dict[str, int], kind: Any, metric: Any, amount: int, key: str) -> bool:
    if kind in ("reserve", "reserve_adjust"):
        permit["held"] += amount
    elif kind == "release":
        permit["held"] -= amount
    elif (kind, metric) == ("commit", "reserved_released_usd_micros"):
        permit["held"] -= amount
    elif (kind, metric) == ("commit", "spent_added_usd_micros"):
        cost = key.split(":")[-2]  # the signed key states the call's cost beside what the slice was charged
        if not (cost.isdecimal() and _int(amount)):
            return False
        if int(cost) != amount:
            raise _disproved("CONSERVATION_COST_NOT_CHARGED",
                             f"an online call cost {cost} usd_micros and its slice was charged {amount}")
        permit["spent"] += amount
    else:
        return False
    return True


# --- Signed decisions ---------------------------------------------------------


def read_decisions(pack: Mapping[str, Any], *, issuer_keys: list, authority_keys: Mapping[str, Any] | None,
                   project: str) -> Decisions:
    """Verify one pack under a pinned key. Raises when any signed item in it does not verify."""

    from .decision_records import verify_decision_record_pack

    code = "CONSERVATION_DECISIONS_NOT_VERIFIED"
    record = pack["record"]
    key = _issuer_key(issuer_keys, record["key_id"], timestamp(record["generated_at"]))
    if key is None:
        raise _insufficient(code, "the decision records name no pinned Keel key active when they were signed")
    result = verify_decision_record_pack(dict(pack), public_key="ed25519:" + key.removeprefix("ed25519:"),
                                         authority_keys=dict(authority_keys) if authority_keys else None)
    # ``ok`` is also false for records of a kind this verifier cannot read. None of those is used here.
    if result.artifact.get("integrity_verified") is not True:
        raise _disproved(code, result.error or "the decision records do not verify")
    if not _same_id(record["project_id"], project):
        raise _disproved("CONSERVATION_PROJECT_MISMATCH", "the decision records are for another project than expected")
    decisions, edges = {}, []
    for entry in record["records"]:
        if entry["kind"] != "decision":
            continue
        if entry.get("decision") is None:
            raise _insufficient(code, f"decision {entry['id']} has no signature, so what it allowed is not established")
        decisions[entry["id"]] = entry["decision"]
        for proof in (entry.get("authority_proof") or {}).get("authority_chain_proofs", []):
            edges.extend(proof.get("authority_edges") or [])
    return Decisions(decisions, tuple(edges), exact_time(record["from"]),
                     min(exact_time(record["to"]), exact_time(record["generated_at"])))


def _named_chain(decision: Mapping[str, Any]) -> list[str]:
    """Root to leaf, the grants the signed decision says it was made under. Empty when it names none."""

    authority = (decision.get("resource_attributes_json") or {}).get("decision_authority_v1") or {}
    return list((authority.get("chain") or {}).get("edge_digests") or [])


def _draws_budget(decision: Mapping[str, Any]) -> bool:
    payload = decision["canonical_payload"]
    return (payload["action_name"] not in NOT_CHARGED and payload["decision"] == "allow"
            and payload.get("is_dry_run") is not True)


def _check_call(name: str, decision: Mapping[str, Any], chain: list[str], grant: Mapping[str, Any],
                issuer_keys: list) -> None:
    """The decision allowed this grant's holder one call that the grant's signed terms permit."""

    from .verifier import _adjudicate_permit_decision_v1

    payload, attributes = decision["canonical_payload"], decision.get("resource_attributes_json") or {}
    no, call = "CONSERVATION_CALL_OUTSIDE_GRANT", f"online call {name}"
    issued = exact_time(payload["issued_at"])
    key = _issuer_key(issuer_keys, payload["binding_key_id"], timestamp(payload["issued_at"]))
    if key is None:
        raise _insufficient("CONSERVATION_DECISIONS_NOT_VERIFIED", f"{call} names no pinned Keel key")
    # The pack may list the keys of earlier decisions itself. Only the pinned one counts here. This also checks
    # that the attributes read below are the ones the decision signs.
    if _adjudicate_permit_decision_v1(export_document={"permit_decision": dict(decision)}, key_manifest_source=None,
                                      expected_public_key="ed25519:" + key.removeprefix("ed25519:")
                                      ).aggregate_verdict != "supported":
        raise _disproved("CONSERVATION_DECISIONS_NOT_VERIFIED", f"{call} is not signed by the pinned Keel key it names")
    if payload["decision"] != "allow" or payload.get("is_dry_run") is not False:
        raise _disproved("CONSERVATION_CALL_NOT_ALLOWED", f"{call} was charged, and Keel's decision did not allow it")
    if payload["action_name"] != CALL:
        raise Finding("unverifiable_scope", "CONSERVATION_CALL_FORMAT",
                      f"{call} is a {payload['action_name']}, which this claim has no rules for")
    authority = attributes.get("decision_authority_v1") or {}
    if not _named_chain(decision) or not payload.get("authority_chain_digest"):
        raise _insufficient("CONSERVATION_CALL_NOT_LINKED", f"{call} names no signed chain of grants")
    if (_named_chain(decision) != chain or authority.get("grant_digest") != chain[-1]
            or digest(authority["chain"]) != payload["authority_chain_digest"]):
        raise _disproved("CONSERVATION_CALL_ON_ANOTHER_GRANT",
                         f"{call} was allowed under other grants than those of the slice it was charged to")
    if authority.get("revocation_state_at_evaluation") != "live":
        raise _disproved(no, f"{call} was allowed under a grant that was not live")
    if not _same_id(payload.get("subject_id"), grant["delegate"]["principal_id"]):
        raise _disproved(no, f"{call} was made by another agent than the grant's holder")
    validity, scope = grant["validity"], grant["scope"]
    if not max(exact_time(validity["not_before"]), exact_time(grant["signed_at"])) <= issued <= exact_time(
            validity["not_after"]):
        raise _disproved(no, f"{call} was allowed outside the grant's times")
    if digest({"scope": authority.get("leaf_scope")}) != digest({"scope": scope}):
        raise _disproved(no, f"{call} was judged against another scope than the grant's")
    if CALL not in scope["action_verbs"]:
        raise _disproved(no, f"{call} is an action the grant does not allow")
    if TOOLS_CONSTRAINT in scope["constraints"]:
        _check_tool(call, payload, attributes, scope["constraints"][TOOLS_CONSTRAINT])


def _check_tool(call: str, payload: Mapping[str, Any], attributes: Mapping[str, Any], raw: Any) -> None:
    limits, action = read_tool_limits(raw), payload.get("exact_action") or {}
    if not action.get("tool") or not action.get("schema_digest"):
        raise _insufficient("CONSERVATION_CALL_NOT_LINKED", f"{call} does not state the tool it was for")
    connector = ((attributes.get("asset_summary") or {}).get("mcp") or {}).get("connector_identity")
    limit = (limits or {}).get((connector, action["tool"]))
    if limit is None:
        raise _disproved("CONSERVATION_CALL_OUTSIDE_GRANT", f"{call} is for a tool the grant does not list")
    if limit.contract is not None and "sha256:" + limit.contract["schema_sha256"] != action["schema_digest"]:
        raise _disproved("CONSERVATION_CALL_OUTSIDE_GRANT", f"{call} is for another version of the tool")


# --- The join -----------------------------------------------------------------


def chain_of_slice(name: str, online: OnlineSlice, decisions: Mapping[str, Mapping[str, Any]], body: Mapping[str, Any],
                   supply: _Supply, project: str, issuer_keys: list,
                   authority_keys: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """The grants and ledger slices from a slice that no lease uses up to the root, joined as for a lease.

    A lease names its grant and its slice. Here a Permit does: the ledger signs its slice, the decision its grant.
    """

    permit = next((permit for permit in sorted(online.permits) if permit in decisions), None)
    if permit is None or not _named_chain(decisions[permit]):
        raise _insufficient("CONSERVATION_CALL_NOT_LINKED",
                            f"not checked: no decision record links slice {name} to a grant")
    return _line(name, _named_chain(decisions[permit])[-1], "online", body, supply, project, issuer_keys, authority_keys)


def _line(name: str, grant: str, used: str, body: Mapping[str, Any], supply: _Supply, project: str, issuer_keys: list,
          authority_keys: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Walk ``grant`` and slice ``name`` up to the root together, with every signature and budget checked."""

    entries, detail = _entries(body["budget_allocation_events"]), {"links": []}
    try:
        grants, gap = _climb(supply.take(grant), project, supply, issuer_keys, authority_records(authority_keys), detail)
        for below, above in zip(grants, grants[1:]):
            check_attenuation(above, below)
        _descend_check({"allocation": {"allocation_id": name, "parent_allocation_id":
                                       entries[name][1].get("parent_allocation_id")}}, grants, entries, detail)
        if gap is not None:
            raise gap
    except Finding as finding:
        raise Finding(finding.verdict, "CONSERVATION_GRANTS_NOT_LINKED",
                      f"the grant of {used} slice {name}: {finding.code}: {finding.message}") from None
    return detail["links"]


def unused_slices(body: Mapping[str, Any], supply: _Supply, slices: Mapping[str, str], project: str, root: str,
                  issuer_keys: list, authority_keys: Mapping[str, Any] | None
                  ) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """Each slice that no lease and no call named, joined to its grant. The caller adds each to ``slices``.

    No signed document names both. The ledger signs the slice's agent, envelope, parent slice and budget, and the
    grant signs its own. A slice is joined only when exactly one supplied grant that opened no other slice agrees
    with all four. With none or several it is left out, and its rows stay unexplained. This explains only that the slice
    was opened: a charge on it is still refused, because no lease and no signed decision accounts for it.
    """

    # A parent slice opens before the ones carved from it. The ledger verifier accepts the rows in any order.
    openings = sorted(_entries(body["budget_allocation_events"]).items(), key=lambda entry: entry[1][0]["seq"])
    for name, (row, part) in openings:
        parent = part.get("parent_allocation_id")
        if name in slices or (parent is not None and parent not in slices):
            continue
        taken = set(slices.values())
        found = [grant for grant, edge in supply.by_digest.items() if grant not in taken
                 and (grant == root if parent is None else edge["payload"].get("parent_edge_digest") == slices[parent])
                 and _opens(edge["payload"], row, part)]
        if len(found) == 1:
            yield name, _line(name, found[0], "unused", body, supply, project, issuer_keys, authority_keys)


def _opens(grant: Mapping[str, Any], row: Mapping[str, Any], part: Mapping[str, Any]) -> bool:
    """The grant gives this entry's agent this entry's budget. The root's own budget may be smaller than its grant."""

    try:
        budget, holder = grant_budget(grant), _principal(grant, "delegate")["principal_id"]
    except Finding:  # not a grant that can be read, so not this slice's. Its signature is not checked yet.
        return False
    move = part["movement"]
    if budget is None or not (_same_id(holder, part.get("child_agent_id"))
                              and _same_id(budget["envelope"], row.get("envelope_id"))):
        return False
    return move["kind"] == "root" or (budget["usd_micros"], budget["calls"]) == (move["usd_micros"], move["calls"])


def check_online(online: Mapping[str, OnlineSlice], pack: Decisions, slices: Mapping[str, str], root: str,
                 supply: _Supply, issuer_keys: list, ledger_signed_at: datetime) -> list[dict[str, Any]]:
    """On every slice the calls charged, the Permits named and the calls allowed are the same.

    ``ledger_signed_at`` is when Keel signed the ledger. A call allowed later cannot be in it and is left out.
    """

    decisions = pack.by_permit
    first = min(exact_time(supply.take(grant)["payload"]["signed_at"]) for grant in slices.values())
    if pack.start > first or pack.end < ledger_signed_at:
        raise _insufficient("CONSERVATION_DECISIONS_WINDOW",
                            "the decision records do not cover the time from the first grant to the signed ledger")

    chains = {}
    for grant in slices.values():
        chain, above = [grant], supply.take(grant)["payload"].get("parent_edge_digest")
        while above is not None:
            chain.insert(0, above)
            above = supply.take(above)["payload"].get("parent_edge_digest")
        chains[grant] = chain
    allowed: dict[str, set[str]] = {grant: set() for grant in chains}
    charges = {permit for used in online.values() for permit in used.permits}
    for permit, decision in decisions.items():
        chain = _named_chain(decision)
        if not _draws_budget(decision) or not chain or chain[0] != root:
            continue
        if permit not in charges and exact_time(decision["canonical_payload"]["issued_at"]) > ledger_signed_at:
            continue
        if chain[-1] not in allowed:
            raise _insufficient("CONSERVATION_CALL_NOT_LINKED",
                                f"online call {permit} was allowed under a grant whose slice is not known")
        allowed[chain[-1]].add(permit)

    out = []
    for name, grant in slices.items():
        charged = online.get(name, OnlineSlice())
        if name not in online and not allowed[grant]:
            continue
        if grant == root:
            raise Finding("unverifiable_scope", "CONSERVATION_LEDGER_ROW_UNEXPLAINED",
                          "the root agent's own calls are not a signed movement of the root budget")
        if len(allowed[grant]) > charged.calls:
            # Not a contradiction by itself: a call can be allowed while Keel is signing the ledger.
            raise _insufficient("CONSERVATION_CALL_NOT_CHARGED",
                                f"{len(allowed[grant])} online calls were allowed on slice {name} and {charged.calls} "
                                "were charged")
        if charged.counted != charged.calls:
            raise _disproved("CONSERVATION_CALL_COUNT_MISMATCH",
                             f"slice {name} counted {charged.counted} online calls and was charged {charged.calls}")
        for permit in sorted(charged.permits):
            if permit not in decisions:
                raise _insufficient("CONSERVATION_CALL_MISSING",
                                    f"not checked: no decision record is for online call {permit}")
            _check_call(permit, decisions[permit], chains[grant], supply.take(grant)["payload"], issuer_keys)
        if len(charged.permits) != charged.calls or allowed[grant] != set(charged.permits):
            raise _insufficient("CONSERVATION_CALL_NOT_LINKED",
                                f"slice {name} was charged {charged.calls} online calls, the ledger names "
                                f"{len(charged.permits)} Permits and {len(allowed[grant])} calls were allowed")
        if any(permit["held"] < 0 for permit in charged.permits.values()) \
                or charged.usd_micros != sum(permit["spent"] for permit in charged.permits.values()):
            raise _disproved("CONSERVATION_SUM_MISMATCH", f"the money of slice {name}'s online calls does not add up")
        if charged.held():
            raise _insufficient("CONSERVATION_NOT_SETTLED",
                                f"{charged.held()} usd_micros are still held by an online call")
        out.append({"allocation_id": name, "edge_digest": grant, "calls": charged.calls,
                    "usd_micros": charged.usd_micros, "permits": sorted(charged.permits)})
    return out
