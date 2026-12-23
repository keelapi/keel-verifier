"""Call and money budgets, from the signed root grant down to the signed ledger.

Two claims, both new, both asked for by name, neither part of any older verdict:

``authority.budget_attenuation.v1``
    In one chain of signed grants, no grant gives its delegate more calls or more
    money than the grant above it. ``permit.authority_chain.v1`` compares money
    only and stays as released: keel-api began comparing calls on 2026-12-13, so
    an older, valid export can hold a chain that fails this check.

``budget.grant_ledger_link.v1``
    For each offline lease: its grant, every grant above it up to the root, and
    the slices of the signed ledger (``keel.budget_partition_event.v2``) are the
    same line of budgets, and the ledger's root budget is no larger than the root
    grant approved.

How the second claim joins the two. A ledger entry names no grant. It signs its
project, envelope, agent and parent slice. What is signed on both sides is used,
and matching amounts never make a link:

* leaf: the lease, signed by Keel, names the grant by digest and the slice by id;
* above it: each grant signs its parent's digest, each ledger entry signs its
  parent slice's id. Both are walked together, and at every step the entry's
  project, envelope and agent must be those of the grant.

Amounts are compared only after a step is joined.
"""

from __future__ import annotations

import uuid
from typing import Any, Iterable, Mapping

from .inspection import InvalidSignature, canonical, digest, signed_payload, timestamp
from .offline import (
    LEASE_V2,
    Finding,
    _MALFORMED,
    _custodied_key,
    _disproved,
    _insufficient,
    _int,
    _issuer_key,
    _signature_verifies,
    _text,
)

ATTENUATION_CLAIM = "authority.budget_attenuation.v1"
LINK_CLAIM = "budget.grant_ledger_link.v1"
CLAIMS = (ATTENUATION_CLAIM, LINK_CLAIM)
PARENT_GRANTS = "offline_parent_grants"
PARTITION_EVENT = "keel.budget_partition_event.v2"
# This claim reads only the fields that bind a lease to its grant and slice. Both versions sign them alike.
LEASE_TYPES = (LEASE_V2, "inspection.lease.v3")
ROOT_PRINCIPALS = ("user", "service_principal")
MAX_CHAIN = 64
MAX_SAFE_INTEGER = 2**53 - 1
PARTITION_FIELDS = frozenset({"budget_envelope_id", "parent_budget_envelope_id", "allocated_usd_micros",
                              "allocated_calls"})
LINK_EVIDENCE = ["body.offline_leases", f"body.{PARENT_GRANTS}", "body.budget_allocation_events",
                 "body.budget_partition_ledger_head", "trust_root", "authority_keys"]
# Said on every result, whatever the verdict.
LINK_LIMITS = {
    "grant_digest_in_ledger": "not_recorded",
    "root_agent_own_spending": "not_a_signed_partition_movement",
    "physical_effect": "not_checked",
    "journal_completeness": "not_checked",
    "task_executed_once": "not_checked",
}


# --- Budgets ------------------------------------------------------------------


def grant_budget(grant: Mapping[str, Any]) -> dict[str, Any] | None:
    """The budget a grant states, or None when it states none.

    ``calls`` is None when the grant sets no call limit (absent or null, as
    keel-api reads it). Money must be stated. An explicit 0 is a calls-only
    grant, so it needs a call limit. Anything else is a finding.
    """

    partition = grant.get("budget_partition")
    if partition is None:
        return None
    bad = "GRANT_BUDGET_MALFORMED"
    if not isinstance(partition, Mapping):
        raise _disproved(bad, "budget_partition is not an object")
    for name in ("budget_envelope_id", "parent_budget_envelope_id"):
        if not _text(partition.get(name)):
            raise _disproved(bad, f"{name} is missing or not a string")
    money, calls = partition.get("allocated_usd_micros"), partition.get("allocated_calls")
    if not (_int(money) and money <= MAX_SAFE_INTEGER):
        raise _disproved(bad, "allocated_usd_micros must be stated as a whole number, 0 or more; missing is not 0")
    if calls is not None and not (_int(calls, minimum=1) and calls <= MAX_SAFE_INTEGER):
        raise _disproved(bad, "allocated_calls must be a whole number, 1 or more, or not stated")
    if money == 0 and calls is None:
        raise _disproved(bad, "a grant with no money must state a call limit")
    if unknown := set(partition) - PARTITION_FIELDS:
        raise _insufficient("GRANT_BUDGET_FIELD_UNKNOWN",
                            f"budget_partition has fields this version does not know: {sorted(map(str, unknown))}")
    return {"usd_micros": money, "calls": calls, "envelope": partition["budget_envelope_id"],
            "parent_envelope": partition["parent_budget_envelope_id"]}


def check_attenuation(parent: Mapping[str, Any], child: Mapping[str, Any]) -> None:
    """The child grant gives no more calls and no more money than the parent grant."""

    above, below = grant_budget(parent), grant_budget(child)
    if above is None and below is None:
        return
    if above is None:
        raise _disproved("GRANT_BUDGET_WITHOUT_PARENT", "a grant carries a budget and the grant above it has none")
    if below is None:
        raise _disproved("GRANT_BUDGET_NOT_LIMITED",
                         "a grant states no budget and the grant above it is limited")
    if not _same_id(below["parent_envelope"], above["envelope"]):
        raise _disproved("GRANT_BUDGET_ENVELOPE_MISMATCH",
                         "a grant draws on an envelope other than the one the grant above it gives")
    if above["calls"] is not None and (below["calls"] is None or below["calls"] > above["calls"]):
        given = "no call limit" if below["calls"] is None else f"{below['calls']} calls"
        raise _disproved("GRANT_CALLS_EXCEED_PARENT", f"a grant gives {given} and the grant above it {above['calls']}")
    if below["usd_micros"] > above["usd_micros"]:
        raise _disproved("GRANT_MONEY_EXCEEDS_PARENT",
                         f"a grant gives {below['usd_micros']} usd_micros and the grant above it "
                         f"{above['usd_micros']}")


# --- Signed grants ------------------------------------------------------------


def _same_id(left: Any, right: Any) -> bool:
    """Equal identifiers. UUIDs compare by value, since a customer may sign another spelling of one."""

    if not (_text(left) and _text(right)):
        return False
    if left == right:
        return True
    try:
        return uuid.UUID(left) == uuid.UUID(right)
    except ValueError:
        return False


def _principal(grant: Mapping[str, Any], side: str) -> Mapping[str, Any]:
    principal = grant.get(side)
    if not (isinstance(principal, Mapping) and _text(principal.get("principal_id"))
            and _text(principal.get("principal_type"))):
        raise _disproved("GRANT_MALFORMED", f"a grant names no {side}")
    return principal


def verify_grant(edge: Mapping[str, Any], *, issuer_keys: list, authority_records: Mapping[str, Any]) -> str:
    """Check one ``{"payload", "signature"}`` grant against the key it names. Returns where that key came from.

    A key from ``authority_records`` (Keel's published verifier keys, supplied by
    the person verifying) must belong to the delegator. Otherwise the grant must
    name a pinned Keel key, directly or by keel-api's per-delegator id. No other
    key is ever tried.
    """

    from . import verifier as _v

    grant = edge["payload"]
    delegator = _principal(grant, "delegator")
    named = grant.get("signing_key")
    key_id = named.get("key_id") if isinstance(named, Mapping) else None
    if not _text(key_id):
        raise _insufficient("GRANT_SIGNER_UNVERIFIED", "a grant names no signing key")
    try:
        message, signed_at = canonical(grant), timestamp(grant["signed_at"])
    except _MALFORMED:
        raise _disproved("GRANT_MALFORMED", "a grant's signed_at is missing or malformed") from None
    record = authority_records.get(key_id)
    if record is not None:
        if record.get("signer_id") != delegator["principal_id"]:
            raise _disproved("GRANT_SIGNATURE_INVALID", "a grant's signing key belongs to someone other than its giver")
        if (_v._authority_signing_key_validity_code(grant, record) is not None
                or _v._authority_revocation_temporal_code(grant, record) is not None):
            raise _disproved("GRANT_SIGNATURE_INVALID", "a grant's signing key was not valid when it was signed")
        key, source = _v._authority_public_key(record), "authority_keys"
    else:
        key, source = _issuer_key(issuer_keys, key_id, signed_at), "keel_pinned_key"
        if key is None and named.get("custody_tier") == "keel_custodied":
            key = _custodied_key(issuer_keys, key_id, grant, signed_at)
    if key is None:
        raise _insufficient("GRANT_SIGNER_UNVERIFIED",
                            f"a grant names signer {key_id!r}, which is in neither the supplied authority keys nor "
                            "Keel's pinned keys")
    if not _signature_verifies(key.removeprefix("ed25519:"), edge.get("signature"), message):
        raise _disproved("GRANT_SIGNATURE_INVALID", "a grant's signature does not verify against the key it names")
    return source


def _check_step(parent: Mapping[str, Any], child: Mapping[str, Any]) -> None:
    """The child grant was given by the delegate of the parent grant, in the same project."""

    giver, holder = _principal(child, "delegator"), _principal(parent, "delegate")
    if (giver["principal_id"], giver["principal_type"]) != (holder["principal_id"], holder["principal_type"]):
        raise _disproved("GRANT_CHAIN_BROKEN", "a grant was not given by the holder of the grant above it")
    if not _same_id(child.get("project_id"), parent.get("project_id")):
        raise _disproved("GRANT_PROJECT_MISMATCH", "a grant and the grant above it are for different projects")


def _check_root(grant: Mapping[str, Any]) -> Mapping[str, Any]:
    giver = _principal(grant, "delegator")
    if giver["principal_type"] not in ROOT_PRINCIPALS:
        raise _disproved("GRANT_ROOT_INVALID", "the root grant was not given by a user or a service principal")
    return giver


def authority_records(authority_keys: Mapping[str, Any] | None) -> dict[str, Any]:
    from .verifier import _authority_key_records

    return _authority_key_records(trust_root=dict(authority_keys) if authority_keys else {"keys": []},
                                  key_manifest_source=None)


# --- authority.budget_attenuation.v1 ------------------------------------------


def adjudicate_budget_attenuation(edges: Any, edge_digests: Any, *, authority_keys: Mapping[str, Any] | None,
                                  issuer_keys: Iterable[Mapping[str, Any]] = (), subject_id: str | None = None):
    """Adjudicate the budgets of one root-to-leaf chain.

    ``edges`` are ``{"edge_digest", "payload", "signature"}``; ``edge_digests``
    is the chain's order, as in a signed ``authority_chain.v1`` payload.
    """

    from .verdicts import ClaimVerdict, VerdictSubject

    evidence = ["authority_edges", "authority_chain", "authority_keys"]
    try:
        verdict, code, message = _attenuation(edges, edge_digests, list(issuer_keys), authority_records(authority_keys))
    except Finding as finding:
        verdict, code, message = finding.verdict, finding.code, finding.message
    except _MALFORMED as exc:
        verdict, code, message = "disproved", "GRANT_MALFORMED", str(exc) or type(exc).__name__
    subject = VerdictSubject(type="authority_chain", id=subject_id, verdict=verdict, reason_code=code,
                             message=message, evidence=evidence)
    return ClaimVerdict(name=ATTENUATION_CLAIM, subjects=[subject], semantics=[], evidence=evidence,
                        reason_code=code, message=message)


def _attenuation(edges: Any, edge_digests: Any, issuer_keys: list, records: Mapping[str, Any]) -> tuple[str, str, str]:
    if not (isinstance(edges, list) and isinstance(edge_digests, list) and edge_digests):
        raise _insufficient("GRANT_CHAIN_MISSING", "not checked: no chain of signed grants was supplied")
    supply = _Supply(edges)
    chain = [supply.take(name) for name in edge_digests]
    for edge in chain:
        verify_grant(edge, issuer_keys=issuer_keys, authority_records=records)
    grants = [edge["payload"] for edge in chain]
    if grants[0].get("parent_edge_digest") is not None:
        raise _insufficient("GRANT_PARENTS_MISSING", "not checked: the chain does not start at a root grant")
    _check_root(grants[0])
    for above, below, above_digest in zip(grants, grants[1:], edge_digests):
        if below.get("parent_edge_digest") != above_digest:
            raise _disproved("GRANT_CHAIN_BROKEN", "a grant names another grant as its parent")
        _check_step(above, below)
    if all(grant_budget(grant) is None for grant in grants):
        return "unverifiable_scope", "GRANT_BUDGET_NOT_STATED", "no grant in the chain states a budget"
    for above, below in zip(grants, grants[1:]):
        check_attenuation(above, below)
    return "supported", "GRANT_BUDGETS_WITHIN_PARENTS", "every grant's calls and money are within the grant above it"


class _Supply:
    """Supplied grants, found by the digest of their signed bytes and never by a stated digest alone."""

    def __init__(self, edges: Any) -> None:
        self.by_digest: dict[str, Mapping[str, Any]] = {}
        self.stated: set[str] = set()
        for edge in edges if isinstance(edges, list) else []:
            if not (isinstance(edge, Mapping) and isinstance(edge.get("payload"), Mapping)):
                continue  # an entry keel-api could not reproduce; if it is needed it is reported missing
            if isinstance(edge.get("edge_digest"), str):
                self.stated.add(edge["edge_digest"])
            try:
                self.by_digest[digest(edge["payload"])] = edge
            except (*_MALFORMED, RecursionError):
                continue

    def take(self, name: Any) -> Mapping[str, Any]:
        if isinstance(name, str) and name in self.by_digest:
            return self.by_digest[name]
        if isinstance(name, str) and name in self.stated:
            raise _disproved("GRANT_DIGEST_MISMATCH", f"the grant supplied as {name} has other contents")
        raise _insufficient("GRANT_PARENTS_MISSING", f"not checked: the export does not carry grant {name}")


# --- budget.grant_ledger_link.v1 ----------------------------------------------


def verify_grant_ledger_link(document: Mapping[str, Any], *, issuer_keys: Iterable[Mapping[str, Any]],
                             key_manifest_source: str | None,
                             authority_keys: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Adjudicate ``budget.grant_ledger_link.v1`` for every offline lease in one export.

    ``issuer_keys`` and ``key_manifest_source`` are Keel's Permit signing keys, as
    for ``offline.verify_offline_export``. ``authority_keys`` is the document of
    ``GET /v1/authority/verifier-keys``, needed when a customer's own key signed a
    grant. Keys inside the export are never used.
    """

    from .verdicts import ClaimVerdict, VerdictSubject
    from .verifier import _adjudicate_budget_partition_ledger_v2

    body = document.get("body")
    body = body if isinstance(body, Mapping) and "offline_leases" in body else document
    keys = list(issuer_keys)
    entries = body.get("offline_leases")
    claims = _adjudicate_budget_partition_ledger_v2(body, key_manifest_source=key_manifest_source)
    ledger = claims[0].to_dict() if claims else {
        "verdict": "insufficient_evidence", "message": "signed allocation ledger head or event rows are missing"}
    supply = _Supply(body.get(PARENT_GRANTS))
    subjects, chains = [], []
    for entry in entries if isinstance(entries, list) else []:
        detail: dict[str, Any] = {"lease_id": None, "links": []}
        try:
            _link(entry, body, ledger, supply, keys, authority_keys, detail)
            verdict, code = "supported", "GRANT_LEDGER_LINKED"
            message = (f"the ledger's root budget of {detail['ledger_root']['calls']} calls is within the "
                       f"{detail['approved']['calls']} the root grant approved, and each slice down to the lease is "
                       "its grant's")
        except Finding as finding:
            verdict, code, message = finding.verdict, finding.code, finding.message
        except (*_MALFORMED, RecursionError) as exc:
            verdict, code, message = "disproved", "GRANT_LEDGER_LINK_MALFORMED", str(exc) or type(exc).__name__
        chains.append({**detail, "verdict": verdict})
        subjects.append(VerdictSubject(type="offline_lease", id=detail["lease_id"], verdict=verdict,
                                       reason_code=code, message=message, evidence=LINK_EVIDENCE))
    nothing = {} if subjects else {"verdict": "insufficient_evidence", "reason_code": "OFFLINE_LEASES_MISSING",
                                   "message": "not checked: the export carries no offline leases"}
    claim = ClaimVerdict(name=LINK_CLAIM, subjects=subjects, semantics=[], evidence=LINK_EVIDENCE,
                         epistemic_state=dict(LINK_LIMITS), **nothing)
    return {"claims": [claim.to_dict()], "ledger": ledger, "chains": chains}


def _signed_lease(entry: Any, keys: list) -> Mapping[str, Any]:
    """The lease payload once Keel's signature on it verifies. Its policy and times are offline.lease.v1's."""

    try:
        envelope = entry["bundle"]["lease"]
        payload = envelope["payload"]
        named, issued = payload["type"], payload["issued_at"]
    except (KeyError, TypeError):
        raise _disproved("LEASE_NOT_VERIFIED", "the lease entry is malformed") from None
    if named not in LEASE_TYPES:
        raise _insufficient("LEASE_VERSION_UNSUPPORTED", f"lease type {named!r} is not one this claim reads")
    key = _issuer_key(keys, payload.get("issuer_key_id"), issued) if _int(issued, minimum=1) else None
    if key is None:
        raise _disproved("LEASE_NOT_VERIFIED", "the lease names no pinned Keel key active when it was issued")
    try:
        return signed_payload(dict(envelope), key, named)
    except (InvalidSignature, *_MALFORMED):
        raise _disproved("LEASE_NOT_VERIFIED", "the lease's signature does not verify") from None


def _link(entry: Any, body: Mapping[str, Any], ledger: Mapping[str, Any], supply: _Supply, keys: list,
          authority_keys: Mapping[str, Any] | None, detail: dict[str, Any]) -> None:
    lease = _signed_lease(entry, keys)
    detail["lease_id"] = lease.get("id") if _text(lease.get("id")) else None
    if ledger["verdict"] != "supported":
        raise Finding("disproved" if ledger["verdict"] == "disproved" else "insufficient_evidence",
                      "LEDGER_NOT_SUPPORTED",
                      f"budget.partition_ledger.v2 is {ledger['verdict']}: {ledger.get('message')}")
    project = body["budget_partition_ledger_head"]["project_id"]
    if not _same_id(lease.get("project"), project):
        raise _disproved("LEDGER_PROJECT_MISMATCH", "the signed ledger is for another project than the lease")
    if authority_keys and "project_id" in authority_keys and not _same_id(authority_keys["project_id"], project):
        raise _insufficient("AUTHORITY_KEYS_PROJECT_MISMATCH", "the supplied authority keys are for another project")

    leaf = entry["bundle"].get("edge")
    if not (isinstance(leaf, Mapping) and isinstance(leaf.get("payload"), Mapping)):
        raise _disproved("GRANT_MALFORMED", "the lease carries no signed grant")
    if digest(leaf["payload"]) != lease.get("edge_digest"):
        raise _disproved("GRANT_DIGEST_MISMATCH", "the grant beside the lease is not the one the lease names")
    if not _same_id(_principal(leaf["payload"], "delegate")["principal_id"], lease.get("holder")):
        raise _disproved("GRANT_CHAIN_BROKEN", "the lease's holder is not the holder of its grant")

    # Up the grants. A missing or unverifiable grant ends the climb, and what verified below it is still
    # compared, so a contradiction is reported before a gap.
    grants, gap = _climb(leaf, project, supply, keys, authority_records(authority_keys), detail)
    for below, above in zip(grants, grants[1:]):
        check_attenuation(above, below)
    _descend_check(lease, grants, _entries(body["budget_allocation_events"]), detail)
    if gap is not None:
        raise gap


def _climb(leaf: Mapping[str, Any], project: str, supply: _Supply, keys: list, records: Mapping[str, Any],
           detail: dict[str, Any]) -> tuple[list[Mapping[str, Any]], Finding | None]:
    """The verified grants from the lease's up to the root, and why the climb stopped if it did."""

    grants: list[Mapping[str, Any]] = []
    edge = leaf
    try:
        while True:
            source = verify_grant(edge, issuer_keys=keys, authority_records=records)
            grant = edge["payload"]
            if not _same_id(grant.get("project_id"), project):
                raise _disproved("GRANT_PROJECT_MISMATCH", "a grant is for another project than the ledger")
            if grants:
                _check_step(grant, grants[-1])
            grants.append(grant)
            parent = grant.get("parent_edge_digest")
            if parent is None:
                giver = _check_root(grant)
                detail["root_approver"] = {"principal_type": giver["principal_type"],
                                           "principal_id": giver["principal_id"], "key_from": source,
                                           "stated_custody": grant["signing_key"].get("custody_tier")}
                return grants, None
            if len(grants) >= MAX_CHAIN:
                raise _disproved("GRANT_CHAIN_BROKEN", f"the chain is longer than {MAX_CHAIN} grants")
            edge = supply.take(parent)
    except Finding as finding:
        if finding.verdict == "disproved":
            raise
        return grants, finding


def _entries(events: list) -> dict[str, tuple[Mapping[str, Any], Mapping[str, Any]]]:
    """Each slice's opening entry (root or allocate) in the verified ledger, by slice id."""

    out = {}
    for row in events:
        part = row.get("conservation")
        if isinstance(part, Mapping) and part.get("version") == PARTITION_EVENT \
                and part["movement"]["kind"] in ("root", "allocate"):
            out[part["child_allocation_id"]] = (row, part)
    return out


def _descend_check(lease: Mapping[str, Any], grants: list[Mapping[str, Any]], entries: Mapping[str, Any],
                   detail: dict[str, Any]) -> None:
    """Walk the ledger's slices beside the verified grants, from the lease's slice up."""

    slice_id = lease["allocation"]["allocation_id"]
    for depth, grant in enumerate(grants):
        budget = grant_budget(grant)
        if budget is None:
            raise _insufficient("GRANT_BUDGET_NOT_STATED", "a grant above the lease states no budget to compare")
        if slice_id not in entries:
            raise _insufficient("LEDGER_ENTRY_MISSING", f"the signed ledger has no entry that opens slice {slice_id}")
        row, part = entries[slice_id]
        if not (_same_id(part.get("child_agent_id"), _principal(grant, "delegate")["principal_id"])
                and _same_id(row.get("envelope_id"), budget["envelope"])):
            raise _disproved("LEDGER_IDENTITY_MISMATCH",
                             f"ledger slice {slice_id} is for another agent or envelope than the grant at its place")
        if depth == 0 and part.get("parent_allocation_id") != lease["allocation"]["parent_allocation_id"]:
            raise _disproved("LEDGER_IDENTITY_MISMATCH", "the lease names another parent slice than the ledger")
        kind = part["movement"]["kind"]
        opened = {"usd_micros": part["movement"]["usd_micros"], "calls": part["movement"]["calls"]}
        detail["links"].append({
            "edge_digest": digest(grant), "agent_id": part["child_agent_id"], "envelope_id": row["envelope_id"],
            "grant": {"usd_micros": budget["usd_micros"], "calls": budget["calls"]}, "ledger": opened,
            "allocation_id": slice_id, "ledger_seq": row["seq"], "ledger_event_hash": row["event_hash"],
            "joined_by": ["project_id", "budget_envelope_id", "agent_id",
                          "lease_edge_digest_and_allocation_id" if depth == 0 else "parent_allocation_id"],
        })
        if grant.get("parent_edge_digest") is None:
            _check_root_budget(kind, slice_id, budget, opened, detail)
            return
        if kind != "allocate":
            raise _insufficient("LEDGER_CHAIN_SHORTER",
                                f"the ledger opens slice {slice_id} as a top budget, not as one carved under the "
                                "grant above it")
        if opened != {"usd_micros": budget["usd_micros"], "calls": budget["calls"]}:
            raise _disproved("LEDGER_AMOUNT_MISMATCH",
                             f"ledger slice {slice_id} opens with {opened['calls']} calls and {opened['usd_micros']} "
                             f"usd_micros; its grant gives {budget['calls']} and {budget['usd_micros']}")
        slice_id = part["parent_allocation_id"]


def _check_root_budget(kind: str, slice_id: str, budget: Mapping[str, Any], opened: Mapping[str, Any],
                       detail: dict[str, Any]) -> None:
    if kind != "root":
        raise _insufficient("LEDGER_ROOT_NOT_REACHED",
                            f"the root grant's slice {slice_id} is itself carved from a larger budget, and no grant "
                            "here covers that one")
    detail["approved"] = {"usd_micros": budget["usd_micros"], "calls": budget["calls"]}
    detail["ledger_root"] = {**opened, "allocation_id": slice_id}
    over = [name for name in ("calls", "usd_micros") if budget[name] is not None and opened[name] > budget[name]]
    if over:
        raise _disproved("LEDGER_ROOT_EXCEEDS_GRANT", "the ledger's root budget is larger than the root grant "
                         "approved: " + ", ".join(f"{opened[name]} {name} against {budget[name]}" for name in over))
    if budget["calls"] is None:
        raise _insufficient("ROOT_GRANT_CALLS_NOT_STATED",
                            f"the root grant approves no number of calls, so the ledger's {opened['calls']} cannot be "
                            "compared")
