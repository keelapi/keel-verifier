"""authority.conservation.v1 with online calls: each charge is joined to Keel's signed decision by Permit id.

The ledger rows are those keel-api writes for an online call. As in ``test_conservation``, an altered case is
signed again wherever a dishonest signer could, so what refuses it is the join and not a broken signature.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import rfc8785

import grant_budget_vectors as gb
import offline_fixtures as fx
import test_conservation as tc
from keel_verifier import inspection, online_calls, verifier
from keel_verifier.canonical.permit_binding import compute_canonical_binding_hash
from keel_verifier.verifier import _authority_chain_payload_for_edges

ONLINE_SLICE = "7a1d0c2e-0000-4000-8000-0000000000d1"
UNUSED_SLICE = "7a1d0c2e-0000-4000-8000-0000000000d2"
OTHER = tc.OTHER
V9 = json.loads((Path(__file__).parent / "fixtures/decision_binding_v9.json").read_text())["decision"]
MONEY = [(1_000_000, 50_000, 700), (0, 0, 0)]  # root money, slice money, cost of one online call


@pytest.fixture(autouse=True)
def _one_id_each(monkeypatch):
    monkeypatch.setattr(gb, "ONE_ID_EACH", True)


def _permit(number: int) -> str:
    return f"7a1d0c2e-0000-4000-8000-00000000c{number:03d}"


def _decide(number: int, chain: list[dict], *, action: dict | None = None, attributes: dict | None = None,
            authority: dict | None = None, signer: str = "issuer", bounds: dict | None = None, **changes) -> dict:
    """Keel's signed decision on one online call under the last grant of ``chain``."""

    leaf, tool = chain[-1]["payload"], "database.rows.read"
    names = [edge["edge_digest"] for edge in chain]
    named = {**_authority_chain_payload_for_edges(chain), "policy_version": V9["canonical_payload"]["policy_version"],
             **(bounds or {})}
    signed = {"decision_authority_v1": {"chain": named, "grant_digest": names[-1], "leaf_scope": leaf["scope"],
                                        "revocation_state_at_evaluation": "live", **(authority or {})},
              "asset_summary": {"mcp": {"connector_identity": fx.CONNECTORS[tool], "tool_name": tool}},
              **(attributes or {})}
    payload = {
        **V9["canonical_payload"], "permit_id": _permit(number), "project_id": fx.PROJECT, "parent_permit_id": None,
        "decision": "allow", "action_name": "mcp.tool.call", "is_dry_run": False,
        "issued_at": fx.iso(fx.NOT_BEFORE + 1000 * number), "expires_at": fx.iso(fx.EXPIRES),
        "binding_key_id": fx.key_id("issuer"), "subject_id": leaf["delegate"]["principal_id"], "subject_type": "agent",
        "resource_attributes_canonical_hash": inspection.digest(signed),
        "authority_chain_digest": inspection.digest(named),
        "exact_action": {"tool": tool, "tool_version": "1", "target": "server-1", "arguments_commitment":
                         "sha256:" + "1" * 64, "schema_digest": "sha256:" + inspection.digest(fx.TOOL_SCHEMAS[tool]),
                         **(action or {})},
        **changes}
    canonical = compute_canonical_binding_hash(payload)
    signature = tc._b64(signer, canonical)
    return {"artifact_type": "permit_decision_binding", "artifact_version": "permit.decision.v1",
            "binding_version": payload["binding_version"], "canonical_payload": payload,
            "binding_canonical_hash": canonical, "binding_signature": signature,
            "binding_key_id": payload["binding_key_id"], "binding_issued_at": payload["issued_at"],
            "expected_decision": payload["decision"], "resource_attributes_json": signed}


LEDGER_SIGNED = fx.NOT_BEFORE + 172_800_000  # as offline_fixtures signs the ledger head
FROM, TO = fx.NOT_BEFORE - 7_200_000, LEDGER_SIGNED + 60_000


def _pack(decisions: list[dict], *, proof: list[dict] = (), signer: str = "issuer", project: str = fx.PROJECT,
          start: int = FROM, end: int = TO, made: int = TO, keys: list[dict] = ()) -> dict:
    """GET /v1/permits/decision-records for the whole window. ``proof`` is the chain a proof shows, if any."""

    entries = []
    for decision in decisions:
        payload = decision["canonical_payload"]
        entry = {"id": payload["permit_id"], "kind": "decision", "coverage": "signed", "decision": decision,
                 "fact_openings": {}, "opening_coverage": "withheld", "approval": None, "attempts": []}
        chain = (decision["resource_attributes_json"].get("decision_authority_v1") or {}).get("chain")
        if proof and chain and chain["edge_digests"][-1] == proof[-1]["edge_digest"]:
            entry["authority_proof"] = {"permit_id": payload["permit_id"], "authority_chain_proofs": [
                {"claim": "permit.authority_chain.v1", "authority_edges": list(proof),
                 "authority_chain": {"payload": chain, "authority_chain_digest": payload["authority_chain_digest"]},
                 "required_pack_inputs": {"requested_action": {
                     "kind": "mcp.tool.call", "permit_action_name": "mcp.tool.call",
                     "tool_name": payload["exact_action"]["tool"]}}},
                {"claim": "authority.edge_revocation.v1", "edge_revoke_events": []}]}
        entries.append(entry)
    record = {"kind": "keel.decision_record_pack.v1", "key_id": fx.key_id(signer), "project_id": project,
              "from": fx.iso(start), "to": fx.iso(end), "generated_at": fx.iso(made),
              "trust_roots": {"keys": list(keys)}, "related_decisions": {}, "records": entries}
    digest = "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()
    return {"record": record, "digest": digest, "signature": tc._b64(signer, digest)}


def _charge(ledger: fx.Ledger, number: int, cost: int, slice_: dict, *, permit_rows: bool = True,
            count: bool = True, spent: int | None = None, commit: bool = True, moved: int | None = None,
            held: int | None = None) -> None:
    """The rows keel-api writes for one online call: the call when it is allowed, the money when it is settled."""

    name, agent, left, permit = slice_["name"], slice_["agent"], slice_["left"], _permit(number)
    slice_["used"] = used = slice_.get("used", 0) + 1

    def spend(money: int, calls: int, key: str) -> None:
        left[0], left[1] = left[0] - money, left[1] - calls
        if name == fx.SLICE:
            ledger.slice_left = tuple(left)
        ledger._partition("spend", name, fx.ROOT_ALLOCATION, agent, (money, calls), ledger.parent_left, tuple(left),
                          key=key)

    def row(transition: str, metric: str, amount: int, key: str) -> None:
        ledger._row({"allocation_id": name, "permit_id": permit, "reservation_id": f"r{number}",
                     "transition": transition, "metric": metric, "amount": amount, "unit": "usd_micros",
                     "idempotency_key": f"r4-ledger:permit:{permit}:{key}"})

    if count:
        ledger._row({"allocation_id": name, "transition": "commit", "metric": "spent_calls", "amount": 1,
                     "unit": "calls", "idempotency_key": f"r4-ledger:spent-calls:{name}:{number}"})
    spend(0, 1, f"r4-ledger:partition-spend-calls:{name}:{used}")
    if cost and permit_rows:
        row("reserve", "reserved_usd_micros", cost if held is None else held, f"reserve:r{number}")
    if not (permit_rows and commit):
        return
    if cost:
        spend(cost if moved is None else moved, 0, f"r4-ledger:partition-spend-money:{name}:{cost * used}")
    for metric, amount in (("reserved_released_usd_micros", cost),
                           ("spent_added_usd_micros", cost if spent is None else spent)):
        row("commit", metric, amount, f"commit:r{number}:{cost}:{cost}:{metric}")


def _shared(money=MONEY[1], *, calls: int = 2, charge=None, leaf: dict | None = None) -> SimpleNamespace:
    """One slice of 10 calls used online first and then through a lease of 5."""

    root_money, slice_money, cost = money

    def online(ledger):
        slice_ = {"name": fx.SLICE, "agent": fx.HOLDER, "left": list(ledger.slice_left)}
        for number in range(1, calls + 1):
            _charge(ledger, number, cost, slice_, **((charge or {}).get(number) or {}))

    tree = tc._tree((root_money, 100), (slice_money, 10), before=online, leaf=leaf)
    tree.decisions = [_decide(number, [tree.root, tree.leaf]) for number in range(1, calls + 1)]
    return tree


def _separate(money=MONEY[1], *, online: dict | None = None, unused: bool = False, called: bool = True) -> SimpleNamespace:
    """A leased slice, and a second one of 4 calls that is only used online."""

    root_money, slice_money, cost = money
    made = {}

    def carve(ledger):
        holder, limits = fx.HELPER_AGENT, (slice_money, 4)
        for name in (ONLINE_SLICE, UNUSED_SLICE)[:1 + unused]:
            left = (ledger.parent_left[0] - limits[0], ledger.parent_left[1] - limits[1])
            ledger.parent_left = left
            ledger._partition("allocate", name, fx.ROOT_ALLOCATION, holder, limits, left, limits, key=f"open:{name}")
        slice_ = {"name": ONLINE_SLICE, "agent": holder, "left": list(limits)}
        for number in range(1, 3 if called else 1):
            _charge(ledger, number, cost, slice_)

    tree = tc._tree((root_money, 100), (slice_money, 5), before=carve)
    made = gb.edge((fx.ROOT_AGENT, "agent"), fx.HELPER_AGENT, gb.budget(slice_money, 4), tree.root,
                   **{"scope": tc.SCOPE, "creation_policy": {"may_delegate": False, "max_children": 0,
                                                             "remaining_depth": 0}, **(online or {})})
    tree.online = made
    tree.decisions = [_decide(number, [tree.root, made]) for number in range(1, 3 if called else 1)]
    tree.reviews = [*tree.reviews, tc._review(made)]
    tree.proof = [tree.root, made]
    return tree


def _online_only(money=MONEY[1], *, calls: int = 2, shares: int = 0, top: dict | None = None,
                 grants=None, body: bool = False) -> SimpleNamespace:
    """A tree no lease was issued from: a slice of 10 calls used online, and ``shares`` slices nobody used.

    As keel-api exports it: no offline sections, and every slice's grant in ``budget_share_grants``.
    """

    root_money, slice_money, cost = money
    root = gb.root_grant(gb.budget(root_money, 100), **{"scope": tc.SCOPE, "creation_policy": {
        "may_delegate": True, "max_children": None, "remaining_depth": 1}, **(top or {})})
    leaf = gb.leaf_grant(root, gb.budget(slice_money, 10), scope=tc.SCOPE)
    ledger = fx.Ledger(root=(root_money, 100), slice_=(slice_money, 10))
    others = []
    for name, agent in ((UNUSED_SLICE, fx.HELPER_AGENT), (ONLINE_SLICE, OTHER))[:shares]:
        left = ledger.parent_left = (ledger.parent_left[0] - slice_money, ledger.parent_left[1] - 4)
        ledger._partition("allocate", name, fx.ROOT_ALLOCATION, agent, (slice_money, 4), left, (slice_money, 4),
                          key=f"open:{name}")
        others.append(gb.edge((fx.ROOT_AGENT, "agent"), agent, gb.budget(slice_money, 4), root, scope=tc.SCOPE,
                              creation_policy={"may_delegate": False, "max_children": 0, "remaining_depth": 0}))
    slice_ = {"name": fx.SLICE, "agent": fx.HOLDER, "left": list(ledger.slice_left)}
    for number in range(1, calls + 1):
        _charge(ledger, number, cost, slice_)
    document = fx.export([], [], ledger)
    del document["offline_leases"], document["offline_decisions"]
    document["budget_share_grants"] = (grants or (lambda *all_: list(all_)))(root, leaf, *others)
    document = tc._answer(document, tc.CHALLENGE)
    return SimpleNamespace(document={"body": document} if body else document, root=root, leaf=leaf, others=others,
                           reviews=[tc._review(edge) for edge in (leaf, *others)],
                           decisions=[_decide(number, [root, leaf]) for number in range(1, calls + 1)])


def _authority_keys() -> dict:
    """GET /v1/authority/verifier-keys: the customer's key, and Keel's under the id it has for each giver."""

    keys = gb.authority_keys()
    keys["action_class_map"] = {"mcp.tool.call": ["tool_call"]}
    keys["keys"].append({**keys["keys"][0], "key_id": fx.custodied_id(principal_id=fx.ROOT_AGENT, principal_type="agent"),
                         "public_key_bytes": "ed25519:" + fx.public("issuer"), "signer_id": fx.ROOT_AGENT,
                         "custody_tier": "keel_custodied"})
    return keys


def _run(tree, tmp_path, capsys, *, pack="signed", **options):
    if pack == "signed":
        pack = _pack(tree.decisions, proof=getattr(tree, "proof", ()))
    return tc._run(tree, tmp_path, capsys, decisions=pack, authority_keys=_authority_keys(), **options)


@pytest.mark.parametrize("money", MONEY, ids=["money", "calls only"])
@pytest.mark.parametrize("build", [_shared, _separate], ids=["slice also leased", "slice only used online"])
def test_online_calls_with_their_signed_decisions_are_supported(build, money, tmp_path, capsys):
    exit_code, verdict, code, message, detail = _run(build(money), tmp_path, capsys)
    assert (exit_code, verdict, code) == (0, "supported", "AUTHORITY_CONSERVED"), message
    assert detail["charged_online"] == {"calls": 2, "usd_micros": 2 * money[2]}
    assert detail["charged"] == {"calls": 4, "usd_micros": 2 * money[2]}
    assert detail["left"] == {"calls": 96, "usd_micros": money[0] - 2 * money[2]}
    assert [row["permits"] for row in detail["online"]] == [[_permit(1), _permit(2)]]


@pytest.mark.parametrize("money", MONEY, ids=["money", "calls only"])
@pytest.mark.parametrize("options", [{}, {"shares": 2}, {"calls": 0}, {"calls": 0, "shares": 1}, {"body": True}],
                         ids=["used", "with unused shares", "never used", "two never used", "inside a body"])
def test_a_tree_without_any_lease_is_supported(options, money, tmp_path, capsys):
    tree = _online_only(money, **options)
    exit_code, verdict, code, message, detail = _run(tree, tmp_path, capsys)
    assert (exit_code, verdict, code) == (0, "supported", "AUTHORITY_CONSERVED"), message
    calls = options.get("calls", 2)
    assert detail["charged"] == detail["charged_online"] == {"calls": calls, "usd_micros": calls * money[2]}
    assert detail["left"] == {"calls": 100 - calls, "usd_micros": money[0] - calls * money[2]}
    assert len(detail["reviews"]) == 1 + options.get("shares", 0)
    unused = [edge["edge_digest"] for edge in ([] if calls else [tree.leaf]) + tree.others]
    assert [row["edge_digest"] for row in detail["unused"]] == unused


def test_an_unused_share_beside_a_lease_is_supported_when_its_grant_is_exported(tmp_path, capsys):
    tree = _separate(unused=True)
    grant = gb.edge((fx.ROOT_AGENT, "agent"), fx.HELPER_AGENT, gb.budget(0, 4), tree.root, scope=tc.SCOPE,
                    creation_policy={"may_delegate": False, "max_children": 0, "remaining_depth": 0}, edge_id="second")
    tree.document["budget_share_grants"] = [tree.root, tree.leaf, tree.online, grant]
    tree.reviews.append(tc._review(grant))
    exit_code, _, code, message, detail = _run(tree, tmp_path, capsys)
    assert (exit_code, code) == (0, "AUTHORITY_CONSERVED"), message
    assert detail["unused"] == [{"allocation_id": UNUSED_SLICE, "edge_digest": grant["edge_digest"],
                                 "joined_by": "joined_by_agent_envelope_parent_and_budget"}]
    assert detail["left"]["calls"] == 96


@pytest.mark.parametrize("spelling", ["2026-12-16T04:46:40Z", "2026-12-16T06:46:40+02:00", "2026-12-16T04:46:40.000Z"])
def test_a_root_grant_whose_times_are_spelled_another_way_is_supported(spelling, tmp_path, capsys):
    """The customer signs the root in its own spelling, and Keel's proof of the chain states the time in Keel's."""
    tree = _online_only(top={"validity": {"not_before": spelling, "not_after": "2026-12-17T13:46:40Z"}})
    keels = {"effective_not_before": "2026-12-16T04:46:40.000000Z", "effective_not_after": "2026-12-17T13:46:40.000000Z"}
    tree.decisions = [_decide(number, [tree.root, tree.leaf], bounds=keels) for number in (1, 2)]
    tree.proof = [tree.root, tree.leaf]
    exit_code, _, code, message, _ = _run(tree, tmp_path, capsys)
    assert (exit_code, code) == (0, "AUTHORITY_CONSERVED"), message


def test_a_call_allowed_after_the_ledger_was_signed_is_left_out(tmp_path, capsys):
    tree = _shared()
    tree.decisions.append(_decide(3, [tree.root, tree.leaf], issued_at=fx.iso(LEDGER_SIGNED + 1000)))
    exit_code, _, code, message, detail = _run(tree, tmp_path, capsys)
    assert (exit_code, code) == (0, "AUTHORITY_CONSERVED"), message
    assert detail["charged_online"]["calls"] == 2


def test_creating_a_helper_is_not_a_call(tmp_path, capsys):
    tree = _shared()
    tree.decisions.append(_decide(3, [tree.root], action_name="agent.create_child"))
    exit_code, _, code, message, _ = _run(tree, tmp_path, capsys)
    assert (exit_code, code) == (0, "AUTHORITY_CONSERVED"), message


def test_a_tree_without_online_calls_is_supported_with_its_decision_records(tmp_path, capsys):
    exit_code, verdict, code, message, detail = _run(_shared(calls=0), tmp_path, capsys)
    assert (exit_code, verdict, code) == (0, "supported", "AUTHORITY_CONSERVED"), message
    assert detail["online"] == []


def _cases():
    no, gap, scope = "disproved", "insufficient_evidence", "unverifiable_scope"

    def shared(change=None, options=None, **build):
        def make():
            tree = _shared(**build)
            if change:
                change(tree)
            return tree, options(tree) if options else {}
        return make

    def separate(change=None, options=None, **build):
        def make():
            tree = _separate(**build)
            if change:
                change(tree)
            return tree, options(tree) if options else {}
        return make

    def second(**changes):
        def change(tree):
            tree.decisions[1] = _decide(2, [tree.root, tree.leaf], **changes)
        return change

    def drop(tree):
        tree.decisions.pop()

    def extra(leaf=False, **changes):
        def change(tree):
            tree.decisions.append(_decide(3, [tree.root, tree.leaf] if leaf else [tree.root], **changes))
        return change

    def twice(tree):
        return {"pack": _pack([*tree.decisions, tree.decisions[0]])}

    def unsigned(tree):
        pack = _pack(tree.decisions)
        pack["record"]["records"].append({"id": _permit(9), "kind": "decision", "coverage": "unsigned_legacy",
                                          "decision": None})
        digest = "sha256:" + hashlib.sha256(rfc8785.dumps(pack["record"])).hexdigest()
        return {"pack": {**pack, "digest": digest, "signature": tc._b64("issuer", digest)}}

    def window(**changes):
        return lambda tree: {"pack": _pack(tree.decisions, **changes)}

    def other_key(tree):
        tree.decisions[1] = _decide(2, [tree.root, tree.leaf], binding_key_id=fx.key_id("holder"), signer="holder")
        return {"pack": _pack(tree.decisions, keys=fx.manifest("holder")["keys"])}

    def parent_missing(tree):
        """The online grant is shown, and the grant it says is above it is not."""
        middle = gb.edge((fx.ROOT_AGENT, "agent"), gb.MIDDLE_AGENT, gb.budget(0, 4), tree.root, scope=tc.SCOPE)
        grant = gb.edge((gb.MIDDLE_AGENT, "agent"), fx.HELPER_AGENT, gb.budget(0, 4), middle, scope=tc.SCOPE)
        tree.decisions = [_decide(number, [tree.root, middle, grant]) for number in (1, 2)]
        tree.document["offline_parent_grants"].append(grant)

    def more(tree):
        tree.decisions.append(_decide(3, [tree.root, tree.leaf]))

    def elsewhere(tree):
        tree.decisions[1] = _decide(2, [tree.root, _separate().online])

    def swapped(tree):
        """As many calls as charges, and one of them is not the Permit the ledger names."""
        tree.decisions[1] = _decide(3, [tree.root, tree.leaf])

    def altered(tree):
        pack = _pack(tree.decisions)
        pack["record"]["records"].pop()
        return {"pack": pack}

    def altered_decision(tree):
        tree.decisions[1]["canonical_payload"]["subject_id"] = OTHER
        return {"pack": _pack(tree.decisions)}

    def altered_attributes(tree):
        tree.decisions[1]["resource_attributes_json"]["asset_summary"]["mcp"]["tool_name"] = "x"
        return {"pack": _pack(tree.decisions)}

    def without(name):
        def change(tree):
            setattr(tree, name, getattr(tree, name)[:-1] if name == "reviews" else [])
        return change

    def without_decisions(tree):
        tree.decisions = []

    def wrong_proof(tree):
        tree.proof = [tree.root, {**tree.online, "signature": tree.leaf["signature"]}]

    def alone(change=None, options=None, **build):
        def make():
            tree = _online_only(**build)
            if change:
                change(tree)
            return tree, options(tree) if options else {}
        return make

    def lease_taken_out(*names):
        """A leased tree whose export no longer shows the lease."""
        def change(tree):
            for name in names:
                del tree.document[name]
            tree.document["budget_share_grants"] = [tree.root, tree.leaf]
        return change

    def section(name, value):
        return lambda tree: tree.document.__setitem__(name, value)

    def twin(root, leaf, unused):
        """Two grants say the same of one agent, so neither is known to be the slice's."""
        return [root, leaf, unused, gb.edge((fx.ROOT_AGENT, "agent"), fx.HELPER_AGENT, gb.budget(0, 4), root,
                                            scope=tc.SCOPE, edge_id="twin")]

    def replaced(**changes):
        def grants(root, leaf, unused):
            return [root, leaf, gb.edge((fx.ROOT_AGENT, "agent"), fx.HELPER_AGENT, **{
                "partition": gb.budget(0, 4), "parent": root, "scope": tc.SCOPE, "creation_policy": {
                    "may_delegate": False, "max_children": 0, "remaining_depth": 0}, **changes})]
        return grants

    def forged(root, leaf, unused):
        return [root, leaf, {**unused, "signature": leaf["signature"]}]

    def no_review(tree):
        tree.reviews.pop()

    unjoined = "CONSERVATION_REVIEW_UNUSED"
    unexplained, both = "CONSERVATION_LEDGER_ROW_UNEXPLAINED", ("offline_leases", "offline_decisions")
    outside, linked = "CONSERVATION_CALL_OUTSIDE_GRANT", "CONSERVATION_CALL_NOT_LINKED"
    chain = "CONSERVATION_CALL_ON_ANOTHER_GRANT"
    money = {"money": MONEY[0]}
    return {
        "no decision records": (shared(options=lambda tree: {"pack": None}), scope, "CONSERVATION_LEDGER_ROW_UNEXPLAINED"),
        "a call without its decision": (shared(drop), gap, "CONSERVATION_CALL_MISSING"),
        "as many decisions as charges, one of another Permit": (shared(swapped), gap, "CONSERVATION_CALL_MISSING"),
        "a call that was allowed and not charged": (shared(more), gap, "CONSERVATION_CALL_NOT_CHARGED"),
        "another action that was allowed and not charged": (shared(extra(leaf=True, action_name="payment.execute")), gap,
                                                            "CONSERVATION_CALL_NOT_CHARGED"),
        "a call by the root agent": (shared(extra()), scope, "CONSERVATION_LEDGER_ROW_UNEXPLAINED"),
        "a decision listed twice": (shared(options=twice), no, "CONSERVATION_DECISIONS_NOT_VERIFIED"),
        "a decision without a signature": (shared(options=unsigned), gap, "CONSERVATION_DECISIONS_NOT_VERIFIED"),
        "a decision under a key only the records list": (shared(options=other_key), gap,
                                                         "CONSERVATION_DECISIONS_NOT_VERIFIED"),
        "records that start after the grant": (shared(options=window(start=fx.NOT_BEFORE)), gap,
                                               "CONSERVATION_DECISIONS_WINDOW"),
        "records that end before the ledger": (shared(options=window(end=LEDGER_SIGNED - 1000)), gap,
                                               "CONSERVATION_DECISIONS_WINDOW"),
        "records made before the ledger": (shared(options=window(made=LEDGER_SIGNED - 1000)), gap,
                                           "CONSERVATION_DECISIONS_WINDOW"),
        "a call allowed under another grant": (shared(elsewhere), gap, linked),
        "a charge the ledger ties to no Permit": (shared(charge={2: {"permit_rows": False}}), gap, linked),
        "a charge the slice did not count": (shared(charge={2: {"count": False}}), no,
                                             "CONSERVATION_CALL_COUNT_MISMATCH"),
        "a denied call": (shared(second(decision="deny")), no, "CONSERVATION_CALL_NOT_ALLOWED"),
        "a dry run": (shared(second(is_dry_run=True)), no, "CONSERVATION_CALL_NOT_ALLOWED"),
        "another action": (shared(second(action_name="payment.execute")), scope, "CONSERVATION_CALL_FORMAT"),
        "another agent": (shared(second(subject_id=OTHER)), no, outside),
        "after the grant ended": (shared(second(issued_at="2027-07-01T00:00:00Z")), no, outside),
        "a tool the grant does not list": (shared(second(action={"tool": "database.drop"})), no, outside),
        "another version of the tool": (shared(second(action={"schema_digest": "sha256:" + "2" * 64})), no, outside),
        "another connector": (shared(second(attributes={"asset_summary": {"mcp": {"connector_identity": "x"}}})), no,
                              outside),
        "a revoked grant": (shared(second(authority={"revocation_state_at_evaluation": "revoked"})), no, outside),
        "judged against a wider scope": (shared(second(authority={"leaf_scope": tc.WIDE})), no, outside),
        "another chain digest": (shared(second(authority_chain_digest="3" * 64)), no, chain),
        "another leaf than its chain": (shared(second(authority={"grant_digest": "4" * 64})), no, chain),
        "no chain": (shared(second(attributes={"decision_authority_v1": None})), gap, linked),
        "altered records": (shared(options=altered), no, "CONSERVATION_DECISIONS_NOT_VERIFIED"),
        "altered decision, records signed again": (shared(options=altered_decision), no,
                                                   "CONSERVATION_DECISIONS_NOT_VERIFIED"),
        "altered attributes, records signed again": (shared(options=altered_attributes), no,
                                                     "CONSERVATION_DECISIONS_NOT_VERIFIED"),
        "records signed by an unknown key": (shared(options=lambda tree: {
            "pack": _pack(tree.decisions, signer="holder")}), gap, "CONSERVATION_DECISIONS_NOT_VERIFIED"),
        "records of another project": (shared(options=lambda tree: {"pack": _pack([], project=OTHER)}), no,
                                       "CONSERVATION_PROJECT_MISMATCH"),
        "money still held": (shared(charge={2: {"commit": False}}, **money), gap, "CONSERVATION_NOT_SETTLED"),
        "a call that cost more than was charged": (shared(charge={2: {"spent": 100}}, **money), no,
                                                   "CONSERVATION_COST_NOT_CHARGED"),
        "money charged that no call spent": (shared(charge={2: {"moved": 900}}, **money), no,
                                             "CONSERVATION_SUM_MISMATCH"),
        "more money given back than was held": (shared(charge={2: {"held": 600}}, **money), no,
                                                "CONSERVATION_SUM_MISMATCH"),
        "online slice whose calls have no decision": (separate(without_decisions), gap, linked),
        "online slice whose parent grant is not shown": (separate(parent_missing), gap,
                                                         "CONSERVATION_GRANTS_NOT_LINKED"),
        "online slice without a review": (separate(without("reviews")), gap, "CONSERVATION_REVIEW_MISSING"),
        "online slice whose grant is not shown": (separate(without("proof")), gap, "CONSERVATION_GRANTS_NOT_LINKED"),
        "online slice whose grant has another signature": (separate(wrong_proof), no, None),
        "online slice wider than its parent": (separate(online={"scope": tc.WIDE}), no, None),
        "online slice for another agent": (separate(online={"delegate": {
            "principal_id": OTHER, "principal_type": "agent"}}), no, "CONSERVATION_GRANTS_NOT_LINKED"),
        "online slice larger than its grant": (separate(online={"budget_partition": gb.budget(0, 3)}), no,
                                               "CONSERVATION_GRANTS_NOT_LINKED"),
        "a slice nobody used": (separate(unused=True), gap, "CONSERVATION_SLICE_GRANT_MISSING"),
        "no lease and no decision records": (alone(options=lambda tree: {"pack": None}), gap,
                                             "CONSERVATION_DECISIONS_MISSING"),
        "charges beside a lease, grants shown, no decision records": (
            separate(lambda tree: tree.document.__setitem__("budget_share_grants", [tree.root, tree.leaf, tree.online]),
                     options=lambda tree: {"pack": None}), scope, unexplained),
        "no lease, a call without its decision": (alone(drop), gap, "CONSERVATION_CALL_MISSING"),
        "no lease, a slice without a review": (alone(no_review), gap, "CONSERVATION_REVIEW_MISSING"),
        "no lease, records of another project": (alone(options=lambda tree: {"pack": _pack([], project=OTHER)}), no,
                                                 "CONSERVATION_PROJECT_MISMATCH"),
        "the lease and its journal taken out": (shared(lease_taken_out(*both)), scope, unexplained),
        "the lease taken out, its journal left": (shared(lease_taken_out("offline_leases")), gap,
                                                  "CONSERVATION_OFFLINE_NOT_SUPPORTED"),
        "a lease list that is null": (alone(section("offline_leases", None)), gap,
                                      "CONSERVATION_OFFLINE_NOT_SUPPORTED"),
        "a lease list that is not a list": (alone(section("offline_leases", {})), gap,
                                            "CONSERVATION_OFFLINE_NOT_SUPPORTED"),
        "unused share without a review": (alone(no_review, shares=1), gap, "CONSERVATION_REVIEW_MISSING"),
        "unused share, grant not exported": (alone(shares=1, grants=lambda root, leaf, _: [root, leaf]), gap, unjoined),
        "unused share, two grants fit": (alone(shares=1, grants=twin), gap, unjoined),
        "unused share, grant for more calls": (alone(shares=1, grants=replaced(partition=gb.budget(0, 5))), gap, unjoined),
        "unused share, grant for another agent": (alone(shares=1, grants=replaced(delegate={
            "principal_id": OTHER, "principal_type": "agent"})), gap, unjoined),
        "unused share, grant under another grant": (alone(shares=1, grants=replaced(parent_edge_digest="6" * 64)),
                                                    gap, unjoined),
        "unused share, unreadable budget": (alone(shares=1, grants=replaced(partition={"allocated_calls": 4})), gap, unjoined),
        "unused share, neither grant nor review": (alone(no_review, shares=1, grants=lambda root, leaf, _: [root, leaf]),
                                                   gap, "CONSERVATION_SLICE_GRANT_MISSING"),
        "unused share, another signature": (alone(shares=1, grants=forged), no, "CONSERVATION_GRANTS_NOT_LINKED"),
        "a share used online, shown as unused": (separate(without_decisions, unused=True), gap, linked),
    }


CASES = _cases()


@pytest.mark.parametrize("name", CASES)
def test_an_online_gap_or_contradiction_is_never_supported(name, tmp_path, capsys, monkeypatch):
    # "after the grant ended" is a call in 2027. Read it as a verifier would then;
    # until then a Permit from the future is not accepted as signed evidence.
    monkeypatch.setattr(verifier, "_SIGNING_TIME_SKEW", timedelta(days=3650))
    build, expected, reason = CASES[name]
    tree, options = build()
    exit_code, verdict, code, message, _ = _run(tree, tmp_path, capsys, **options)
    assert verdict != "supported" and exit_code == (1 if verdict == "disproved" else 2), message
    print(name, "|", verdict, "|", code, "|", message)
    assert expected == verdict, (verdict, code, message)
    assert reason in (None, code), (verdict, code, message)


@pytest.mark.parametrize("changes, scope, verdict, code", [
    ({}, None, None, None),
    ({"signer": "holder"}, None, "disproved", "CONSERVATION_DECISIONS_NOT_VERIFIED"),
    ({"resource_attributes_canonical_hash": "5" * 64}, None, "disproved", "CONSERVATION_DECISIONS_NOT_VERIFIED"),
    ({"action": {"schema_digest": None}}, None, "insufficient_evidence", "CONSERVATION_CALL_NOT_LINKED"),
    ({}, tc.NO_MCP, "disproved", "CONSERVATION_CALL_OUTSIDE_GRANT"),
], ids=["as signed", "signed by another key", "other attributes", "no schema", "grant for other actions"])
def test_one_call_is_checked_without_relying_on_the_pack(changes, scope, verdict, code):
    """The pack check refuses most of these first. These are the same rules, asked of one decision."""
    root = gb.root_grant(gb.budget(0, 100), scope=scope or tc.SCOPE)
    chain = [root, gb.leaf_grant(root, gb.budget(0, 10), scope=scope or tc.SCOPE)]
    decision = _decide(1, chain, **changes)
    ask = lambda: online_calls._check_call("1", decision, [edge["edge_digest"] for edge in chain],  # noqa: E731
                                           chain[-1]["payload"], fx.manifest()["keys"])
    if verdict is None:
        return ask()
    with pytest.raises(online_calls.Finding) as found:
        ask()
    assert (found.value.verdict, found.value.code) == (verdict, code), found.value.message
