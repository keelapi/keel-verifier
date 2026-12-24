"""authority.conservation.v1: a settled offline tree verifies, and each contradiction or gap does not.

Every altered case is signed again with the right keys where a dishonest signer could, so what refuses it is
the join and not a broken signature.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from types import SimpleNamespace

import pytest

import grant_budget_vectors as gb
import offline_fixtures as fx
import test_delegate_exact_v2 as delegate
import test_permit_exact_v2 as exact
from keel_verifier import inspection
from keel_verifier.canonical.permit_binding import compute_canonical_binding_hash
from keel_verifier.cli import main
from keel_verifier.grant_tools import tool_contract
from test_bundle_outer_signer_pinning import _keypair, _new_bundle, _sign

CHALLENGE = "0123456789abcdef0123456789abcdef"
PERMIT = "7a1d0c2e-0000-4000-8000-000000000f01"
COMMITMENT = {"method": "keel.salted_sha256_jcs.v1", "digest": "sha256:" + "a" * 64}
EXPORT_KEY = _keypair()
TOOLS = [{"connector": fx.CONNECTORS[name], "tool": name, "contract": tool_contract(
    destination=fx.DESTINATIONS[name], schema_sha256=inspection.digest(fx.TOOL_SCHEMAS[name]))}
    for name in sorted(fx.TOOL_SCHEMAS)]
SCOPE = {**fx.SCOPE, "constraints": {"tools": TOOLS}}
MONEY_AND_CALLS = [((1_000_000, 100), (50_000, 5)), ((0, 100), (0, 5))]


@pytest.fixture(autouse=True)
def _one_id_each(monkeypatch):
    monkeypatch.setattr(gb, "ONE_ID_EACH", True)


def _b64(name: str, message: str) -> str:
    return "ed25519:" + base64.b64encode(fx.private(name).sign(message.encode())).decode()


def _facts(grant: dict) -> dict:
    scope, budget = grant["scope"], grant["budget_partition"]
    return {
        "version": "keel.delegate_exact_facts.v2", "fact_profile_id": "keel.facts.delegate_exact.v2",
        "action": "agent.delegate", "parent_principal_id": grant["delegator"]["principal_id"],
        "intended_child_reference_commitment": COMMITMENT, "delegated_actions": sorted(scope["action_verbs"]),
        "delegated_resources": [], "delegated_endpoints": [], "maximum_depth": 0,
        "expires_at": grant["validity"]["not_after"], "not_before": grant["validity"]["not_before"],
        "has_budget_partition": True, "allocated_usd_micros": budget["allocated_usd_micros"],
        "budget_currency": "USD", "allocated_calls": budget["allocated_calls"], "has_tool_limits": True,
        "delegated_tools": copy.deepcopy(scope["constraints"]["tools"]), "request_digest": "sha256:" + "e" * 64,
    }


def _review(edge: dict, *, facts: dict | None = None, event: dict | None = None, linkage: dict | None = None,
            project: str = fx.PROJECT, reviewed: bool = True) -> dict:
    """The signed evidence bundle of the approved delegation that issued ``edge``."""

    facts = {**_facts(edge["payload"]), **(facts or {})}
    body = delegate._body({name: value for name, value in facts.items() if value is not None})
    claims, semantics = exact.ROOT / "claim_registry/v3.json", exact.ROOT / "semantics/permit/universal_verification_v2.json"
    body["contract_pins"]["claim_registry"] = exact._pin(claims, artifact_id="keel.verifier_claim_registry.v3")
    body["contract_pins"]["universal_semantics"] = exact._pin(
        semantics, artifact_id="keel.permit.universal_verification.v2")
    binding = body["semantic_binding"]
    binding.update(
        claim_registry_version="verifier-claims.v3", claim_registry_digest=exact._digest_bytes(claims.read_bytes()),
        universal_semantics_id="keel.permit.universal_verification.v2",
        universal_semantics_digest=exact._digest_bytes(semantics.read_bytes()))
    for holder in (body["permit_decision"], body["permit_receipt"]["action"]):
        holder["resource_attributes_json"]["permit_semantic_binding_v2"] = copy.deepcopy(binding)
    payload = json.loads((exact.Path(__file__).parent / "fixtures/production_bundles/ai-ptrm-a66f7f81.json")
                         .read_text())["body"]["permit_decision"]["canonical_payload"]
    old = body["permit_id"], body["project_id"]
    body = json.loads(json.dumps(body).replace(f'"{old[0]}"', f'"{PERMIT}"').replace(f'"{old[1]}"', f'"{project}"'))
    decision = body["permit_decision"]
    payload.update(decision["canonical_payload"])
    payload.update(decision="challenge" if reviewed else "allow", binding_key_id=fx.key_id("issuer"),
                   resource_attributes_canonical_hash=exact.canonical_resource_attributes_payload(
                       decision["resource_attributes_json"]))
    digest = compute_canonical_binding_hash(payload)
    decision.update(artifact_type="permit_decision_binding", artifact_version="permit.decision.v1",
                    canonical_payload=payload, binding_canonical_hash=digest, binding_issued_at=payload["issued_at"],
                    binding_signature=_b64("issuer", digest))
    body["declared_claims"] = ["permit.decision.v1", "permit.type.v1", "permit.exact_target.v1",
                               "permit.material_request.v1", "permit.delegate_child_linkage.v1"]
    body["decision_state"] = {"decision": "allow", "status": "attested" if reviewed else None}
    if reviewed:
        signed = {"event_type": "permit.challenge_approved", "permit_id": PERMIT, "project_id": project,
                  "decision_at": "2026-07-30T12:05:00Z", "actor_id": "reviewer", "actor_kind": "user",
                  "from_decision": "challenge", "from_status": "awaiting_attestation", "to_decision": "allow",
                  "to_status": "attested", **(event or {})}
        event_hash = hashlib.sha256(json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        body["decision_state"] = {"decision": signed["to_decision"], "status": signed["to_status"]}
        body["review_transition"] = {"status": "present", "canonical_hash": event_hash,
                                     "signed_event": {**signed, "signature": _b64("issuer", event_hash)}}
        body["declared_claims"].append("permit.review_transition.v1")
    unsigned = {
        "version": "keel.delegate_child_linkage.v1", "evidence_id": "delegate_linkage_1", "permit_id": PERMIT,
        "project_id": project, "semantic_id": "keel.action.agent_delegate.v1",
        "authorization_request_digest": facts["request_digest"], "intended_child_reference_commitment": COMMITMENT,
        "created_child_reference_commitment": COMMITMENT,
        "authority_grant": {"edge_id": "edge_1", "edge_digest": "sha256:" + edge["edge_digest"],
                            "delegate_child_reference_commitment": COMMITMENT, "issued_at": "2026-07-30T12:06:00Z"},
        "creation_evidence_event_id": "evt_1", "created_at": "2026-07-30T12:04:00Z", "acting_child": None,
        "asserted_at": "2026-07-30T12:20:00Z", "signature_profile": "keel.ed25519.sha256_rfc8785.v1",
        "issuer_key_id": fx.key_id("issuer"), "does_not_establish": ["correctness of delegated actions"],
    }
    unsigned["authority_grant"].update(linkage or {})
    linked = fx._digest(unsigned)
    body["scope_evidence"] = [{**unsigned, "canonical_hash": linked, "signature": _b64("issuer", linked)}]
    private, public, key_id = EXPORT_KEY
    return _sign(_new_bundle(body, artifact_type="permit_exact", artifact_id="review"), private, public, key_id)


def _tree(root=(0, 100), slice_=(0, 5), *, leaf: dict | None = None, top: dict | None = None,
          settled: bool = True, returned: bool = True, version: str = fx.LEASE_V3, rows=None, extra=None,
          content: str | None = None, before=None) -> SimpleNamespace:
    """A root of 100 calls, one reviewed slice of 5, two calls made and the rest returned."""

    above = gb.root_grant(gb.budget(*root), **{
        "scope": SCOPE, "creation_policy": {"may_delegate": True, "max_children": None, "remaining_depth": 1},
        **(top or {})})
    below = gb.leaf_grant(above, gb.budget(*slice_), **{"scope": SCOPE, **(leaf or {})})
    edge = {name: below[name] for name in ("payload", "signature")}
    bundle = fx.lease_v3(edge, version=version, cap_money=slice_[0], cap_calls=slice_[1])
    lease = bundle["lease"]["payload"]
    journal, ledger = fx.Journal(lease), fx.Ledger(root=root, slice_=slice_)
    if before:
        before(ledger)
    ledger.hold("reserve", lease["id"], 0, 5)
    ledger.settle(journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=fx.NOT_BEFORE + 10_000,
                                content=content))
    ledger.settle(journal.allow("ticket.create", {"title": "restock"}, at=fx.NOT_BEFORE + 30_000))
    if settled:
        journal.install_revocation(at=fx.NOT_BEFORE + 40_000)
    if settled and returned:
        ledger.hold("release", lease["id"], 0, 3)
        left = ledger.slice_left
        ledger._partition("release", fx.SLICE, fx.ROOT_ALLOCATION, fx.HOLDER, left,
                          (ledger.parent_left[0] + left[0], ledger.parent_left[1] + left[1]), (0, 0), key="returned")
    if extra:
        extra(ledger)
    document = fx.witnessed(fx.export([bundle], [journal], ledger, rows(ledger.rows) if rows else None))
    document["offline_parent_grants"] = [above]
    return SimpleNamespace(document=_answer(document, CHALLENGE), root=above, leaf=below, reviews=[_review(below)])


def _answer(document: dict, challenge: str) -> dict:
    head = {name: value for name, value in document["budget_partition_ledger_head"].items()
            if name not in ("canonical_hash", "signature")}
    head["freshness_challenge"] = challenge
    canonical = fx._digest(head)
    document["budget_partition_ledger_head"] = {**head, "canonical_hash": canonical,
                                                "signature": _b64("issuer", canonical)}
    return document


def _run(tree, tmp_path, capsys, *, reviews=None, root=None, project=fx.PROJECT, challenge=CHALLENGE,
         decisions=None, authority_keys=None, keys=None):
    """The stock command on files, as the person verifying runs it."""

    keys = (keys or fx.manifest()["keys"]) + [{
        "key_id": EXPORT_KEY[2], "algorithm": "ed25519", "public_key": "ed25519:" + EXPORT_KEY[1],
        "purpose": "export_signing", "status": "active", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None}]
    files = {"export": tree.document, "keys": {"keys": keys}, "authority": authority_keys or gb.authority_keys()}
    for name, value in files.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(value))
    command = ["conservation", str(tmp_path / "export.json"), "--key-manifest", str(tmp_path / "keys.json"),
               "--authority-keys", str(tmp_path / "authority.json"), "--expected-root", root or tree.root["edge_digest"],
               "--expected-project", project, "--expected-challenge", challenge]
    for number, review in enumerate(tree.reviews if reviews is None else reviews):
        (tmp_path / f"review-{number}.json").write_text(json.dumps(review))
        command += ["--review", str(tmp_path / f"review-{number}.json")]
    if decisions is not None:
        (tmp_path / "decisions.json").write_text(json.dumps(decisions))
        command += ["--decisions", str(tmp_path / "decisions.json")]
    exit_code = main(command)
    result = json.loads(capsys.readouterr().out)
    claim = result["claims"][0]
    return exit_code, claim["verdict"], claim["reason_code"], claim["message"], result["conservation"]


@pytest.mark.parametrize("root,slice_", MONEY_AND_CALLS)
def test_a_settled_tree_is_supported(root, slice_, tmp_path, capsys):
    exit_code, verdict, code, message, detail = _run(_tree(root, slice_), tmp_path, capsys)
    assert (exit_code, verdict, code) == (0, "supported", "AUTHORITY_CONSERVED"), message
    assert detail["charged"] == {"usd_micros": 0, "calls": 2}
    assert detail["left"] == {"usd_micros": root[0], "calls": 98}
    assert detail["reviews"][0]["reviewer"] == {"actor_kind": "user", "actor_id": "reviewer"}


OTHER = "7a1d0c2e-0000-4000-8000-00000000ffff"
WIDE = {**SCOPE, "action_verbs": ["mcp.tool.call", "payment.execute"]}
ONE_TOOL = {**SCOPE, "constraints": {"tools": TOOLS[:1]}}
# A v2 lease needs a grant with money.
V2 = {"version": fx.LEASE_V2, "root": (1_000_000, 100), "slice_": (50_000, 5)}
NO_MCP = {**SCOPE, "action_verbs": ["payment.execute"]}
DATA_LIMIT = {**SCOPE, "data_classes": ["public"]}


def _limited(table: str) -> dict:
    """The tools of SCOPE, where database.rows.read may read only ``table``."""

    return {**SCOPE, "constraints": {"tools": [
        {**tool, "limits": [{"argument": "table", "values": [table]}]} if tool["tool"] == "database.rows.read" else tool
        for tool in TOOLS]}}


@pytest.mark.parametrize("leaf", [None, {"scope": _limited("orders")}], ids=["tools", "tools and arguments"])
def test_a_v2_lease_is_supported_when_its_tools_and_calls_are_within_the_signed_grant(leaf, tmp_path, capsys):
    exit_code, verdict, code, message, detail = _run(
        _tree(**V2, leaf=leaf), tmp_path, capsys)
    assert (exit_code, verdict, code) == (0, "supported", "AUTHORITY_CONSERVED"), message
    assert detail["charged"]["calls"] == 2


def _tampered(tree):
    tree.document["budget_allocation_events"][4]["conservation"]["movement"]["calls"] = 0
    return tree


def _cases():
    no, gap, scope = "disproved", "insufficient_evidence", "unverifiable_scope"
    mismatch = "CONSERVATION_REVIEW_MISMATCH"

    def terms(**facts):
        def build():
            tree = _tree()
            tree.reviews = [_review(tree.leaf, facts=facts)]
            return tree, {}
        return build

    def review(**changes):
        def build():
            tree = _tree()
            tree.reviews = [_review(tree.leaf, **changes)]
            return tree, {}
        return build

    def no_parent():
        tree = _tree()
        tree.document["offline_parent_grants"] = []
        return tree, {}

    def reviews(change):
        def build():
            tree = _tree()
            tree.reviews = change(tree.reviews[0])
            return tree, {}
        return build

    def broken_pack():
        tree = _tree()
        tree.reviews[0]["body"]["authorization_facts"]["allocated_calls"] = 50
        return tree, {}

    def carve(ledger):
        ledger._partition("allocate", OTHER, fx.ROOT_ALLOCATION, fx.HELPER_AGENT, (0, 7),
                          (0, ledger.parent_left[1] + 3 - 7), (0, 7), key="another")

    def drop_charge(rows):
        """One charge left out, and every balance after it restated to match."""

        kept = [row for row in copy.deepcopy(rows) if row["transition"] != "partition_spend"]
        spent = [row for row in copy.deepcopy(rows) if row["transition"] == "partition_spend"]
        last = kept[-1]["conservation"]
        last["movement"]["calls"], last["parent_remainder"]["calls"] = 4, 99
        return kept[:4] + spent[:1] + kept[4:]

    return {
        "missing parent": (no_parent, gap, "CONSERVATION_GRANTS_NOT_LINKED"),
        "no review": (reviews(lambda review: []), gap, "CONSERVATION_REVIEW_MISSING"),
        "same review twice": (reviews(lambda review: [review, review]), no, "CONSERVATION_REVIEW_DUPLICATE"),
        "review of another grant": (review(linkage={"edge_digest": "sha256:" + "f" * 64}), gap,
                                    "CONSERVATION_REVIEW_MISSING"),
        "review for more calls": (terms(allocated_calls=6), no, mismatch),
        "review for more money": (terms(allocated_usd_micros=1), no, mismatch),
        "review without a call limit": (terms(allocated_usd_micros=1, allocated_calls=None), no, mismatch),
        "review of another giver": (terms(parent_principal_id=OTHER), no, mismatch),
        "review for fewer tools": (terms(delegated_tools=TOOLS[:1]), no, mismatch),
        "review of other actions": (terms(delegated_actions=["payment.execute"]), no, mismatch),
        "review for another end": (terms(expires_at="2027-01-01T00:00:00Z"), no, mismatch),
        "review in another project": (review(project=OTHER), no, "CONSERVATION_PROJECT_MISMATCH"),
        "rejected": (review(event={"event_type": "permit.challenge_rejected", "to_decision": "deny",
                                   "to_status": "evaluated"}), no, "CONSERVATION_NOT_AN_APPROVAL"),
        "never reviewed": (review(reviewed=False), gap, "CONSERVATION_REVIEW_NOT_VERIFIED"),
        "altered review": (broken_pack, None, "CONSERVATION_REVIEW_NOT_VERIFIED"),
        "wrong root": (lambda: (_tree(), {"root": "f" * 64}), no, "CONSERVATION_ROOT_MISMATCH"),
        "wrong project": (lambda: (_tree(), {"project": OTHER}), no, "CONSERVATION_PROJECT_MISMATCH"),
        "stale challenge": (lambda: (_tree(), {"challenge": "f" * 32}), None, "CONSERVATION_LEDGER_NOT_SUPPORTED"),
        "altered ledger": (lambda: (_tampered(_tree()), {}), no, "CONSERVATION_LEDGER_NOT_SUPPORTED"),
        "ledger without a charge": (lambda: (_tree(rows=drop_charge), {}), None, "CONSERVATION_OFFLINE_NOT_SUPPORTED"),
        "slice for another holder": (lambda: (_tree(leaf={"delegate": {
            "principal_id": OTHER, "principal_type": "agent"}}), {}), no, "CONSERVATION_OFFLINE_NOT_SUPPORTED"),
        "slice larger than its grant": (lambda: (_tree(leaf={"budget_partition": gb.budget(0, 4)}), {}), no, None),
        "grant wider than its parent": (lambda: (_tree(leaf={"scope": WIDE}), {}), no, "CONSERVATION_GRANT_WIDENED"),
        "tools wider than the parent": (lambda: (_tree(top={"scope": ONE_TOOL}), {}), no, "CONSERVATION_GRANT_WIDENED"),
        "parent may not delegate": (lambda: (_tree(top={"creation_policy": {
            "may_delegate": False, "max_children": 0, "remaining_depth": 0}}), {}), no, "CONSERVATION_GRANT_WIDENED"),
        "lease still open": (lambda: (_tree(settled=False), {}), gap, "CONSERVATION_OFFLINE_NOT_SUPPORTED"),
        "calls still held": (lambda: (_tree(returned=False), {}), gap, "CONSERVATION_OFFLINE_NOT_SUPPORTED"),
        "another slice": (lambda: (_tree(extra=carve), {}), gap, "CONSERVATION_SLICE_GRANT_MISSING"),
        "online permit on the slice": (lambda: (_tree(extra=lambda ledger: ledger.permit("reserve", "r1", 0)), {}),
                                       scope, "CONSERVATION_LEDGER_ROW_UNEXPLAINED"),
        "v2 lease for a tool its grant does not list": (
            lambda: (_tree(**V2, leaf={"scope": ONE_TOOL}), {}), no, "CONSERVATION_LEASE_OUTSIDE_GRANT"),
        "v2 lease under a grant for other actions": (lambda: (_tree(
            **V2, top={"scope": NO_MCP}, leaf={"scope": NO_MCP}), {}), no, "CONSERVATION_LEASE_OUTSIDE_GRANT"),
        "v2 call with an argument its grant does not allow": (
            lambda: (_tree(**V2, leaf={"scope": _limited("other")}), {}), no,
            "CONSERVATION_CALL_OUTSIDE_GRANT"),
        "v2 call that repeats a limited argument": (lambda: (_tree(
            **V2, leaf={"scope": _limited("orders")},
            content=base64.b64encode(b'{"table":"secrets","table":"orders","row_limit":10}').decode()), {}), gap, "CONSERVATION_CALL_AMBIGUOUS"),
        "v2 lease under a limit the site cannot apply": (lambda: (_tree(
            **V2, top={"scope": DATA_LIMIT}, leaf={"scope": DATA_LIMIT}), {}), scope,
            "CONSERVATION_LEASE_FORMAT"),
    }


CASES = _cases()


@pytest.mark.parametrize("name", CASES)
def test_a_gap_or_contradiction_is_never_supported(name, tmp_path, capsys):
    build, expected, reason = CASES[name]
    tree, options = build()
    exit_code, verdict, code, message, _ = _run(tree, tmp_path, capsys, **options)
    assert verdict != "supported" and exit_code == (1 if verdict == "disproved" else 2), message
    print(name, "|", verdict, "|", code, "|", message)
    assert expected in (None, verdict), (verdict, code, message)
    assert reason in (None, code), (verdict, code, message)


def test_keys_come_from_the_person_verifying(tmp_path, capsys):
    tree = _tree()
    tree.document["keys"] = fx.manifest("other")["keys"]
    pack = tree.reviews[0]
    private, public, key_id = _keypair()
    forged = _sign(copy.deepcopy(pack), private, public, key_id)
    assert _run(tree, tmp_path, capsys, reviews=[forged])[1] != "supported"
