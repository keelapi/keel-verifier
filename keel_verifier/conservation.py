"""``authority.conservation.v1``: one offline work tree, from the root approval to the settled ledger.

Asked for by name; no released claim changes. It joins evidence that other claims check one part at a time:

* the root grant is the one the person verifying expects, signed by its approver;
* every grant below it was reviewed: its Permit's signed facts state the grant's terms, a signed review
  transition approved it, and Keel's signed linkage names that grant by digest;
* no grant widens the scope, tools, time, calls or money of the grant above it;
* every lease is v3, so it is within its grant's tool scope, and its journal and charges verify;
* every row of the signed ledger belongs to one of those grants or leases, nothing is still held, and calls
  and money add up: what the root was given is what was charged plus what is left;
* the ledger's signed head answers the challenge the person verifying chose.

Missing evidence is ``insufficient_evidence``, a contradiction is ``disproved``, and work this claim has no
rules for (online calls, other lease formats, other roots) is ``unverifiable_scope``. None is ``supported``.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, NamedTuple

from .grant_budget import (
    LINK_CLAIM,
    PARENT_GRANTS,
    PARTITION_EVENT,
    _same_id,
    _Supply,
    grant_budget,
    verify_grant_ledger_link,
)
from .inspection import digest, timestamp
from .offline import (
    LEASE_V3,
    RESERVATION_PREFIX,
    SPEND_PREFIX,
    UNREPORTED_SUFFIX,
    Finding,
    _MALFORMED,
    _body,
    _disproved,
    _insufficient,
    _ledger_rows,
    verify_offline_export,
)

CLAIM = "authority.conservation.v1"
FACTS_V2 = "keel.delegate_exact_facts.v2"
DELEGATE = "keel.action.agent_delegate.v1"
LINKAGE = "keel.delegate_child_linkage.v1"
LINKAGE_CLAIM = "permit.delegate_child_linkage.v1"
ENVELOPE_CLAIM = "evidence_bundle.self_attesting.v1"
REVIEW_CLAIMS = (ENVELOPE_CLAIM, "permit.decision.v1", "permit.review_transition.v1", "permit.type.v1",
                 "permit.exact_target.v1", "permit.material_request.v1")
OFFLINE_CLAIMS = ("offline.lease.v1", "offline.journal.v1", "offline.accounting.v1")
EVIDENCE = ["body.offline_leases", "body.offline_decisions", f"body.{PARENT_GRANTS}", "body.budget_allocation_events",
            "body.budget_partition_ledger_head", "review_packs", "expected_root", "expected_project",
            "expected_challenge", "trust_root", "authority_keys"]
# Said on every result, whatever the verdict.
LIMITS = {
    # The Permit signs a digest of the whole request, and the facts show these terms of it. The rest of the
    # request (data classes, other constraints, the parent grant) is tied to the grant by Keel's signature.
    "request_terms_shown_by_review": "actions_resources_tools_depth_times_calls_money",
    "reviewer_identity": "as_signed_by_keel",
    "root_agent_own_spending": "not_a_signed_partition_movement",
    "physical_effect": "not_checked",
    "site_journal": "the_site_key_holders_own_record",
}


class Review(NamedTuple):
    """One review pack after ``verifier.verify_export_structured``: its claims, and the body they are about."""

    claims: Mapping[str, tuple[str, str | None]]  # name -> (verdict, reason code)
    body: Mapping[str, Any]


def read_review(path: str, key_manifest_source: str) -> Review:
    """Verify one signed Permit evidence bundle under the same keys as the export."""

    import argparse
    import json
    from pathlib import Path

    from .verifier import verify_export_structured

    report = verify_export_structured(argparse.Namespace(
        export_file=str(path), manifest=None, as_json=True, as_raw=False, expected_public_key=None,
        key_manifest=key_manifest_source, key_manifest_url=None, self_attested=False, allow_unsigned=False,
        walk_events=False, verify_closure=False, sidecar=None, checkpoint=None))
    claims = {}
    for claim in report.claims:
        first = claim.subjects[0] if claim.subjects else None
        claims[claim.name] = (claim.aggregate_verdict, claim.reason_code or (first.reason_code if first else None))
    bundle = json.loads(Path(path).read_bytes())
    body = bundle.get("body") if isinstance(bundle, dict) else None
    if not claims:
        claims[ENVELOPE_CLAIM] = ("insufficient_evidence", report.error)
    # The report as a whole is not used: it fails for a helper that acts only at a site and so has no Permit of
    # its own. Every claim relied on, the bundle's signature included, is required by name.
    return Review(claims, body if isinstance(body, dict) else {})


def _unsupported(code: str, message: str) -> Finding:
    return Finding("unverifiable_scope", code, message)


def _require(claims: Mapping[str, Any], name: str, code: str) -> None:
    claim = claims.get(name)
    verdict = claim["verdict"] if claim else "insufficient_evidence"
    if verdict != "supported":
        why = f": {claim['reason_code']}: {claim['message']}" if claim else ""
        raise Finding(verdict, code, f"{name} is {verdict}{why}")


def verify_conservation(document: Mapping[str, Any], *, reviews: Iterable[Review], expected_root: str,
                        expected_project: str, expected_challenge: str, issuer_keys: Iterable[Mapping[str, Any]],
                        key_manifest_source: str | None,
                        authority_keys: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Adjudicate ``authority.conservation.v1`` for one export and the review packs of its delegations.

    The three ``expected_`` values and the keys come from the person verifying, never from the export.
    """

    from .verdicts import ClaimVerdict, VerdictSubject

    expected_root = expected_root.removeprefix("sha256:")
    detail: dict[str, Any] = {"root": expected_root, "project_id": expected_project}
    try:
        _conserved(_body(document), list(reviews), expected_root, expected_project, expected_challenge,
                   list(issuer_keys), key_manifest_source, authority_keys, detail)
        verdict, code = "supported", "AUTHORITY_CONSERVED"
        given, charged, left = detail["given"], detail["charged"], detail["left"]
        message = (f"of {given['calls']} calls and {given['usd_micros']} usd_micros approved in the ledger's root, "
                   f"{charged['calls']} and {charged['usd_micros']} were charged and {left['calls']} and "
                   f"{left['usd_micros']} are left")
    except Finding as finding:
        verdict, code, message = finding.verdict, finding.code, finding.message
    except (*_MALFORMED, AttributeError, RecursionError) as exc:
        verdict, code, message = "disproved", "CONSERVATION_EVIDENCE_MALFORMED", str(exc) or type(exc).__name__
    subject = VerdictSubject(type="authority_root", id=expected_root, verdict=verdict, reason_code=code,
                             message=message, evidence=EVIDENCE)
    claim = ClaimVerdict(name=CLAIM, subjects=[subject], semantics=[], evidence=EVIDENCE, reason_code=code,
                         message=message, epistemic_state=dict(LIMITS))
    return {"claims": [claim.to_dict()], "conservation": detail}


def _conserved(body: Mapping[str, Any], reviews: list[Review], root: str, project: str, challenge: str, keys: list,
               source: str | None, authority_keys: Mapping[str, Any] | None, detail: dict[str, Any]) -> None:
    from .verifier import _adjudicate_budget_partition_ledger_v2

    ledger = _adjudicate_budget_partition_ledger_v2(body, key_manifest_source=source,
                                                    expected_freshness_challenge=challenge)[0].to_dict()
    if ledger["verdict"] != "supported":
        subject = (ledger.get("subjects") or [ledger])[0]
        raise Finding(ledger["verdict"], "CONSERVATION_LEDGER_NOT_SUPPORTED",
                      f"budget.partition_ledger.v2 is {ledger['verdict']}: {subject.get('reason_code')}: "
                      f"{subject.get('message')}")
    head = body["budget_partition_ledger_head"]
    if not _same_id(head["project_id"], project):
        raise _disproved("CONSERVATION_PROJECT_MISMATCH", "the signed ledger is for another project than expected")
    detail["head"] = {name: head[name] for name in ("last_seq", "head_hash", "signed_at")}

    for entry in body.get("offline_leases") or []:
        if (kind := entry["bundle"]["lease"]["payload"]["type"]) != LEASE_V3:
            raise _unsupported("CONSERVATION_LEASE_FORMAT", f"lease format {kind!r} does not show that its tools were "
                               "within its grant")
    offline = verify_offline_export(body, issuer_keys=keys, key_manifest_source=source)
    claims = {claim["name"]: claim for claim in offline["claims"]}
    for name in OFFLINE_CLAIMS:
        _require(claims, name, "CONSERVATION_OFFLINE_NOT_SUPPORTED")
    link = verify_grant_ledger_link(body, issuer_keys=keys, key_manifest_source=source, authority_keys=authority_keys)
    _require({claim["name"]: claim for claim in link["claims"]}, LINK_CLAIM, "CONSERVATION_GRANTS_NOT_LINKED")

    supply = _Supply([*(body.get(PARENT_GRANTS) or []), *(entry["bundle"]["edge"] for entry in body["offline_leases"])])
    slices: dict[str, str] = {}  # allocation -> the grant that opened it
    for chain in link["chains"]:
        names = [step["edge_digest"] for step in chain["links"]]
        if names[-1] != root:
            raise _disproved("CONSERVATION_ROOT_MISMATCH", "a lease leads up to another root grant than expected")
        for step in chain["links"]:
            if slices.setdefault(step["allocation_id"], step["edge_digest"]) != step["edge_digest"]:
                raise _disproved("CONSERVATION_SLICE_REUSED", "two grants draw on one ledger slice")
        grants = [supply.take(name)["payload"] for name in names]
        for below, above in zip(grants, grants[1:]):
            _within(below, above)
    if len(set(slices.values())) != len(slices):
        raise _disproved("CONSERVATION_GRANT_CARVED_TWICE", "one grant opened more than one ledger slice")

    issued = _issued(reviews, project, source)
    detail["reviews"] = []
    for name in dict.fromkeys(slices.values()):
        if name == root:
            continue
        if name not in issued:
            raise _insufficient("CONSERVATION_REVIEW_MISSING", f"not checked: no review pack is for grant {name}")
        review = issued.pop(name)
        _same_terms(review.body["authorization_facts"], supply.take(name)["payload"])
        event = review.body["review_transition"]["signed_event"]
        detail["reviews"].append({"edge_digest": name, "permit_id": review.body["permit_id"], "reviewer": {
            field: event.get(field) for field in ("actor_kind", "actor_id")}, "decided_at": event.get("decision_at")})
    if issued:
        raise _insufficient("CONSERVATION_REVIEW_UNUSED",
                            f"a review pack issued grant {next(iter(issued))}, which no exported lease leads to")
    _settled(body, offline, slices, detail)


# --- Reviews ------------------------------------------------------------------


def _issued(reviews: list[Review], project: str, source: str | None) -> dict[str, Review]:
    """Each review by the digest of the grant Keel says it issued under it."""

    from .verifier import _verify_permit_exact_v2_signed_artifact

    out: dict[str, Review] = {}
    for review in reviews:
        for name in REVIEW_CLAIMS:
            verdict, reason = review.claims.get(name, ("insufficient_evidence", "not in the review pack"))
            if verdict != "supported":
                raise Finding(verdict, "CONSERVATION_REVIEW_NOT_VERIFIED", f"{name} is {verdict}: {reason}")
        # A helper that acts only at a site has no Permit of its own, which is all this reason says.
        verdict, reason = review.claims.get(LINKAGE_CLAIM, ("insufficient_evidence", "not in the review pack"))
        if verdict != "supported" and reason != "DELEGATE_ACTING_CHILD_EVIDENCE_MISSING":
            raise Finding(verdict, "CONSERVATION_REVIEW_NOT_LINKED", f"{LINKAGE_CLAIM} is {verdict}: {reason}")
        body = review.body
        if not _same_id(body["project_id"], project):
            raise _disproved("CONSERVATION_PROJECT_MISMATCH", "a review pack is for another project than expected")
        state, event = body["decision_state"], body["review_transition"]["signed_event"]
        if body["semantic_binding"]["semantic_id"] != DELEGATE or state["decision"] != "allow" \
                or event["event_type"] != "permit.challenge_approved" or event["to_decision"] != "allow":
            raise _disproved("CONSERVATION_NOT_AN_APPROVAL", "a review pack does not approve a delegation")
        if body["authorization_facts"]["version"] != FACTS_V2:
            raise _insufficient("CONSERVATION_REVIEW_FACTS_INCOMPLETE",
                                "the review's facts do not state the calls and tools of the grant")
        linkage = [item for item in body["scope_evidence"] if item.get("version") == LINKAGE]
        if len(linkage) != 1:
            raise _insufficient("CONSERVATION_REVIEW_NOT_LINKED", "the review pack does not name one issued grant")
        signed, why = _verify_permit_exact_v2_signed_artifact(
            linkage[0], "delegate_child_linkage_signing", "asserted_at", key_manifest_source=source)
        if not signed:
            raise _disproved("CONSERVATION_REVIEW_NOT_LINKED", why or "the linkage signature does not verify")
        grant = linkage[0]["authority_grant"]["edge_digest"].removeprefix("sha256:")
        if grant in out:
            raise _disproved("CONSERVATION_REVIEW_DUPLICATE", "two review packs issued one grant")
        out[grant] = review
    return out


def _same_terms(facts: Mapping[str, Any], grant: Mapping[str, Any]) -> None:
    """The facts a person approved state the terms of the signed grant."""

    scope, budget = grant["scope"], grant_budget(grant)
    limits, validity = scope["constraints"], grant["validity"]
    terms = {
        "parent_principal_id": grant["delegator"]["principal_id"],
        "delegated_actions": sorted(set(scope["action_verbs"])),
        "delegated_resources": sorted(f"{name}:{value}" for name, value in scope["resources"].items()),
        "maximum_depth": grant["creation_policy"]["remaining_depth"],
        "has_tool_limits": "tools" in limits,
        "delegated_tools": limits.get("tools"),
        "maximum_uses": limits.get("max_uses"),
        "has_budget_partition": budget is not None,
        "allocated_usd_micros": budget["usd_micros"] if budget else None,
        "allocated_calls": budget["calls"] if budget else None,
    }
    for name, value in terms.items():
        shown = facts.get(name)
        # digest() tells true from 1 and 1 from 1.0, which == does not.
        if digest({"value": shown}) != digest({"value": value}):
            raise _disproved("CONSERVATION_REVIEW_MISMATCH", f"the grant's {name} is not what the review approved")
    if timestamp(facts["expires_at"]) != timestamp(validity["not_after"]) or (
            "not_before" in facts and timestamp(facts["not_before"]) != timestamp(validity["not_before"])):
        raise _disproved("CONSERVATION_REVIEW_MISMATCH", "the grant's times are not what the review approved")


def _within(below: Mapping[str, Any], above: Mapping[str, Any]) -> None:
    """The grant gives nothing the grant above it does not. Budgets are the link claim's."""

    from . import verifier as _v

    narrow, wide = below["scope"], above["scope"]
    policy, given = below["creation_policy"], above["creation_policy"]
    children, most = policy.get("max_children"), given.get("max_children")
    depth, deepest = policy["remaining_depth"], given["remaining_depth"]
    if type(depth) is not int or type(deepest) is not int:
        raise _disproved("CONSERVATION_GRANT_WIDENED", "a grant states no readable delegation depth")
    checks = {
        "action verbs": _v._authority_action_verb_subset(narrow.get("action_verbs"), wide.get("action_verbs")),
        "action classes": _v._authority_set_subset(narrow.get("action_classes"), wide.get("action_classes")),
        "resources": _v._authority_resource_subset(narrow.get("resources"), wide.get("resources")),
        "data classes": _v._authority_set_subset(narrow.get("data_classes"), wide.get("data_classes")),
        "constraints": _v._authority_constraints_subset(narrow.get("constraints"), wide.get("constraints")),
        "right to delegate": given["may_delegate"] is True and 0 <= depth < deepest,
        "number of helpers": children is None or most is None or children <= most,
        "times": timestamp(above["validity"]["not_before"]) <= timestamp(below["validity"]["not_before"])
        and timestamp(below["validity"]["not_after"]) <= timestamp(above["validity"]["not_after"]),
    }
    for name, holds in checks.items():
        if not holds:
            raise _disproved("CONSERVATION_GRANT_WIDENED", f"a grant's {name} go beyond the grant above it")


# --- Ledger -------------------------------------------------------------------


def _settled(body: Mapping[str, Any], offline: Mapping[str, Any], slices: Mapping[str, str],
             detail: dict[str, Any]) -> None:
    """Every row belongs to the grants and leases above, nothing is held, and the sums close."""

    events = body["budget_allocation_events"]
    leases = {entry["bundle"]["lease"]["payload"]["id"] for entry in body["offline_leases"]}
    given = None
    for row in events:
        part, key = row.get("conservation"), str(row.get("idempotency_key"))
        kind, seq = row.get("transition"), row.get("seq")
        if row.get("allocation_id") not in slices:
            raise _unsupported("CONSERVATION_LEDGER_ROW_UNEXPLAINED",
                               f"ledger row {seq} is for a slice that no exported lease's grants lead to")
        if isinstance(part, Mapping) and part.get("version") == PARTITION_EVENT:
            move = part["movement"]
            if move["kind"] == "root":
                given = {"usd_micros": move["usd_micros"], "calls": move["calls"]}
            explained = move["kind"] in ("root", "allocate", "release") or (
                move["kind"] == "spend" and key.startswith((SPEND_PREFIX, RESERVATION_PREFIX)))
        elif kind in ("reserve", "release"):
            held_by = str(row.get("reservation_id")).removeprefix(RESERVATION_PREFIX).removesuffix(UNREPORTED_SUFFIX)
            explained = held_by in leases
        else:
            explained = kind == "cap_allocate"
        if not explained:
            raise _unsupported("CONSERVATION_LEDGER_ROW_UNEXPLAINED",
                               f"ledger row {seq} ({kind}) is a movement this claim has no rule for")
    totals = offline["totals"]
    if any(totals["outstanding"].values()):
        raise _insufficient("CONSERVATION_NOT_SETTLED",
                            f"{totals['outstanding']['calls']} calls and {totals['outstanding']['usd_micros']} "
                            "usd_micros are still held by a lease")
    remainders = _ledger_rows([dict(row) for row in events])[2]
    if given is None:
        raise _insufficient("CONSERVATION_LEDGER_ROOT_MISSING", "the signed ledger opens no root budget")
    charged = {unit: totals["settled"][unit] + totals["charged_without_journal"][unit] for unit in given}
    left = {unit: sum(remainder[unit] for remainder in remainders.values()) for unit in given}
    detail.update(given=given, charged=charged, left=left, settled=totals["settled"],
                  charged_without_journal=totals["charged_without_journal"])
    for unit, amount in given.items():
        if amount != charged[unit] + left[unit]:
            raise _disproved("CONSERVATION_SUM_MISMATCH",
                             f"{amount} {unit} were given, {charged[unit]} charged and {left[unit]} are left")
