"""``authority.conservation.v1``: one work tree, from the root approval to the settled ledger.

Asked for by name; no released claim changes. It joins evidence that other claims check one part at a time:

* the root grant is the one the person verifying expects, signed by its approver;
* every grant below it was reviewed: its Permit's signed facts state the grant's terms, a signed review
  transition approved it, and Keel's signed linkage names that grant by digest;
* no grant widens the scope, tools, time, calls or money of the grant above it;
* every lease and every call it allowed is within its grant's tool scope, and its journal and charges verify
  (a v3 lease promises this; for a v2 lease it is checked here);
* a tree can be used through leases, online or both; one that no lease was issued from needs the decision records;
* with the project's signed decision records, every call charged online is one Keel allowed, under the grant of
  the slice it was charged to, and every call allowed there was charged (see ``online_calls``);
* a slice nobody used is joined to the one reviewed grant with its agent, envelope, parent and budget;
* every supplied copy of a grant says the same thing, whether this claim needed that copy or not;
* no slice opened more slices below it than its grant allows helpers. That the ledger shows every helper is claimed
  only when Keel signed that it does (``helper_count`` in the result);
* every row of the signed ledger belongs to one of those grants, leases or calls, nothing is still held, and calls
  and money add up: what the root was given is what was charged plus what is left;
* a row for a request Keel refused moves nothing. One kind is read: a request for more calls than the parent slice
  had left (see ``_refused``). The result counts them in ``refused_requests``;
* the ledger's signed head answers the challenge the person verifying chose.

Missing evidence (a slice whose grant is not exported or cannot be told apart from another among it) is
``insufficient_evidence``, a contradiction is ``disproved``, and work this claim has no rules for (other lease formats,
other roots, and online calls when no decision records are supplied) is ``unverifiable_scope``. None is ``supported``.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, NamedTuple

from . import strict_json
from .grant_budget import (
    LINK_CLAIM,
    PARENT_GRANTS,
    PARTITION_EVENT,
    _same_id,
    _Supply,
    authority_records as _authority_records,
    grant_budget,
    verify_grant,
    verify_grant_ledger_link,
)
from .grant_tools import read_tool_limits
from .inspection import digest
from .offline import (
    LEASE_V2,
    LEASE_VERSIONS,
    RESERVATION_PREFIX,
    SPEND_PREFIX,
    TOOLS_CONSTRAINT,
    UNREPORTED_SUFFIX,
    Finding,
    _MALFORMED,
    _check_grant_scope,
    _disproved,
    _insufficient,
    _ledger_rows,
    _outside_grant,
    repeats_an_argument,
    verify_offline_export,
)
from .online_calls import (
    Decisions,
    OnlineSlice,
    chain_of_slice,
    check_online,
    exact_time,
    online_rows,
    read_decisions,
    unused_slices,
)

CLAIM = "authority.conservation.v1"
# A request Keel refused, kept in the ledger as a row that moves nothing. Only this version and kind are read.
REFUSAL = "keel.budget_request_refusal.v1"
REFUSAL_TRANSITION = "request_refused"
REFUSAL_KIND = "child_allocation_parent_remaining"
REFUSAL_REASON = "agent_child_allocation_exceeds_parent_remaining"
# Keel's evaluator versions under which this kind of refusal is read. Version 2 changed how a policy rule treats
# a value Keel cannot read; the comparison of a request with what its parent slice has left is the same in both.
# A later version is not read until it is listed here.
REFUSAL_EVALUATORS = ("1", "2")
REFUSAL_FIELDS = {"version", "kind", "reason_code", "evaluator_version", "limit", "used", "requested",
                  "parent_edge_digest"}
FACTS_V2 = "keel.delegate_exact_facts.v2"
DELEGATE = "keel.action.agent_delegate.v1"
LINKAGE = "keel.delegate_child_linkage.v1"
LINKAGE_CLAIM = "permit.delegate_child_linkage.v1"
ENVELOPE_CLAIM = "evidence_bundle.self_attesting.v1"
REVIEW_CLAIMS = (ENVELOPE_CLAIM, "permit.decision.v1", "permit.review_transition.v1", "permit.type.v1",
                 "permit.exact_target.v1", "permit.material_request.v1")
OFFLINE_CLAIMS = ("offline.lease.v1", "offline.journal.v1", "offline.accounting.v1")
# keel-api's signed grant for each slice of the ledger, and every grant above it. Older exports do not have it.
SHARE_GRANTS = "budget_share_grants"
EVIDENCE = ["body.offline_leases", "body.offline_decisions", f"body.{PARENT_GRANTS}", f"body.{SHARE_GRANTS}", "body.budget_allocation_events",
            "body.budget_partition_ledger_head", "review_packs", "decision_records", "expected_root", "expected_project",
            "expected_challenge", "trust_root", "authority_keys"]
# Said on every result, whatever the verdict.
LIMITS = {
    # The Permit signs a digest of the whole request, and the facts show these terms of it. The rest of the
    # request (data classes, other constraints, the parent grant) is tied to the grant by Keel's signature.
    "request_terms_shown_by_review": "actions_resources_tools_depth_times_calls_money",
    "reviewer_identity": "as_signed_by_keel",
    "root_agent_own_spending": "not_a_signed_partition_movement",
    # The signed decision states the tool, its schema and a digest of the arguments. Keel judged the rest.
    "online_call_arguments_and_destination": "judged_by_keel_and_not_shown",
    "online_call_cost": "as_recorded_by_keel",
    # The ledger does not name a grant. A lease or a call does; for a slice nobody used these signed terms do.
    "unused_slice_grant": "joined_by_agent_envelope_parent_and_budget",
    # Replaced by "recorded_and_within_each_grant" when Keel signed that the ledger shows every helper.
    "helper_count": "not_recorded",
    "distinct_tasks": "not_checked",
    "physical_effect": "not_checked",
    "site_journal": "the_site_key_holders_own_record",
    # A refusal row is checked for form, for its grant and against the balances the ledger signs. Keel wrote it
    # after the refused request ended, so its place in the ledger is not the moment of the refusal.
    "refused_requests": "moved_nothing_and_recorded_by_keel_after_the_refusal",
}


def _body(document: Mapping[str, Any]) -> Mapping[str, Any]:
    """The part of the export with the ledger. A tree used only online has no offline sections to find it by."""

    body = document.get("body")
    if isinstance(body, Mapping) and ("offline_leases" in body or "budget_allocation_events" in body):
        return body
    return document


class Review(NamedTuple):
    """One review pack after ``verifier.verify_export_structured``: its claims, and the body they are about."""

    claims: Mapping[str, tuple[str, str | None]]  # name -> (verdict, reason code)
    body: Mapping[str, Any]


def read_review(path: str, key_manifest_source: str) -> Review:
    """Verify one signed Permit evidence bundle under the same keys as the export."""

    import argparse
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
    bundle = strict_json.loads(Path(path).read_bytes())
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
                        authority_keys: Mapping[str, Any] | None = None,
                        decisions: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Adjudicate ``authority.conservation.v1`` for one export and the review packs of its delegations.

    ``decisions`` is the project's signed decision-record pack, needed when part of the budget was used online.

    The three ``expected_`` values and the keys come from the person verifying, never from the export.
    """

    from .verdicts import ClaimVerdict, VerdictSubject

    expected_root = expected_root.removeprefix("sha256:")
    detail: dict[str, Any] = {"root": expected_root, "project_id": expected_project}
    try:
        _conserved(_body(document), list(reviews), expected_root, expected_project, expected_challenge,
                   list(issuer_keys), key_manifest_source, authority_keys, decisions, detail)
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
                         message=message,
                         epistemic_state={**LIMITS, "helper_count": detail.get("helper_count", LIMITS["helper_count"])})
    return {"claims": [claim.to_dict()], "conservation": detail}


def _conserved(body: Mapping[str, Any], reviews: list[Review], root: str, project: str, challenge: str, keys: list,
               source: str | None, authority_keys: Mapping[str, Any] | None,
               decisions: Mapping[str, Any] | None, detail: dict[str, Any]) -> None:
    from .verifier import _adjudicate_budget_partition_ledger_v2

    records = _authority_records(authority_keys)
    exported = list(_grants_of(body))
    _same_contents(exported, keys, records)  # first, so that a contradiction is never reported as a gap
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

    def recorded() -> tuple[Decisions, list[tuple[Any, Any]]]:
        signed = Decisions() if decisions is None else read_decisions(
            decisions, issuer_keys=keys, authority_keys=authority_keys, project=project)
        supplied = [*((edge, edge.get("edge_digest") if isinstance(edge, Mapping) else None) for edge in signed.grants),
                    *exported]
        _same_contents(supplied, keys, records)
        return signed, supplied

    # Only an absent or empty list says there was no lease. Anything else is held to the offline claims.
    if any(body.get(name, []) != [] for name in ("offline_leases", "offline_decisions")):
        try:
            totals, chains = _leased(body, keys, source, authority_keys)
        except Finding as found:
            if found.verdict != "disproved":  # a gap here must not hide a contradiction in the decision records
                try:
                    recorded()
                except Finding as other:
                    if other.code == "CONSERVATION_GRANT_CONTRADICTED":
                        raise
            raise
    elif decisions is None:
        raise _insufficient("CONSERVATION_DECISIONS_MISSING",
                            "not checked: the export has no lease, so the tree needs its signed decision records")
    else:
        totals = {name: {"calls": 0, "usd_micros": 0} for name in ("settled", "outstanding", "charged_without_journal")}
        chains = []
    signed, supplied = recorded()

    online, online_seqs = ({}, set()) if decisions is None else online_rows(body["budget_allocation_events"])
    supply = _Supply([edge for edge, _stated in supplied])
    slices: dict[str, str] = {}  # allocation -> the grant that opened it
    for chain in chains:
        _join(chain["links"], root, supply, slices)
    for name, used in online.items():
        if name not in slices:
            _join(chain_of_slice(name, used, signed.by_permit, body, supply, project, keys, authority_keys),
                  root, supply, slices)
    detail["unused"] = []
    for name, links in unused_slices(body, supply, slices, project, root, keys, authority_keys):
        _join(links, root, supply, slices)
        if slices[name] != root:
            detail["unused"].append({"allocation_id": name, "edge_digest": slices[name],
                                     "joined_by": LIMITS["unused_slice_grant"]})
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
                            f"a review pack issued grant {next(iter(issued))}, which is not joined to any slice of the ledger")
    detail["online"] = [] if decisions is None else check_online(
        online, signed, slices, root, supply, keys, exact_time(body["budget_partition_ledger_head"]["signed_at"]))
    _settled(body, totals, slices, online, online_seqs, detail)
    _helpers(body, ledger, slices, supply, detail)


def _grants_of(body: Mapping[str, Any]) -> Iterable[tuple[Any, Any]]:
    """Every grant the export carries, each with the digest it is supplied as. A lease signs its own grant's."""

    for name in (PARENT_GRANTS, SHARE_GRANTS):
        for edge in body.get(name) or []:
            yield edge, edge.get("edge_digest") if isinstance(edge, Mapping) else None
    for entry in body.get("offline_leases") or []:
        yield entry["bundle"]["edge"], entry["bundle"]["lease"]["payload"].get("edge_digest")


def _same_contents(supplied: Iterable[tuple[Any, Any]], keys: list, records: Mapping[str, Any]) -> None:
    """No supplied copy of a grant contradicts another copy, or the digest it is supplied as.

    An intact copy elsewhere does not excuse one that says something else, and the order of the copies never
    matters. An entry without contents is a gap that keel-api states, not a contradiction.
    """

    contents: dict[str, str] = {}  # the grant's own id -> digest
    signatures: dict[str, dict[str, Mapping[str, Any]]] = {}
    for edge, stated in supplied:
        if isinstance(edge, Mapping) and edge.get("payload") is None:
            continue
        if not (isinstance(edge, Mapping) and isinstance(edge["payload"], Mapping)):
            raise _disproved("CONSERVATION_GRANT_CONTRADICTED", "a supplied grant has no readable contents")
        payload = edge["payload"]
        actual = digest(payload)
        if stated is not None and str(stated).removeprefix("sha256:") != actual:
            raise _disproved("CONSERVATION_GRANT_CONTRADICTED",
                             f"a copy of grant {stated} has other contents than the grant of that digest")
        own_id = str(payload.get("edge_id")).lower()
        if payload.get("edge_id") is not None and contents.setdefault(own_id, actual) != actual:
            raise _disproved("CONSERVATION_GRANT_CONTRADICTED", f"two copies of grant {own_id} have different contents")
        signatures.setdefault(actual, {})[str(edge.get("signature"))] = edge
    for name, copies in signatures.items():
        for edge in copies.values() if len(copies) > 1 else ():
            try:
                verify_grant(edge, issuer_keys=keys, authority_records=records)
            except Finding as finding:
                if finding.verdict == "disproved":
                    raise _disproved("CONSERVATION_GRANT_CONTRADICTED",
                                     f"two copies of grant {name} are signed differently: {finding.message}") from None


def _leased(body: Mapping[str, Any], keys: list, source: str | None, authority_keys: Mapping[str, Any] | None
            ) -> tuple[Mapping[str, Any], list[Mapping[str, Any]]]:
    """The totals of the exported leases, and each one's line of grants and slices, once their claims hold."""

    for entry in body.get("offline_leases") or []:
        if (kind := entry["bundle"]["lease"]["payload"]["type"]) not in LEASE_VERSIONS:
            raise _unsupported("CONSERVATION_LEASE_FORMAT", f"this claim has no rules for lease format {kind!r}")
    offline = verify_offline_export(body, issuer_keys=keys, key_manifest_source=source)
    claims = {claim["name"]: claim for claim in offline["claims"]}
    for name in OFFLINE_CLAIMS:
        _require(claims, name, "CONSERVATION_OFFLINE_NOT_SUPPORTED")
    for entry in body["offline_leases"]:
        if entry["bundle"]["lease"]["payload"]["type"] == LEASE_V2:
            _v2_within_grant(entry["bundle"], body["offline_decisions"])
    link = verify_grant_ledger_link(body, issuer_keys=keys, key_manifest_source=source, authority_keys=authority_keys)
    _require({claim["name"]: claim for claim in link["claims"]}, LINK_CLAIM, "CONSERVATION_GRANTS_NOT_LINKED")
    return offline["totals"], link["chains"]


def _join(links: list[Mapping[str, Any]], root: str, supply: _Supply, slices: dict[str, str]) -> None:
    """Add one leaf-to-root line of grants and slices to ``slices``."""

    names = [step["edge_digest"] for step in links]
    if names[-1] != root:
        raise _disproved("CONSERVATION_ROOT_MISMATCH", "a slice leads up to another root grant than expected")
    for step in links:
        if slices.setdefault(step["allocation_id"], step["edge_digest"]) != step["edge_digest"]:
            raise _disproved("CONSERVATION_SLICE_REUSED", "two grants draw on one ledger slice")
    grants = [supply.take(name)["payload"] for name in names]
    for below, above in zip(grants, grants[1:]):
        _within(below, above)


# --- Leases -------------------------------------------------------------------


def _v2_within_grant(bundle: Mapping[str, Any], reports: Iterable[Mapping[str, Any]]) -> None:
    """A v2 lease and its allowed calls are within its signed grant.

    A v3 lease says so itself, and offline.lease.v1 and offline.journal.v1 hold it to that. A v2 lease does
    not, so the same rules are applied here to the grant it names, once those claims support both documents.
    """

    lease, scope = bundle["lease"]["payload"], bundle["edge"]["payload"]["scope"]
    try:
        _check_grant_scope(scope, lease)
    except Finding as finding:
        if finding.code == "OFFLINE_LEASE_GRANT_SCOPE_EXCEEDED":
            raise _disproved("CONSERVATION_LEASE_OUTSIDE_GRANT", finding.message) from None
        raise _unsupported("CONSERVATION_LEASE_FORMAT", f"a v2 lease cannot be compared with its grant: "
                           f"{finding.message}") from None
    if TOOLS_CONSTRAINT not in scope["constraints"]:
        return
    limits = read_tool_limits(scope["constraints"][TOOLS_CONSTRAINT])
    for envelope in reports:
        row = envelope["payload"]
        if row["lease_id"] != lease["id"] or row["decision"] != "allow":
            continue
        if repeats_an_argument(row["request"]):
            # keel-enforcer 0.1.0 judged one of the two values and passed both on.
            raise _insufficient("CONSERVATION_CALL_AMBIGUOUS", f"call {row['sequence']} of a v2 lease repeats an "
                                "argument, so what it asked for is not established")
        if _outside_grant(lease, row["request"], limits):
            raise _disproved("CONSERVATION_CALL_OUTSIDE_GRANT",
                             f"call {row['sequence']} of a v2 lease is outside the arguments its grant allows")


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
    if exact_time(facts["expires_at"]) != exact_time(validity["not_after"]) or (
            "not_before" in facts and exact_time(facts["not_before"]) != exact_time(validity["not_before"])):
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
        "times": exact_time(above["validity"]["not_before"]) <= exact_time(below["validity"]["not_before"])
        and exact_time(below["validity"]["not_after"]) <= exact_time(above["validity"]["not_after"]),
    }
    for name, holds in checks.items():
        if not holds:
            raise _disproved("CONSERVATION_GRANT_WIDENED", f"a grant's {name} go beyond the grant above it")


# --- Ledger -------------------------------------------------------------------


def _settled(body: Mapping[str, Any], totals: Mapping[str, Any], slices: Mapping[str, str],
             online: Mapping[str, OnlineSlice], online_seqs: set[int], detail: dict[str, Any]) -> None:
    """Every row belongs to the grants, leases and online calls above, nothing is held, and the sums close."""

    events = body["budget_allocation_events"]
    leases = {entry["bundle"]["lease"]["payload"]["id"] for entry in body.get("offline_leases") or []}
    tree_of = {row.get("allocation_id"): row["conservation"].get("root_allocation_id") for row in events
               if isinstance(row.get("conservation"), Mapping)}
    given = None
    held = _held(events)
    refused = 0
    for row in events:
        part, key = row.get("conservation"), str(row.get("idempotency_key"))
        kind, seq = row.get("transition"), row.get("seq")
        if row.get("allocation_id") not in slices:
            if tree_of.get(row.get("allocation_id")) not in slices:
                raise _unsupported("CONSERVATION_LEDGER_ROW_UNEXPLAINED",
                                   f"ledger row {seq} belongs to another root than the expected one")
            raise _insufficient("CONSERVATION_SLICE_GRANT_MISSING",
                                f"not checked: ledger row {seq} is for a slice that no exported grant, or more than "
                                "one, accounts for")
        if seq in online_seqs:
            continue
        if kind == REFUSAL_TRANSITION or (isinstance(part, Mapping) and part.get("version") == REFUSAL):
            _refused(row, slices[row["allocation_id"]], held.get(row["allocation_id"], []))
            refused += 1
            continue
        if isinstance(part, Mapping) and part.get("version") == PARTITION_EVENT:
            move = part["movement"]
            if move["kind"] == "root":
                given = {"usd_micros": move["usd_micros"], "calls": move["calls"]}
            explained = move["kind"] in ("root", "allocate", "release") or (
                move["kind"] == "spend" and leases and key.startswith((SPEND_PREFIX, RESERVATION_PREFIX)))
        elif kind in ("reserve", "release"):
            held_by = str(row.get("reservation_id")).removeprefix(RESERVATION_PREFIX).removesuffix(UNREPORTED_SUFFIX)
            explained = held_by in leases
        else:
            explained = kind == "cap_allocate"
        if not explained:
            raise _unsupported("CONSERVATION_LEDGER_ROW_UNEXPLAINED",
                               f"ledger row {seq} ({kind}) is a movement this claim has no rule for")
    if any(totals["outstanding"].values()):
        raise _insufficient("CONSERVATION_NOT_SETTLED",
                            f"{totals['outstanding']['calls']} calls and {totals['outstanding']['usd_micros']} "
                            "usd_micros are still held by a lease")
    remainders = _ledger_rows([dict(row) for row in events])[2]
    if given is None:
        raise _insufficient("CONSERVATION_LEDGER_ROOT_MISSING", "the signed ledger opens no root budget")
    called = {"calls": sum(used.calls for used in online.values()),
              "usd_micros": sum(used.usd_micros for used in online.values())}
    charged = {unit: totals["settled"][unit] + totals["charged_without_journal"][unit] + called[unit]
               for unit in given}
    left = {unit: sum(remainder[unit] for remainder in remainders.values()) for unit in given}
    detail.update(given=given, charged=charged, left=left, settled=totals["settled"],
                  charged_without_journal=totals["charged_without_journal"], charged_online=called,
                  refused_requests=refused)
    for unit, amount in given.items():
        if amount != charged[unit] + left[unit]:
            raise _disproved("CONSERVATION_SUM_MISMATCH",
                             f"{amount} {unit} were given, {charged[unit]} charged and {left[unit]} are left")


def _whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _held(events: Iterable[Mapping[str, Any]]) -> dict[str, list[tuple[int, int, int]]]:
    """Every balance the signed ledger states for each slice: (row, calls, usd_micros), in ledger order."""

    held: dict[str, list[tuple[int, int, int]]] = {}
    for row in sorted(events, key=lambda row: row["seq"]):
        part = row.get("conservation")
        if not isinstance(part, Mapping) or part.get("version") != PARTITION_EVENT:
            continue
        for name, left in ((part.get("child_allocation_id"), part.get("child_remainder")),
                           (part.get("parent_allocation_id"), part.get("parent_remainder"))):
            if name is not None and isinstance(left, Mapping):
                held.setdefault(name, []).append((row["seq"], left["calls"], left["usd_micros"]))
    return held


def _refused(row: Mapping[str, Any], grant: str, held: list[tuple[int, int, int]]) -> None:
    """One refused request for a slice below ``row``'s slice. It may be counted as a row that moves nothing.

    Read: a request for calls, and no money, that asked for more calls than its parent slice had left. The row
    must carry no amount, Permit or hold, name the grant that opened its slice, and state as the limit a balance
    the signed ledger shows for that slice in an earlier row. Keel writes the row after the refused request has
    ended, and other work can be signed in between, so the limit need not be the balance in the row just before.

    Anything else (another version, kind or reason, money, a missing limit, a limit the ledger never shows) is
    work this claim has no rule for. It is never counted, and never read as a contradiction.
    """

    seq, part = row.get("seq"), row.get("conservation")

    def no_rule(why: str) -> Finding:
        return _unsupported("CONSERVATION_REFUSAL_UNEXPLAINED",
                            f"ledger row {seq} is a refused request this claim has no rule for: {why}")

    if not isinstance(part, Mapping) or part.get("version") != REFUSAL or row.get("transition") != REFUSAL_TRANSITION:
        raise no_rule("it is not a request_refused row in format keel.budget_request_refusal.v1")
    if set(part) != REFUSAL_FIELDS:
        raise no_rule("its fields are not those of the format")
    if (part["kind"], part["reason_code"]) != (REFUSAL_KIND, REFUSAL_REASON) \
            or not isinstance(part["evaluator_version"], str) or part["evaluator_version"] not in REFUSAL_EVALUATORS:
        raise no_rule(f"kind {part['kind']!r}, reason {part['reason_code']!r} or evaluator "
                      f"{part['evaluator_version']!r} is not read")
    if any(row.get(field) is not None for field in ("permit_id", "reservation_id", "is_active")) \
            or row.get("amount") != 0 or isinstance(row.get("amount"), bool) \
            or (row.get("metric"), row.get("unit")) != ("refused_usd_micros", "usd_micros"):
        raise no_rule("it carries an amount, a Permit, a hold or an active flag")
    limit, asked = part["limit"], part["requested"]
    if part["used"] is not None or not all(
            isinstance(pair, Mapping) and set(pair) == {"calls", "usd_micros"} and all(map(_whole, pair.values()))
            for pair in (limit, asked)):
        raise no_rule("its limit and request are not stated in whole calls and usd_micros")
    if asked["usd_micros"] != 0:
        raise no_rule("it asked for money")
    if asked["calls"] <= limit["calls"]:
        raise no_rule("it did not ask for more calls than the limit it states")
    if part["parent_edge_digest"] != grant:
        raise no_rule("it does not name the grant that opened its slice")
    if not _whole(seq) or not any(at < seq and (calls, money) == (limit["calls"], limit["usd_micros"])
                                   for at, calls, money in held):
        raise no_rule("the limit it states is not a balance the ledger shows for its slice in an earlier row")


def _helpers(body: Mapping[str, Any], ledger: Mapping[str, Any], slices: Mapping[str, str], supply: _Supply,
             detail: dict[str, Any]) -> None:
    """The slices opened below each slice against the number of helpers its grant allows.

    A helper with no budget of its own opens no slice, so the ledger alone can show that a limit was passed and not
    that it was kept. Only when Keel signed that the ledger shows every helper is the limit established, and then the
    limits the ledger states are the grants'.
    """

    recorded = (ledger.get("epistemic_state") or {}).get("helper_count") == "recorded"
    opened: dict[str, int] = dict.fromkeys(slices, 0)
    stated: dict[str, Any] = {}
    for row in body["budget_allocation_events"]:
        part = row.get("conservation")
        if not isinstance(part, Mapping) or part.get("version") != PARTITION_EVENT \
                or part["movement"]["kind"] not in ("root", "allocate"):
            continue
        stated[part["child_allocation_id"]] = part["child_remainder"].get("helpers")
        if part["movement"]["kind"] == "allocate":
            opened[part["parent_allocation_id"]] += 1
    rows = []
    for name, grant in slices.items():
        policy = supply.take(grant)["payload"]["creation_policy"]
        most = policy.get("max_children") if policy.get("may_delegate") is True else 0
        if most is not None and (type(most) is not int or opened[name] > most):
            raise _disproved("CONSERVATION_HELPERS_EXCEED_GRANT",
                             f"slice {name} opened {opened[name]} slices and its grant allows {most} helpers")
        if recorded and stated.get(name) != policy.get("max_children"):
            raise _disproved("CONSERVATION_HELPERS_EXCEED_GRANT", f"the ledger gives slice {name} {stated.get(name)} "
                             f"helpers and its grant {policy.get('max_children')}")
        rows.append({"allocation_id": name, "allowed": most, "opened_in_ledger": opened[name]})
    detail["helper_count"] = "recorded_and_within_each_grant" if recorded else "not_recorded"
    detail["helpers"] = rows
