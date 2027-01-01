"""Offline verification of a signed Keel decision-record window."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import rfc8785

from keel_verifier import outcome_checks, outcome_rollups, outcome_windows, standing_approval
from keel_verifier.verifier import (
    PERMIT_BINDING_SIGNING_PURPOSE,
    VerifyResult,
    _adjudicate_permit_decision_v1,
    _binding_key_id_from_public_key,
    _canonical_json_bytes,
    _parse_iso_or_none,
    _select_pinned_trust_key,
    _verify_ed25519,
    _adjudicate_authority_edge_revocation_v1,
    _adjudicate_permit_authority_chain_v1,
    _authority_canonical_action_verb,
    verify_decision_handoff,
    verify_decision_refusal,
    verify_dispatch_attempt,
)


QUESTIONS = (
    "agent", "owner_and_initiator", "authority", "exact_action", "rule_and_version",
    "decision_and_reason", "approval", "decided_first", "outcome", "inputs_and_facts",
    "tamper_evidence", "agent_handoff", "offline",
)


# Record kinds this pack reader verifies. Any other kind is reported as unsupported and keeps the
# pack from verifying: a reader never shows coverage for evidence it did not check.
ONLINE_KINDS = ("decision", "refusal")
# A Permit row that records a site enforcer's offline decision. It carries no decision signature,
# so it is not an unsigned legacy decision; this pack format has no way to verify it.
OFFLINE_STATUSES = frozenset({"offline_observed"})
# keel-api writes each accepted offline site decision as its own record kind: coverage "signed" carries
# Keel's keel.offline_observation.v1 record; "unsigned_offline_import" is an imported row with no signature.
OBSERVATION_KIND = "offline_observation"
_OBSERVATION_MALFORMED = (ValueError, KeyError, TypeError, AttributeError, IndexError)


def _inspection_digest(value):
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()
REQUIRES_JOURNAL_EXPORT = ["continuity", "rate_history", "accounting"]


def _mode(entry):
    if entry.get("kind") == "refusal":
        return "online"
    if entry.get("kind") == OBSERVATION_KIND:
        return "offline"
    if entry.get("kind") == outcome_checks.ENTRY_KIND:
        return "later_check"
    if entry.get("kind") != "decision":
        return None
    state = entry.get("current_state")
    return "offline" if isinstance(state, dict) and state.get("status") in OFFLINE_STATUSES else "online"


def _counts(results):
    """Online and offline records counted apart, with every unsupported record by kind."""

    online = {"records": 0, "verified": 0, "unsigned_legacy": 0, "unavailable": 0, "invalid": 0}
    offline = {"records": 0, "observations_signed": 0, "unsupported": 0, "invalid": 0}
    later = {"records": 0, "intact": 0, "unsupported": 0, "invalid": 0, "answers": {}}
    unsupported = {"records": 0, "kinds": {}}
    for result in results:
        if result["mode"] == "online":
            online["records"] += 1
            coverage = result["coverage"]
            key = "verified" if coverage in {"signed", "verified"} else coverage
            online[key if key in online else "invalid"] += 1
        elif result["mode"] == "offline":
            offline["records"] += 1
            coverage = result["coverage"]
            offline["observations_signed" if coverage == "signed" else coverage
                    if coverage in {"unsupported", "invalid"} else "invalid"] += 1
        elif result["mode"] == "later_check":
            later["records"] += 1
            later[{"signed": "intact", "unsupported": "unsupported"}.get(result["coverage"], "invalid")] += 1
            if result["coverage"] == "signed":
                answer = result["outcome_check"]["answer_recorded"]
                later["answers"][answer] = later["answers"].get(answer, 0) + 1
        if result["coverage"] == "unsupported":
            unsupported["records"] += 1
            kind = (f"{result['kind']} ({result['source_coverage']})" if result["kind"] == OBSERVATION_KIND
                    else result["kind"] if result["mode"] != "offline" else "decision (offline_observed)")
            unsupported["kinds"][kind] = unsupported["kinds"].get(kind, 0) + 1
    return {"online": online, "offline": offline, "unsupported": unsupported,
            **({"outcome_checks": later} if later["records"] else {})}


def _revocation(entry):
    """What the pack says happened to the Permit after its signed decision.

    The decision signature is historical and stays valid after a revocation, so
    this never fails the pack. It is Keel's signed statement of the Permit's
    state when the pack was generated, and says nothing about a later time.
    """
    state = entry.get("current_state")
    if not isinstance(state, dict) or "revoked_at" not in state:
        return {"status": "not_recorded",
                "reason": "This pack does not state whether the Permit was revoked after its decision."}
    fields = ("revoked_at", "revocation_reason_code", "revocation_canonical_hash", "revocation_signature")
    if state.get("status") != "revoked" and all(state.get(field) is None for field in fields):
        return {"status": "not_revoked"}
    return {"status": "revoked", "revoked_at": state.get("revoked_at"),
            "reason_code": state.get("revocation_reason_code")}


def _window(record, artifact):
    """Check the signed window against the time the pack was generated; an error message or None.

    A pack records what had happened when it was generated. It cannot cover time
    after that, so a window that had not started is refused and one that runs
    past it is reported as covered only up to it.
    """
    start, end = _parse_iso_or_none(record["from"]), _parse_iso_or_none(record["to"])
    if not (start and end and start < end):
        return "The signed decision window is invalid."
    recorded = record.get("generated_at")
    generated = _parse_iso_or_none(recorded)
    if recorded is not None and generated is None:
        return "The signed decision pack has an invalid generation time."
    artifact["generated_at"] = recorded
    # Packs made before generated_at was recorded are held to the current time.
    limit = generated or datetime.now(timezone.utc)
    if start >= limit:
        return ("The signed decision window had not started when the pack was generated." if generated
                else "The signed decision window has not started.")
    if end > limit:
        artifact["covered_to"] = recorded
        artifact["window_note"] = (
            f"The window runs past the time the pack was generated. It covers decisions up to {recorded} only."
            if generated else "The window ends in the future and the pack does not say when it was generated.")
    else:
        artifact["covered_to"] = record["to"]
    return None


def _digest(record):
    return "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()


def _signed(envelope, key):
    if not isinstance(envelope, dict) or set(envelope) != {"record", "digest", "signature"}:
        return False
    record = envelope["record"]
    if not isinstance(record, dict) or not isinstance(key, str):
        return False
    try:
        digest = _digest(record)
        return (
            digest == envelope["digest"]
            and _binding_key_id_from_public_key(key) == record.get("key_id")
            and isinstance(envelope["signature"], str)
            and envelope["signature"].startswith("ed25519:")
            and _verify_ed25519(key, digest.encode("ascii"), envelope["signature"])
        )
    except (TypeError, ValueError):
        return False


def _answer(verified, reason=None, evidence=None):
    return {
        "verdict": "verified" if verified else "not_covered",
        **({"reason": reason} if reason is not None else {}),
        **({"evidence": evidence} if evidence is not None else {}),
    }


def _fact_coverage(entry, payload, attrs):
    if "evaluated_facts_v1" not in attrs:
        return _answer(False, "This decision has no signed evaluated-fact capture."), True
    facts = attrs["evaluated_facts_v1"]
    openings = entry["fact_openings"]
    missing = []
    expected_paths = set()
    issued_at = _parse_iso_or_none(payload["issued_at"])
    for index, fact in enumerate(facts):
        if not all(fact.get(field) for field in ("path", "source", "trust_class", "read_at")):
            return _answer(False, "A fact lacks a path, provenance, trust class, or read time.", facts), False
        read_at = _parse_iso_or_none(fact["read_at"])
        if not read_at or not issued_at or read_at > issued_at:
            return _answer(False, "A fact read time is outside the decision's signed timeline.", facts), False
        commitment = fact.get("commitment")
        if not commitment:
            continue
        path = f"/evaluated_facts_v1/{index}"
        expected_paths.add(path)
        opening = openings.get(path)
        if opening is None:
            missing.append(fact["path"])
            continue
        material = {
            "profile": commitment["method"],
            "tenant_id": payload["project_id"],
            "permit_id": payload["permit_id"],
            "approval_id": None,
            "field_path": path,
            "salt": opening["nonce"],
            "value": opening["value"],
        }
        if (
            commitment["method"] != "keel.salted_sha256_jcs.v2"
            or not re.fullmatch(r"[A-Za-z0-9_-]{32}", opening["nonce"])
            or _digest(material) != commitment["digest"]
        ):
            return _answer(False, f"The opening for {fact['path']} fails its signed commitment."), False
    if set(openings).difference(expected_paths):
        return _answer(False, "The pack includes an opening without a signed fact."), False
    if missing:
        return _answer(False, f"Value opening {entry['opening_coverage']} for: {', '.join(missing)}.", facts), True
    return _answer(True, evidence={"reads": facts, "openings": openings}), True


def _verified_approval_transition(approval, payload, key_for):
    signed = (approval or {}).get("signed_event")
    if not isinstance(signed, dict):
        return None
    material = {name: value for name, value in signed.items() if name != "signature"}
    digest = hashlib.sha256(_canonical_json_bytes(material)).hexdigest()
    key = key_for(payload.get("binding_key_id"), signed.get("decision_at"))
    if (
        key
        and signed.get("permit_id") == payload["permit_id"]
        and signed.get("project_id") == payload["project_id"]
        and signed.get("event_type") == "permit.challenge_approved"
        and signed.get("from_decision") == "challenge"
        and signed.get("to_decision") == "allow"
        and digest == approval.get("canonical_hash")
        and _verify_ed25519(key, digest.encode("ascii"), signed.get("signature") or "")
    ):
        return signed
    return None


def _approval(entry, decision, related, key_for):
    payload = decision["canonical_payload"]
    if standing_approval.is_covered_reason(payload.get("reason")):
        if entry.get("approval"):
            return _answer(False, "Standing approval and individual review evidence conflict."), False
        evidence = standing_approval.coverage_view(payload, None)
        evidence["method"] = "standing_approval"
        if payload.get("decision") != "allow":
            return _answer(False, "The signed decision is not an allow. A standing approval does not apply to it.", evidence), True
        return _answer(True, evidence=evidence), True
    attrs = decision.get("resource_attributes_json") or {}
    citation = attrs.get("mcp_review_resume_v1") or {}
    review_id = citation.get("reviewed_permit_id", payload["permit_id"])
    approval = entry.get("approval")
    if not approval:
        return _answer(False, "No signed approval transition is included."), True
    reviewed = decision if review_id == payload["permit_id"] else related.get(review_id)
    if reviewed is None or reviewed["canonical_payload"].get("permit_id") != review_id:
        return _answer(False, "The referenced reviewed decision is absent."), False
    review_payload = reviewed["canonical_payload"]
    review_attrs = reviewed.get("resource_attributes_json") or {}
    signed = _verified_approval_transition(approval, review_payload, key_for)
    if not signed:
        return _answer(False, "Approval signature or decision linkage failed."), False
    requester = (review_attrs.get("decision_accountability_v1") or {}).get("initiating_person_id")
    actor = signed.get("actor_id")
    if not requester or not actor or signed.get("actor_kind") not in {"user", "dashboard_user"}:
        return _answer(False, "The approval and its method are signed. The requester and approver lack comparable human identities.", {**signed, "method": "individual_review"}), True
    if requester == actor:
        return _answer(False, "The signed requester and approver are the same person.", signed), False
    return _answer(True, evidence={**signed, "method": "individual_review"}), True


def _outcomes(entry, decision, key, key_for, related, verify_decision):
    payload = decision["canonical_payload"]
    sends, observations = [], []
    integrity = True
    for attempt in entry["attempts"]:
        send = attempt.get("send")
        if not send:
            continue
        send_decision, send_key, send_approval = decision, key, entry.get("approval")
        admission = (send.get("record") or {}).get("admission_permit_id")
        if admission is not None:
            send_decision = related.get(send["record"].get("permit_id"))
            if admission != payload["permit_id"] or send_decision is None:
                integrity = False
                continue
            fresh = send_decision["canonical_payload"]
            if (
                payload.get("action_name") != "payment.execute"
                or payload.get("decision") != "challenge"
                or fresh.get("action_name") != payload["action_name"]
                or fresh.get("decision") != "allow"
                or (send_decision.get("resource_attributes_json") or {}).get("mpp_dispatch_digest")
                    != (decision.get("resource_attributes_json") or {}).get("mpp_dispatch_digest")
            ):
                integrity = False
                continue
            send_key = verify_decision(send_decision)
            send_approval = None
        if not send_key or not verify_dispatch_attempt(
            send, decision=send_decision, public_key=send_key, approval=send_approval,
        ).ok:
            integrity = False
            continue
        sends.append(send["record"])
        if send["record"].get("phase") == "payment_probe":
            # Negotiation evidence never attests to the payment's outcome.
            if attempt.get("okta_observations") or attempt.get("stripe_lookups"):
                integrity = False
            continue
        exact_tool = (payload.get("exact_action") or {}).get("tool")
        okta = attempt.get("okta_observations")
        lookups = attempt.get("stripe_lookups") or []
        previous_lookup = None
        for evidence in ([okta] if okta else []) + lookups:
            record = evidence.get("record") or {}
            signer = key_for(record.get("key_id"), record.get("received_at"))
            if (
                record.get("project_id") != payload["project_id"]
                or record.get("attempt_digest") != send["digest"]
                or not _signed(evidence, signer)
            ):
                integrity = False
                continue
            kind = record.get("kind")
            if kind == "keel.okta_group_observations.v1" and exact_tool == "identity.group_access.grant":
                write, readback = record["observations"]
                if (
                    (write.get("source"), write.get("method"), write.get("kind")) != ("okta_api", "PUT", "write_response")
                    or (readback.get("source"), readback.get("method"), readback.get("kind"))
                    != ("okta_api", "GET", "membership_readback")
                    or type(readback.get("membership_present")) is not bool
                    or _parse_iso_or_none(write.get("observed_at")) > _parse_iso_or_none(readback.get("observed_at"))
                ):
                    integrity = False
                    continue
            elif kind == "keel.stripe_refund_lookup.v1" and exact_tool == "stripe.refund.create":
                if (
                    record.get("source") != "stripe_api"
                    or record.get("attempt_sequence") != send["record"]["sequence"]
                    or record.get("previous_lookup_digest") != previous_lookup
                ):
                    integrity = False
                    continue
                previous_lookup = evidence["digest"]
            else:
                integrity = False
                continue
            observations.append(record)
    return sends, observations, integrity


def verify_decision_record_pack(
    envelope: dict[str, Any], *, public_key: str | None,
    authority_keys: dict[str, Any] | None = None,
) -> VerifyResult:
    artifact: dict[str, Any] = {"kind": "decision_record_pack"}
    if not _signed(envelope, public_key):
        return VerifyResult(ok=False, artifact=artifact, error="The decision pack requires a valid signature under a pinned runtime key.")
    record = envelope["record"]
    try:
        return _verify_records(record, public_key, artifact, authority_keys)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        return VerifyResult(ok=False, artifact=artifact, error=f"Malformed decision record pack ({type(exc).__name__}).")


def _initiator_answer(identity):
    has_owner = all(identity.get(field) for field in ("owner_id", "owning_team_id", "initiator_id"))
    if identity.get("human_initiator_status") == "no_human_initiator":
        return _answer(
            bool(has_owner and identity.get("service_initiator_id")),
            "No human initiator. The signed record names the initiating service.",
            identity,
        )
    return _answer(
        bool(has_owner and identity.get("initiating_person_id")),
        "Missing fields identify unknown owner, owning team, or human initiator.",
        identity,
    )


_ACTION_NAME_VERB_ALIASES = {
    "agent.create_child": "agent.create_child",
    "ai.generate": "ai_generate",
    "payment.execute": "payment_execute",
}


def _requested_action_matches_signed_decision(requested_action, payload) -> bool:
    """Bind the pack's requested action to the signed decision's action.

    The pack carries the action the grant chain is checked against. It must
    name the signed ``action_name``, and its verb must follow from that name
    (or, for an MCP tool call, from the signed tool), never from the pack alone.
    """
    if not isinstance(requested_action, dict):
        return False
    kind = requested_action.get("kind")
    action_name = str(payload.get("action_name") or "").strip().lower()
    if not isinstance(kind, str) or requested_action.get("permit_action_name") != payload.get("action_name"):
        return False
    kind = _authority_canonical_action_verb(kind)
    if action_name == "mcp.tool.call":
        signed_tool = (payload.get("exact_action") or {}).get("tool")
        return (
            isinstance(signed_tool, str)
            and requested_action.get("tool_name") == signed_tool
            and kind in {"mcp.tool.call", "payment_execute"}
        )
    expected = {
        _authority_canonical_action_verb(_ACTION_NAME_VERB_ALIASES.get(action_name, action_name)),
        _authority_canonical_action_verb(action_name.replace(".", "_")),
    }
    return kind in expected


def _authority_answer(entry, payload, authority, depth, *, authority_keys, public_key):
    proof = entry.get("authority_proof")
    evidence = {"authority": authority, "depth": depth}
    if proof is None:
        return _answer(False, "Independent grant-edge evidence is absent.", evidence), None, True
    if authority_keys is None:
        return _answer(False, "Grant verification requires independently supplied authority keys.", evidence), None, True
    if authority_keys.get("project_id") != payload["project_id"]:
        return _answer(False, "The supplied authority keys are out of scope.", evidence), None, False
    claims = {claim["claim"]: claim for claim in proof["authority_chain_proofs"]}
    chain = claims["permit.authority_chain.v1"]
    edges = chain["authority_edges"]
    status_events = claims["authority.edge_revocation.v1"]["edge_revoke_events"]
    if any(not event.get("signed_event") for event in status_events):
        return _answer(False, "Signed revocation evidence is incomplete.", evidence), None, False
    if (
        not edges
        or proof["permit_id"] != payload["permit_id"]
        or edges[-1]["edge_digest"] != authority.get("grant_digest")
        or chain["authority_chain"]["payload"] != authority.get("chain")
    ):
        return _answer(False, "Grant proof differs from the signed decision.", evidence), None, False
    requested_action = chain["required_pack_inputs"]["requested_action"]
    if not _requested_action_matches_signed_decision(requested_action, payload):
        reason = "Grant proof names an action other than the signed decision's."
        if str(payload.get("action_name") or "").strip().lower() == "mcp.tool.call" and not payload.get("exact_action"):
            reason = "Authority not checkable: this permit predates the signed exact action."
        return _answer(False, reason, evidence), None, False
    document = {
        "permit": payload,
        "authority_chain": chain["authority_chain"],
        "authority_edges": edges,
        "resolution_time": payload["issued_at"],
        "requested_action": requested_action,
        "action_class_map": authority_keys["action_class_map"],
        "edge_status_events": [event["signed_event"] for event in status_events],
    }
    chain_verdict = _adjudicate_permit_authority_chain_v1(
        export_document=document, trust_root=authority_keys,
    )
    if chain_verdict.aggregate_verdict != "supported":
        return _answer(False, chain_verdict.reason_code, evidence), None, False
    revocation = _adjudicate_authority_edge_revocation_v1(
        export_document=document, trust_root=authority_keys, expected_public_key=public_key,
    )
    if revocation.aggregate_verdict != "supported":
        return _answer(False, revocation.reason_code, evidence), None, False
    return _answer(True, evidence=evidence), edges[-1], True


def _grant_handoff(parent, child, citation, authority, leaf_edge, approval, key_for):
    if parent is None:
        return False, False
    parent_payload = parent["canonical_payload"]
    child_payload = child["canonical_payload"]
    parent_attrs = parent.get("resource_attributes_json") or {}
    child_attrs = child.get("resource_attributes_json") or {}
    parent_chain = (parent_attrs.get("decision_authority_v1") or {}).get("chain") or {}
    edges = (authority.get("chain") or {}).get("edge_digests") or []
    verified = (
        parent_payload["action_name"] == "authority.grant"
        and parent_payload.get("is_dry_run") is False
        and child_payload.get("is_dry_run") is False
        and parent_payload["project_id"] == child_payload["project_id"]
        and parent_attrs.get("resource_id") == child_payload.get("subject_id")
        and citation.get("parent_decision_digest") == "sha256:" + parent["binding_canonical_hash"]
        and len(edges) > 1
        and parent_chain.get("edge_digests") == edges[:-1]
        and citation.get("grant_digest") == edges[-1]
        and type(citation.get("depth")) is int
        and citation["depth"] == len(edges) - 1
    )
    parent_identity = parent_attrs.get("decision_accountability_v1") or {}
    child_identity = child_attrs.get("decision_accountability_v1") or {}
    if parent_identity.get("human_initiator_status") and child_identity.get("human_initiator_status"):
        verified &= all(
            parent_identity.get(field) == child_identity.get(field)
            for field in ("initiating_person_id", "service_initiator_id")
        )
    approved_at = _parse_iso_or_none(parent_payload["issued_at"])
    if parent_payload["decision"] == "challenge":
        transition = _verified_approval_transition(approval, parent_payload, key_for)
        approved_at = _parse_iso_or_none(transition.get("decision_at")) if transition else None
    elif parent_payload["decision"] != "allow":
        approved_at = None
    issued_at = _parse_iso_or_none(parent_payload["issued_at"])
    child_at = _parse_iso_or_none(child_payload["issued_at"])
    verified &= bool(issued_at and approved_at and child_at and issued_at <= approved_at <= child_at)
    if not verified or leaf_edge is None:
        return False, bool(verified)
    edge_payload = leaf_edge["payload"]
    edge_at = _parse_iso_or_none(edge_payload.get("signed_at"))
    matched = (
        edge_payload["delegator"]["principal_id"] == parent_payload["subject_id"]
        and edge_payload["delegate"]["principal_id"] == child_payload["subject_id"]
        and bool(edge_at and approved_at <= edge_at <= child_at)
    )
    return matched, matched


def _accepted_in_window(accepted_at, start, end):
    """Keel selects a window's offline positions by acceptance time in [from, to). The signed accepted_at is
    whole milliseconds (floored), so ``from`` is floored to the millisecond before comparing."""

    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    start_ms = (start - epoch) // timedelta(milliseconds=1)
    end_us = (end - epoch) // timedelta(microseconds=1)
    return start_ms <= accepted_at and accepted_at * 1000 < end_us


def _observation(entry, record, result, key_for, window):
    """Check one offline_observation record. Returns True (signed record verified), False (it failed)
    or None (unsigned import: unsupported, never green)."""

    from .offline_observation import ObservationFinding, check_record

    coverage = entry.get("coverage")
    result.update(grants_authority=False, authorizes_online=False, source_coverage=coverage)
    if coverage != "signed":
        reason = ("An imported offline row carries no signature. This verifier cannot check it."
                  if coverage == "unsigned_offline_import" else f"Unknown offline observation coverage {coverage!r}.")
        result.update(coverage="unsupported")
        result["answers"] = {question: _answer(False, reason) for question in QUESTIONS}
        return None

    def resolve(key_id, accepted_at):
        when = datetime.fromtimestamp(accepted_at / 1000, tz=timezone.utc).isoformat()
        key = key_for(key_id, when)
        return key.removeprefix("ed25519:") if isinstance(key, str) else None

    envelope = entry.get("observation")
    try:
        payload = check_record(envelope, resolve)
    except (ObservationFinding, *_OBSERVATION_MALFORMED):
        payload = None
    verified = (payload is not None and payload["project"] == record["project_id"]
                and _accepted_in_window(payload["accepted_at"], *window)
                and entry.get("source") == payload["source"]
                and entry.get("record_digest") == _inspection_digest(payload))
    from .decision_mode import offline_boundary

    reason = (offline_boundary("evidence_answer") if verified else
              "The offline observation did not verify: its Keel signature, project, acceptance window, source "
              "or digest failed. It is not evidence that Keel accepted this site decision.")
    result.update(coverage="signed" if verified else "invalid")
    result["answers"] = {question: _answer(False, reason) for question in QUESTIONS}
    if verified:
        result["observation"] = {
            "observed_decision": payload["observed_decision"], "reason": payload["reason"],
            "lease_id": payload["lease_id"], "sequence": payload["sequence"], "site": payload["site"],
            "holder_proof": payload["holder_proof"], "charge": payload["charge"], "execution": "not_checked",
            "revocation": "current_status_unknown", "requires_journal_export": list(REQUIRES_JOURNAL_EXPORT),
        }
        result["answers"]["tamper_evidence"] = _answer(True, "Keel's signature covers the observation record.")
        result["answers"]["offline"] = _answer(True, "Signed by Keel on acceptance; the decision is the site "
                                               "enforcer's.", result["observation"])
    return verified


def _verify_records(record, public_key, artifact, authority_keys):
    start = _parse_iso_or_none(record["from"])
    end = _parse_iso_or_none(record["to"])
    error = ("The signed decision window is invalid." if record["kind"] != "keel.decision_record_pack.v1"
             else _window(record, artifact))
    if error:
        return VerifyResult(ok=False, artifact=artifact, error=error)
    entries = record["trust_roots"]["keys"]

    def key_for(key_id, at):
        if key_id == record["key_id"]:
            return public_key
        when = _parse_iso_or_none(at)
        if not key_id or when is None:
            return None
        key, error = _select_pinned_trust_key(entries, key_id=key_id, purpose=PERMIT_BINDING_SIGNING_PURPOSE, signing_time=when)
        return key if not error else None

    def verify_decision(decision):
        payload = decision["canonical_payload"]
        key = key_for(payload["binding_key_id"], payload["issued_at"])
        if not key or payload["project_id"] != record["project_id"]:
            return None
        claim = _adjudicate_permit_decision_v1(
            export_document={"permit_decision": decision}, key_manifest_source=None, expected_public_key=key,
        )
        return key if claim.aggregate_verdict == "supported" else None

    artifact.update(
        {"from": record["from"], "to": record["to"]},
        project_id=record["project_id"], records=[],
        coverage="issuer-signed inventory and included evidence. Independent completeness requires a checkpoint.",
    )
    integrity = True
    signed_observations = 0
    related = record["related_decisions"]
    for decision_id, decision in related.items():
        if decision is not None:
            integrity &= bool(verify_decision(decision)) and decision["canonical_payload"]["permit_id"] == decision_id
    seen = set()
    for entry in record["records"]:
        record_id = entry["id"]
        integrity &= record_id not in seen
        seen.add(record_id)
        result = {
            "id": record_id, "kind": entry["kind"], "coverage": entry.get("coverage"),
            "answers": {question: _answer(False, "The decision could not be verified.") for question in QUESTIONS},
        }
        artifact["records"].append(result)
        result["mode"] = mode = _mode(entry)
        if mode == "online" and entry["kind"] == "decision":
            result["revocation"] = _revocation(entry)
        if entry["kind"] == OBSERVATION_KIND:
            verified = _observation(entry, record, result, key_for, (start, end))
            integrity &= verified is not False
            signed_observations += verified is True
            continue
        if mode == "later_check":
            of_a_window = entry.get("subject_type") == outcome_windows.SUBJECT_WINDOW
            of_a_whole = entry.get("subject_type") in outcome_rollups.SUBJECTS
            verify = (outcome_windows.verify_window_check if of_a_window
                      else outcome_rollups.verify_rollup if of_a_whole else outcome_checks.verify_checks)
            coverage, summary = verify(
                entry, project_id=record["project_id"], key_for=key_for, verify_decision=verify_decision,
                signed=_signed, times=_parse_iso_or_none, **({"authority_keys": authority_keys} if of_a_whole else {}),
            )
            intact = coverage == "signed"
            integrity &= coverage != "invalid"
            result.update(coverage=coverage, grants_authority=False, outcome_check=summary)
            reason = ("A later outcome check. It is not the decision and grants no authority." if intact
                      else summary["error"])
            result["answers"] = {question: _answer(False, reason) for question in QUESTIONS}
            if intact:
                result["answers"]["tamper_evidence"] = _answer(
                    True, "Keel signed every check, and each answer follows from the facts recorded in it.")
                only_said = summary.get("source_class") == outcome_checks.CUSTOMER_REPORTED
                relayed = ("a list read through " + summary["read_through"] if of_a_window
                           else f"the provider's record through {summary.get('read_through')}")
                # Never "verified": the record is intact, and what it says is reported beside it.
                result["answers"]["outcome"] = _answer(
                    False, f"Answer recorded: {summary['answer_label']}. " + (
                        "Keel put this together from its own records and the checks named in it; "
                        "the summary lists what is only Keel's word." if of_a_whole else
                        "Keel sent nothing here, and holds only what the customer's own app told it, if anything. "
                        "That is a statement, not a record of what happened." if only_said else
                        f"Keel relayed {relayed}; this does not show that the provider said it."), summary)
            continue
        if mode is None or mode == "offline":
            if mode == "offline":
                # An observation must never carry a decision signature.
                integrity &= entry.get("decision") is None
                reason = ("An offline observation records a site enforcer's decision. This pack format "
                          "cannot verify it; verify the offline export with keel-verify offline.")
            else:
                reason = f"This verifier does not support record kind {entry['kind']!r}."
            result.update(coverage="unsupported", grants_authority=False)
            result["answers"] = {question: _answer(False, reason) for question in QUESTIONS}
            continue
        if entry["kind"] == "refusal":
            refusal = entry["refusal"]
            signed_record = refusal["record"]
            verified = verify_decision_refusal(refusal, public_key=key_for(signed_record["key_id"], signed_record["signed_at"])).ok
            verified &= (
                signed_record["record_id"] == record_id
                and signed_record["project_id"] == record["project_id"]
                and start <= _parse_iso_or_none(signed_record["signed_at"]) < end
            )
            integrity &= verified
            result.update(coverage="verified" if verified else "invalid", grants_authority=False)
            result["answers"] = {
                question: _answer(False, "Evaluation did not occur. This refusal grants no authority.")
                for question in QUESTIONS
            }
            result["answers"]["decision_and_reason"] = _answer(verified, evidence=signed_record)
            result["answers"]["tamper_evidence"] = _answer(verified)
            result["answers"]["offline"] = _answer(verified)
            continue
        decision = entry.get("decision")
        if decision is None:
            result["answers"] = {
                question: _answer(False, f"No decision signature is available ({entry['coverage']}).")
                for question in QUESTIONS
            }
            integrity &= entry["coverage"] == "unsigned_legacy"
            continue
        key = verify_decision(decision)
        payload = decision["canonical_payload"]
        if not key or payload["permit_id"] != record_id:
            integrity = False
            result.update(coverage="invalid")
            continue
        attrs = (decision.get("resource_attributes_json") or {}) if payload["binding_version"] in {"v6", "v7", "v8", "v9", "v10", "v11"} else {}
        identity = attrs.get("decision_accountability_v1") or {}
        authority = attrs.get("decision_authority_v1") or {}
        action = payload.get("exact_action") or {}
        rule = attrs.get("evaluated_rule_v1") or {}
        sends, outcomes, attempt_integrity = _outcomes(entry, decision, key, key_for, related, verify_decision)
        facts, fact_integrity = _fact_coverage(entry, payload, attrs)
        approval, approval_integrity = _approval(entry, decision, related, key_for)
        integrity &= attempt_integrity and fact_integrity and approval_integrity
        parent_id = payload.get("parent_permit_id")
        parent = related.get(parent_id)
        handoff = not parent_id or bool(parent and verify_decision_handoff(parent, decision, public_key=key).ok)
        if parent_id and parent and attrs.get("decision_handoff_v1") and authority.get("chain"):
            parent_attrs = parent.get("resource_attributes_json") or {}
            parent_identity = parent_attrs.get("decision_accountability_v1") or {}
            if identity.get("human_initiator_status") and parent_identity.get("human_initiator_status"):
                inherited = ("initiating_person_id", "service_initiator_id")
                handoff &= all(identity.get(field) == parent_identity.get(field) for field in inherited)
            integrity &= handoff
        depth = attrs.get("decision_delegation_depth")
        authority_answer, leaf_edge, authority_integrity = _authority_answer(
            entry, payload, authority, depth, authority_keys=authority_keys, public_key=public_key,
        )
        integrity &= authority_integrity
        grant_citation = attrs.get("decision_handoff_v1") or {}
        grant_parent_id = grant_citation.get("parent_grant_permit_id")
        if grant_parent_id:
            integrity &= parent_id is None
            parent_id = grant_parent_id
            depth = grant_citation.get("depth")
            handoff, valid_citation = _grant_handoff(
                related.get(parent_id), decision, grant_citation, authority, leaf_edge,
                record.get("related_approvals", {}).get(parent_id), key_for,
            )
            integrity &= valid_citation
        elif parent_id and leaf_edge and parent:
            handoff &= leaf_edge["payload"]["delegator"]["principal_id"] == parent["canonical_payload"]["subject_id"]
            integrity &= handoff
        result["answers"] = {
            "agent": _answer(bool(identity.get("agent_id")) and identity.get("agent_id") == payload.get("subject_id"), "The binding identifies the enrolled principal where an enrollment was captured.", identity.get("agent_id")),
            "owner_and_initiator": _initiator_answer(identity),
            "authority": authority_answer,
            "exact_action": _answer(bool(action) and all(action.values()), "Tool, version, schema, target and argument commitment must all be present.", action),
            "rule_and_version": _answer(
                bool(rule.get("policy_digest") and rule.get("policy_version") is not None and rule.get("rule_index") is not None),
                "A signed policy digest and rule index identify the matched rule. Full rule text may be absent.",
                rule or {"policy_id": payload.get("policy_id"), "policy_version": payload.get("policy_version")},
            ),
            "decision_and_reason": _answer(True, evidence={"decision": {"challenge": "review", "deny": "throttle" if "throttl" in str(payload.get("reason")) else "deny"}.get(payload["decision"], payload["decision"]), "reason": payload["reason"]}),
            "approval": approval,
            "decided_first": _answer(bool(sends) and attempt_integrity, "Keel signs before sending. Payment probes are marked separately from credentialed sends.", sends),
            "outcome": _answer(bool(outcomes) and attempt_integrity, "Keel signs the gateway observation. Provider authenticity and external effect require independent provider evidence.", outcomes),
            "inputs_and_facts": facts,
            "tamper_evidence": _answer(attempt_integrity and fact_integrity and approval_integrity and authority_integrity, "Signatures cover the supplied fields and their links. Coverage gaps appear under each answer."),
            "agent_handoff": _answer(handoff, "Parent linkage requires the cited decision, any approval, and independently verified grant edges where applicable.", {"parent_id": parent_id, "depth": depth}),
            "offline": _answer(True, evidence={"trust": "pinned_runtime_public_key"}),
        }
    counts = artifact["counts"] = _counts(artifact["records"])
    stated = [result["revocation"]["status"] for result in artifact["records"] if "revocation" in result]
    artifact["revocation"] = {status: stated.count(status) for status in ("revoked", "not_revoked", "not_recorded")}
    offline_block = record.get("offline")
    gaps = []
    if offline_block is not None:
        # Keel's signed summary of the window's offline content. Its count must match the records.
        integrity &= isinstance(offline_block, dict) and offline_block.get("signed_observations") == signed_observations
        gaps = offline_block.get("positions_without_observation") or [] if isinstance(offline_block, dict) else []
        artifact["offline"] = offline_block
    counts["offline"]["positions_without_observation"] = len(gaps)
    artifact["integrity_verified"] = bool(integrity)
    errors = [] if integrity else ["At least one decision or related evidence item failed verification."]
    if gaps:
        errors.append(f"{len(gaps)} accepted offline action(s) have no signed observation; "
                      "the pack is not fully verified.")
    if counts["unsupported"]["records"]:
        kinds = ", ".join(f"{count} {kind}" for kind, count in sorted(counts["unsupported"]["kinds"].items()))
        errors.append(f"{counts['unsupported']['records']} record(s) are not supported by this verifier ({kinds}); "
                      "the pack is not fully verified.")
    return VerifyResult(
        ok=not errors, artifact=artifact, trust_source="pinned_public_key",
        error=" ".join(errors) or None,
    )
