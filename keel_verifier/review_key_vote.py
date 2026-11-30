"""Security-key proof for a counted review vote (``permit.review_key_vote.v1``).

When a review rule requires a security key, Keel signs one statement per
counted vote, at the moment the approver's WebAuthn step-up is redeemed, with
its Permit-binding key. The Permit carries it in ``scope_evidence`` beside the
raw proof: the stored tap (the WebAuthn assertion) and the key's registration
evidence.

This module checks, offline:

* the statement: its digest and Keel's signature, that it names this Permit,
  project and tenant, the request fingerprint the decision signed, an approve
  by the statement's approver under a rule that needs a security key, that
  the approver is the eligible principal when the rule names one, that the
  key was active when the vote counted, and that it was signed inside the
  Permit's validity and review window;
* the tap: that it is exactly the one the statement names (digest), redeemed
  by that vote, for ``step_up.review.approve`` by the approver in this
  project; that its challenge recomputes from the commitment to these exact
  terms; ``clientDataJSON`` type, challenge and origin; rpIdHash, user
  presence and user verification; the ES256/EdDSA signature under the
  exported key; and that the relying party, origin and public key are the
  ones Keel signed (a tap from another site or another key fails);
* hardware origin: the registration attestation (keel_verifier.step_up)
  against the AAGUID, admission snapshot and registration time Keel signed.

One approver counts once however many keys or slots they bring. A Permit whose
rule requires a hardware key stays incomplete unless every counted approver's
hardware origin verifies.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Callable

SLOT_VERSION = "permit.review_key_vote.v1"
DISPATCH_VERSION = "permit.review_key_dispatch_check.v1"
KEY_ACTIVE_AT_DISPATCH = "Security key still active at dispatch"
_DISPATCH_FIELDS = {
    "version", "issuer_key_id", "tenant_id", "project_id", "execution_permit_id",
    "reviewed_permit_id", "votes", "checked_at", "provenance", "canonical_hash", "signature",
}
REVIEW_APPROVE_PURPOSE = "step_up.review.approve"
REDEEMED_BY_PREFIX = "review.approve:"

VERIFIED_SENTENCE = "Hardware security key independently verified for this approval"
SIGNATURE_VERIFIED = "Approval signature verified"
HARDWARE_UNPROVEN = "Hardware origin unproven"
PROOF_NOT_SUPPLIED = "Hardware-key proof not supplied"

_SLOT_FIELDS = {"version", "statement", "proof"}
_STATEMENT_FIELDS = {
    "version", "issuer_key_id", "tenant_id", "project_id", "permit_id", "vote_id",
    "approver", "eligibility", "terms", "terms_digest", "tap_digest", "credential",
    "status_at_approval", "signed_at", "provenance", "canonical_hash", "signature",
}
_ELIGIBILITY_FIELDS = {"eligible", "principal_id", "group", "checked_at"}
ELIGIBILITY_INDEPENDENT = "approver matched to the signed eligible principal"
ELIGIBILITY_KEEL_ATTESTED = "group eligibility attested by Keel"
UNBOUND_ON_APPROVAL_PERMIT = (
    "the vote's frozen requirement and review hashes are attested by Keel; they are "
    "checked against authenticated Permit evidence only when the execution Permit's "
    "signed citation is supplied"
)
_CREDENTIAL_FIELDS = {
    "public_key_sha256", "rp_id", "origin", "aaguid", "admission_entry_id",
    "admission_snapshot_hash", "registered_at", "registration_digest",
}


def _b64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _dispatch_checks(body, args, result, *, verify_signature, parent) -> None:
    """Keel's signed dispatch-time record on an execution Permit."""

    from keel_verifier.approval_evidence import digest, instant, require

    rows = [
        row for row in body.get("scope_evidence", [])
        if isinstance(row, dict) and row.get("version") == DISPATCH_VERSION
    ]
    if not rows:
        return
    require(not getattr(args, "self_attested", False), "UNTRUSTED SIGNER",
            "KEY_DISPATCH_UNTRUSTED", "Security-key dispatch evidence requires a trusted export.")
    require(len(rows) == 1, "TAMPERED", "KEY_DISPATCH_DUPLICATE",
            "More than one dispatch-time key record was supplied.")
    decision = body["permit_decision"]
    payload = decision["canonical_payload"]
    attrs = decision.get("resource_attributes_json") or {}
    citation = attrs.get("mcp_review_resume_v1") if isinstance(attrs.get("mcp_review_resume_v1"), dict) else {}
    row = rows[0]
    record = row.get("statement")
    require(set(row) == {"version", "statement"} and isinstance(record, dict)
            and set(record) == _DISPATCH_FIELDS and record["version"] == DISPATCH_VERSION,
            "INCOMPLETE", "KEY_DISPATCH_FORMAT", "Malformed dispatch-time key record.")
    unsigned = {k: v for k, v in record.items() if k not in ("canonical_hash", "signature")}
    require(digest(unsigned) == record["canonical_hash"], "TAMPERED", "KEY_DISPATCH_HASH",
            "Dispatch-time key record digest mismatch.")
    checked = instant(record["checked_at"])
    verify_signature(record, checked)
    votes = record["votes"]
    require(
        record["execution_permit_id"] == payload["permit_id"]
        and record["project_id"] == payload["project_id"]
        and record["reviewed_permit_id"] == citation.get("reviewed_permit_id")
        and isinstance(votes, list) and votes
        and all(isinstance(v, dict) and v.get("key_state") == "active" for v in votes),
        "TAMPERED", "KEY_DISPATCH_BINDING",
        "The dispatch-time key record does not bind this execution and its reviewed Permit.",
    )
    issued = instant(payload.get("issued_at"))
    require(issued <= checked, "UNSATISFIED", "KEY_DISPATCH_TIME",
            "The dispatch-time key check precedes this execution Permit.")
    reviewed = (parent or {}).get("review_key") if isinstance(parent, dict) else None
    if isinstance(reviewed, dict):
        expected = {(v.get("vote_id"), v.get("statement_digest")) for v in reviewed.get("votes", [])}
        require(
            {(v.get("vote_id"), v.get("statement_digest")) for v in votes} == expected,
            "TAMPERED", "KEY_DISPATCH_VOTES",
            "The dispatch-time key record names other votes than the reviewed Permit's.",
        )
    result["review_key_dispatch"] = {
        "status": KEY_ACTIVE_AT_DISPATCH,
        "checked_at": record["checked_at"],
        "votes": len(votes),
        "provenance": "Attested by Keel",
    }


def _bind_to_citation(body: dict, result: dict, parent: Any) -> None:
    """On an execution Permit: the reviewed Permit's counted key votes must name
    the frozen requirement and review hashes this Permit's signed citation names."""

    from keel_verifier.approval_evidence import require

    view = parent.get("review_key") if isinstance(parent, dict) else None
    attrs = body["permit_decision"].get("resource_attributes_json") or {}
    citation = attrs.get("mcp_review_resume_v1")
    if not isinstance(view, dict) or not isinstance(citation, dict):
        return
    for vote in view.get("votes", []):
        require(
            vote.get("approval_requirement_hash") == citation.get("approval_requirement_hash"),
            "TAMPERED", "KEY_VOTE_REQUIREMENT_MISMATCH",
            "The security-key vote names another frozen approval requirement than the execution Permit cites.",
        )
        require(
            vote.get("exact_request_review_hash") == citation.get("exact_request_review_hash"),
            "TAMPERED", "KEY_VOTE_REVIEW_MISMATCH",
            "The security-key vote names another reviewed request than the execution Permit cites.",
        )
    result["review_key_binding"] = (
        "requirement and review hashes match the execution Permit's signed citation"
    )


def adjudicate(body: dict, args: Any, result: dict, *, verify_signature: Callable, parent=None) -> None:
    """Count verified security-key votes into ``result``; raise on any failure."""

    _bind_to_citation(body, result, parent)
    _dispatch_checks(body, args, result, verify_signature=verify_signature, parent=parent)

    from keel_verifier import step_up
    from keel_verifier.approval_evidence import EvidenceError, digest, duration, instant, require

    rows = [
        row for row in body.get("scope_evidence", [])
        if isinstance(row, dict) and row.get("version") == SLOT_VERSION
    ]
    if not rows:
        return
    require(not getattr(args, "self_attested", False), "UNTRUSTED SIGNER",
            "KEY_VOTE_UNTRUSTED", "Security-key vote evidence requires a trusted export.")
    decision = body["permit_decision"]
    payload = decision["canonical_payload"]
    attrs = decision.get("resource_attributes_json") or {}
    requirement = result.get("requirement") or {}
    eligible = requirement.get("eligible") if isinstance(requirement.get("eligible"), dict) else {}
    issued = instant(payload.get("issued_at"))
    expires = instant(payload.get("expires_at"))
    window = duration(requirement["timeout"]) if requirement.get("timeout") else None

    approvers: dict[str, bool] = {}
    votes: list[dict] = []
    seen_votes: set[str] = set()
    not_supplied = False
    for row in rows:
        require(set(row) == _SLOT_FIELDS, "UNSUPPORTED", "KEY_VOTE_SLOT_FORMAT",
                "Unsupported security-key vote slot.")
        statement = row["statement"]
        require(isinstance(statement, dict) and set(statement) == _STATEMENT_FIELDS,
                "INCOMPLETE", "KEY_VOTE_STATEMENT_FORMAT", "Malformed security-key vote statement.")
        require(statement["version"] == SLOT_VERSION, "UNSUPPORTED", "KEY_VOTE_VERSION",
                "Unknown security-key vote statement version.")
        unsigned = {k: v for k, v in statement.items() if k not in ("canonical_hash", "signature")}
        require(digest(unsigned) == statement["canonical_hash"], "TAMPERED", "KEY_VOTE_HASH",
                "Security-key vote statement digest mismatch.")
        require(isinstance(statement["signature"], str)
                and statement["signature"].startswith("ed25519:"),
                "UNSUPPORTED", "KEY_VOTE_ALGORITHM", "Unsupported statement signature algorithm.")
        signed_at = instant(statement["signed_at"])
        verify_signature(statement, signed_at)

        terms = statement["terms"]
        approver = (statement.get("approver") or {}).get("user_id")
        credential = statement["credential"]
        require(
            isinstance(terms, dict) and isinstance(approver, str) and approver
            and isinstance(credential, dict) and set(credential) == _CREDENTIAL_FIELDS,
            "INCOMPLETE", "KEY_VOTE_STATEMENT_FORMAT", "Malformed security-key vote statement.",
        )
        require(
            statement["permit_id"] == payload["permit_id"]
            and statement["project_id"] == payload["project_id"]
            and ("tenant_id" not in attrs or statement["tenant_id"] == attrs["tenant_id"])
            and terms.get("permit_id") == payload["permit_id"]
            and terms.get("project_id") == payload["project_id"]
            and terms.get("request_fingerprint") == payload.get("request_fingerprint")
            and terms.get("decision") == "approve"
            and terms.get("approver_user_id") == approver
            and "security_key" in (terms.get("verification_require") or [])
            and step_up.terms_digest(terms) == statement["terms_digest"],
            "TAMPERED", "KEY_VOTE_BINDING",
            "The security-key vote does not bind this Permit's request and terms.",
        )
        require(statement["vote_id"] not in seen_votes, "TAMPERED", "KEY_VOTE_DUPLICATE",
                "The same vote appears more than once.")
        seen_votes.add(statement["vote_id"])
        asserted = statement["eligibility"]
        require(isinstance(asserted, dict) and set(asserted) == _ELIGIBILITY_FIELDS,
                "INCOMPLETE", "KEY_VOTE_STATEMENT_FORMAT", "Malformed security-key vote statement.")
        if eligible.get("principal_id"):
            # Independently checkable: the signed rule names the approver.
            require(eligible["principal_id"] == approver, "UNSATISFIED", "KEY_VOTE_INELIGIBLE",
                    "The security-key vote's approver is not the eligible principal.")
            basis = ELIGIBILITY_INDEPENDENT
        elif eligible.get("group"):
            # Membership cannot be proven offline. Count the vote only when
            # Keel's signed statement asserts this approver was eligible under
            # exactly the signed group, and say so.
            require(
                asserted["eligible"] is True and asserted["group"] == eligible["group"],
                "UNSATISFIED", "KEY_VOTE_ELIGIBILITY_UNATTESTED",
                "Keel's statement does not attest this approver's eligibility under the signed group.",
            )
            basis = ELIGIBILITY_KEEL_ATTESTED
        else:
            raise EvidenceError("INCOMPLETE", "KEY_VOTE_ELIGIBILITY_UNKNOWN",
                                "The signed approval rule names no eligible approver.")
        require((statement.get("status_at_approval") or {}).get("state") == "active",
                "UNSATISFIED", "KEY_VOTE_KEY_INACTIVE",
                "The security key was not active when the vote was counted.")
        require(
            issued is not None and expires is not None and issued <= signed_at <= expires
            and (window is None or signed_at - issued <= window),
            "UNSATISFIED", "KEY_VOTE_OUTSIDE_WINDOW",
            "The security-key vote falls outside the Permit's review window.",
        )

        proof = row["proof"]
        if proof is None:
            not_supplied = True
            votes.append({"vote_id": statement["vote_id"], "approver": approver,
                          "statement_digest": statement["canonical_hash"],
                          "approval_requirement_hash": terms.get("approval_requirement_hash"),
                          "exact_request_review_hash": terms.get("exact_request_review_hash"),
                          "eligibility": basis,
                          "status": PROOF_NOT_SUPPLIED})
            continue
        require(isinstance(proof, dict) and set(proof) == {"tap", "registration"},
                "INCOMPLETE", "KEY_VOTE_PROOF_FORMAT", "Malformed security-key proof.")
        tap = proof["tap"]
        require(isinstance(tap, dict) and digest(tap) == statement["tap_digest"],
                "TAMPERED", "KEY_VOTE_PROOF_MISMATCH",
                "The key tap is not the one Keel signed for this vote.")
        try:
            tap_row = step_up._row({"step_up_assertion": tap})
            require(
                tap_row["purpose"] == REVIEW_APPROVE_PURPOSE
                and tap_row["project_id"] == payload["project_id"]
                and tap_row["principal_id"] == approver
                and tap_row["terms_digest"] == statement["terms_digest"]
                and tap_row["redeemed_by"] == REDEEMED_BY_PREFIX + statement["vote_id"],
                "TAMPERED", "KEY_VOTE_TAP_BINDING",
                "The key tap belongs to another approval.",
            )
            require(
                tap_row["rp_id"] == credential["rp_id"] and tap_row["origin"] == credential["origin"],
                "TAMPERED", "KEY_VOTE_WRONG_SITE",
                "The key tap names another relying party or origin.",
            )
            require(
                "sha256:" + hashlib.sha256(_b64url(tap_row["public_key_cose"])).hexdigest()
                == credential["public_key_sha256"],
                "TAMPERED", "KEY_VOTE_KEY_MISMATCH",
                "The key tap was signed by another key.",
            )
            challenge = step_up._check_commitment(tap_row)
            client_data = step_up._check_client_data(tap_row, challenge)
            auth_data, _flags = step_up._check_authenticator_data(tap_row)
            step_up._check_signature(tap_row, auth_data, client_data)
        except step_up._Refused as refused:
            raise EvidenceError(
                {"disproved": "TAMPERED", "insufficient_evidence": "INCOMPLETE",
                 "unverifiable_scope": "UNSUPPORTED"}.get(refused.verdict, "TAMPERED"),
                "KEY_VOTE_" + refused.reason_code.removeprefix("STEP_UP_"),
                refused.message,
            ) from refused
        tapped = instant(tap_row["verified_at"])
        require(tapped is not None and tapped <= signed_at, "UNSATISFIED", "KEY_VOTE_OUTSIDE_WINDOW",
                "The key tap was not made before the vote counted.")

        hardware = False
        registration = proof["registration"]
        if registration is not None:
            require(digest(registration) == credential["registration_digest"], "TAMPERED",
                    "KEY_VOTE_REGISTRATION_MISMATCH",
                    "The registration evidence is not the one Keel signed for this key.")
            signed_registration = step_up.StepUpClaim(
                step_up.CLAIM_CREDENTIAL_STATUS, step_up.SUPPORTED, "KEY_VOTE_STATEMENT_VERIFIED",
                "Keel's signed vote statement records the key's registration",
                details={
                    "admission_snapshot_hash": credential["admission_snapshot_hash"],
                    "aaguid": credential["aaguid"],
                    "registered_at": credential["registered_at"],
                },
            )
            attestation = step_up.check_attestation(
                {"credential_registration": registration, "step_up_assertion": tap},
                credential_status=signed_registration,
            )
            require(attestation.verdict != step_up.DISPROVED, "TAMPERED",
                    "KEY_VOTE_" + attestation.reason_code.removeprefix("STEP_UP_"), attestation.message)
            hardware = attestation.verdict == step_up.SUPPORTED
        approvers[approver] = approvers.get(approver, False) or hardware
        votes.append({
            "vote_id": statement["vote_id"],
            "approver": approver,
            "statement_digest": statement["canonical_hash"],
            "approval_requirement_hash": terms.get("approval_requirement_hash"),
            "exact_request_review_hash": terms.get("exact_request_review_hash"),
            "eligibility": basis,
            "status": VERIFIED_SENTENCE if hardware else f"{SIGNATURE_VERIFIED} · {HARDWARE_UNPROVEN}",
        })

    hardware_approvers = sum(1 for proven in approvers.values() if proven)
    needed = max(1, requirement.get("threshold") or 0)
    if not approvers:
        label = PROOF_NOT_SUPPLIED
    elif hardware_approvers == len(approvers):
        label = VERIFIED_SENTENCE
    else:
        label = f"{SIGNATURE_VERIFIED} · {HARDWARE_UNPROVEN}"
    bases = sorted({vote["eligibility"] for vote in votes})
    result["review_key"] = {
        "eligibility": bases,
        "limits": [UNBOUND_ON_APPROVAL_PERMIT],
        "approvers": len(approvers),
        "hardware_verified_approvers": hardware_approvers,
        "proof_not_supplied": not_supplied,
        "status": label,
        "votes": votes,
        "provenance": "Signed by security key (WebAuthn) · key-to-approver link attested by Keel",
    }
    if not approvers:
        return
    credential_approval = result.setdefault(
        "credential_approval",
        {"signatures": 0, "quorum": 0, "provenance": "Signed by security key (WebAuthn)"},
    )
    credential_approval["signatures"] = credential_approval.get("signatures", 0) + len(approvers)
    credential_approval["quorum"] = max(credential_approval.get("quorum", 0), len(approvers))
    credential_approval.setdefault("required_quorum", needed)
    assurance = result["verified_assurance"]
    assurance["phishing_resistant"] = True
    if hardware_approvers >= needed:
        assurance["hardware_key"] = True
    assurance["quorum"] = max(assurance["quorum"], len(approvers))


def missing_hardware_message(result: dict) -> str | None:
    """Plain reason for a hardware-key requirement the votes did not meet."""

    view = result.get("review_key")
    if not isinstance(view, dict):
        return None
    if view.get("approvers") == 0:
        return PROOF_NOT_SUPPLIED + "."
    if view.get("hardware_verified_approvers", 0) < view.get("approvers", 0):
        return f"{SIGNATURE_VERIFIED}; {HARDWARE_UNPROVEN}."
    return None
