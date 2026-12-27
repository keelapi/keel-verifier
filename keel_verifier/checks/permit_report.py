"""Building the report for a permit."""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone
from dataclasses import replace

import rfc8785

from keel_verifier.semantics import PERMIT_DECISION_ID, RELEASED_ARTIFACT_HASHES
from keel_verifier.checks.constants import (
    _SIGNED_KEY_MANIFEST_TRUST_ROOT,
    _UNAUTHENTICATED_KEY_LIST,
    UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE,
    SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS,
    PERMIT_BINDING_SIGNING_PURPOSE,
    PERMIT_DECISION_CLAIM_NAME,
    PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    SUPPORTED_CO_SIGNATURE_PROFILES,
    TSA_CHAIN_VALIDATED,
)
from keel_verifier.checks.documents import _parse_iso_or_none, _prefixed_sha256
from keel_verifier.checks.signatures import _verify_ed25519, _binding_key_id_from_public_key
from keel_verifier.checks.key_trust import (
    _load_key_manifest,
    _resolve_from_manifest,
    _resolve_trust_key,
    _cached_key_manifest_source,
    _key_manifest_source_for_args,
    _permit_historical_key_eligible,
)
from keel_verifier.checks.claims import _permit_claim
from keel_verifier.checks.tsa import (
    _load_tsa_trust_bundle,
    _extract_rfc3161_token_details,
    _verify_tsa_receipt_authenticity_openssl,
)
from keel_verifier.checks.key_status import _key_status_manifest_hash_from_payload
from keel_verifier.checks.permit_decision import (
    _permit_decision_resource_attributes,
    _adjudicate_permit_decision_v1,
    _adjudicate_permit_review_transition_v1,
)
from keel_verifier.checks.co_signature import (
    _co_signature_evidence_entries,
    _find_co_signer_key_entry,
    _co_signature_claim_from_document,
    _adjudicate_permit_co_signature_quorum_v1,
)
from keel_verifier.checks.export_report import (
    _standing_approval_permit_view,
    _permit_decision_context_view,
    _export_report,
)
from keel_verifier.checks.revocation import _adjudicate_permit_revoked_v1
from keel_verifier.checks.permit_v2_slots import (
    PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
    _permit_v2_permit_id,
    _permit_v2_signed_payload,
    _adjudicate_permit_operator_approval_v2,
)


def _evidence_trust_label(args):
    if getattr(args, "expected_public_key", None):
        return "--expected-public-key (pinned)"
    if getattr(args, "self_attested", False):
        return "self-attested (development only)"
    if _UNAUTHENTICATED_KEY_LIST.get():
        return f"{UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE} (anyone can make one)"
    root = _SIGNED_KEY_MANIFEST_TRUST_ROOT.get()
    explicit = getattr(args, "key_manifest", None) or getattr(args, "key_manifest_url", None)
    if explicit:
        pinned_by = f"pinned by your trust root {root}" if root else "pinned by the built-in trust root"
        return f"key manifest {explicit}, {pinned_by}"
    if root:
        return f"trust root you supplied: {root} (not Keel's built-in one)"
    return (
        "cached trust root"
        if _cached_key_manifest_source()
        else "built-in trust root (Keel production trust root)"
    )


_EVIDENCE_VERDICT_BY_REASON = {
    "BUNDLE_SIGNATURE_MISSING": "TAMPERED",
    "APPROVAL_SIGNER_UNTRUSTED": "UNTRUSTED SIGNER",
    "BUNDLE_SIGNER_KEY_MISMATCH": "UNTRUSTED SIGNER",
    "BUNDLE_SIGNER_UNTRUSTED": "UNTRUSTED SIGNER",
    "CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED": "UNTRUSTED SIGNER",
    "PERMIT_DECISION_KEY_ID_MISMATCH": "UNTRUSTED SIGNER",
    "PERMIT_DECISION_TRUST_ROOT_UNRESOLVABLE": "UNTRUSTED SIGNER",
    "PERMIT_DECISION_UNTRUSTED_KEY": "UNTRUSTED SIGNER",
    "PERMIT_REVIEW_TRANSITION_TRUST_ROOT_UNRESOLVABLE": "UNTRUSTED SIGNER",
    "PERMIT_REVOKED_TRUST_ROOT_UNRESOLVABLE": "UNTRUSTED SIGNER",
    "TRUST_ROOT_UNRESOLVABLE": "UNTRUSTED SIGNER",
    "BUNDLE_SCHEMA_UNSUPPORTED": "UNSUPPORTED",
    "CHECKPOINT_SCOPE_STATE_GRAMMAR_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_ALGORITHM_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_ASSURANCE_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_CANONICALIZATION_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_MEMBER_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_TARGET_DECISION_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_VERSION_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_TARGET_DECISION_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_VERSION_UNSUPPORTED": "UNSUPPORTED",
    "ENFORCEMENT_PROOF_VERSION_UNSUPPORTED": "UNSUPPORTED",
    "EXPORT_SCOPE_PREDICATE_UNSUPPORTED": "UNSUPPORTED",
    "KEY_STATUS_COMPLETENESS_SCOPE_STATE_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_AUDIT_ATTESTATION_KEY_STATUS_COMPLETENESS_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_CLASSIFICATION_COMPARATOR_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_CONTRACT_PIN_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_COUNTER_SIGNATURE_KEY_STATUS_COMPLETENESS_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_DECISION_UNSUPPORTED_BINDING_VERSION": "UNSUPPORTED",
    "PERMIT_EXACT_ACTION_SIGNED_DECISION_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_EXACT_ACTION_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_EXACT_DECLARED_CLAIM_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_EXACT_REVIEW_TRANSITION_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_EXACT_SIGNED_DECISION_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_FACT_SCHEMA_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_OPERATOR_APPROVAL_KEY_STATUS_COMPLETENESS_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_PROFILE_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_REVOKED_ACTOR_KIND_UNSUPPORTED": "UNSUPPORTED",
}


def _evidence_failure(claims, artifact):
    if artifact.get("unsupported_profile"):
        return "UNSUPPORTED", "PERMIT_PROFILE_UNSUPPORTED"
    failed = [c for c in claims if c.aggregate_verdict != "supported" and c.required]
    if not failed:
        failed = [c for c in claims if c.aggregate_verdict != "supported"]
    for claim in failed:
        code = claim.reason_code or ""
        if code in _EVIDENCE_VERDICT_BY_REASON:
            return _EVIDENCE_VERDICT_BY_REASON[code], code
        if claim.aggregate_verdict == "unverifiable_scope":
            return "UNSUPPORTED", code
        if claim.aggregate_verdict == "disproved":
            return "TAMPERED", code
    return "INCOMPLETE", (failed[0].reason_code if failed else "PERMIT_EVIDENCE_MISSING")


def _permit_key_status(key_source, key_id, issued, explicit_pin):
    status = {"valid_at_issuance": "unknown", "trusted_today": "unknown"}
    if explicit_pin or not key_source:
        # A bare fingerprint has neither a validity window nor a dated status.
        return status
    try:
        entries = _load_key_manifest(key_source)
    except (OSError, ValueError):
        return status
    _, entry, _ = _resolve_from_manifest(
        entries, key_id=key_id, purpose=PERMIT_BINDING_SIGNING_PURPOSE, signing_time=issued
    )
    if entry is None or _binding_key_id_from_public_key(entry["public_key"]) != key_id:
        return status
    if issued and entry.get("valid_from"):
        status["valid_at_issuance"] = (
            "yes" if _permit_historical_key_eligible(entry, issued) else "no"
        )
    today = datetime.now(timezone.utc)
    if entry.get("status") in {"active", "retired", "revoked", "compromised"}:
        trusted = entry["status"] == "active" and _permit_historical_key_eligible(entry, today)
        status["trusted_today"] = "yes" if trusted else "no"
    return status


def _permit_decision_timestamp(row, decision, ca_bundle, integrity, dispatch_time, receipt_times):
    from keel_verifier.approval_evidence import require

    require(
        row.get("decision_hash") == "sha256:" + decision["binding_canonical_hash"],
        "TAMPERED",
        "TIMESTAMP_DECISION_MISMATCH",
        "Timestamp cites a different signed decision.",
    )
    signature = base64.b64decode(
        decision["binding_signature"].removeprefix("ed25519:"), validate=True
    )
    imprint = hashlib.sha256(signature).hexdigest()
    checked = _verify_tsa_receipt_authenticity_openssl(
        row,
        imprint,
        ca_bundle_path=ca_bundle,
        trust_bundle=None if ca_bundle else _load_tsa_trust_bundle(),
    )
    integrity["timestamp"] = checked
    if checked["reason_code"] == "not_validated_unsupported_openssl_runtime":
        require(
            False, "UNSUPPORTED", "TIMESTAMP_RUNTIME", "RFC 3161 verification requires OpenSSL 3."
        )
    # With an explicitly supplied CA the existing verifier validates CMS, chain,
    # EKU, imprint and certificate validity at genTime. Its CRL status remains unknown.
    authenticated = checked["tsa_chain_validation"] == TSA_CHAIN_VALIDATED or (
        ca_bundle
        and checked["reason_code"] == "not_validated_release_pinned_revocation_unavailable"
    )
    if not authenticated:
        failure = checked.get("verification_error") or ""
        unknown_ca = any(
            reason in failure.lower()
            for reason in (
                "unable to get local issuer certificate",
                "unable to get issuer certificate",
                "self-signed certificate",
                "self signed certificate",
            )
        )
        untrusted = unknown_ca or checked["tsa_trust_status"] == "not_validated"
        require(
            False,
            "UNTRUSTED SIGNER" if untrusted else "TAMPERED",
            "TIMESTAMP_UNVERIFIED",
            "The RFC 3161 token did not verify under the selected TSA trust source.",
        )
    details = _extract_rfc3161_token_details(row["receipt_b64"])
    checked["signer"] = details["signer_cert"].subject.rfc4514_string()
    checked["trust_source"] = str(ca_bundle) if ca_bundle else "release-pinned TSA trust bundle"
    issued = _parse_iso_or_none(decision["canonical_payload"]["issued_at"])
    require(
        issued and details["time_upper"] > issued,
        "UNSATISFIED",
        "TIMESTAMP_BEFORE_ISSUANCE",
        "The TSA time precedes the signed issuance time.",
    )
    link = receipt_times.get("decision_timestamp_receipt_hash")
    linked_at = _parse_iso_or_none(receipt_times.get("first_dispatch_at"))
    if link is not None:
        require(
            linked_at and link == "sha256:" + hashlib.sha256(details["token_der"]).hexdigest(),
            "TAMPERED",
            "TIMESTAMP_DISPATCH_LINK",
            "The first dispatch citation does not match the authenticated TSA token.",
        )
    if dispatch_time:
        require(
            dispatch_time >= issued and details["time_lower"] <= dispatch_time,
            "UNSATISFIED",
            "TIMESTAMP_AFTER_DISPATCH",
            "The TSA time follows the first recorded dispatch.",
        )
        if details["time_upper"] <= dispatch_time:
            checked["no_later_than_recorded_dispatch"] = True
            checked["ordering_source"] = "RFC 3161 time and recorded first dispatch"
        elif link is not None and linked_at == dispatch_time:
            checked["no_later_than_recorded_dispatch"] = True
            checked["ordering_source"] = "Attested by Keel at dispatch"
        else:
            checked["ordering_source"] = "indeterminate at TSA precision"


def _permit_revocation_statement(row, payload, key_source, explicit_pin):
    from keel_verifier.approval_evidence import require

    event = row.get("revocation_event")
    require(
        isinstance(event, dict), "INCOMPLETE", "REVOCATION_MISSING", "Missing revocation event."
    )
    key_id, canonical_hash = row.get("issuer_key_id"), row.get("revocation_canonical_hash")
    require(
        isinstance(key_id, str) and isinstance(canonical_hash, str),
        "INCOMPLETE",
        "REVOCATION_FIELDS",
        "The revocation signer or canonical hash is missing.",
    )
    claim = _adjudicate_permit_revoked_v1(
        export_document={
            "project_id": payload["project_id"],
            "permit_id": payload["permit_id"],
            "revocation_event": {"event": event, "canonical_hash": canonical_hash},
        },
        manifest={},
        key_manifest_source=key_source,
        issuer_key_id=key_id,
        expected_public_key=explicit_pin,
    )
    require(
        claim.aggregate_verdict == "supported",
        "UNTRUSTED SIGNER"
        if claim.reason_code == "PERMIT_REVOKED_TRUST_ROOT_UNRESOLVABLE"
        else "TAMPERED",
        claim.reason_code,
        claim.message,
    )
    return {
        "status": "verified",
        "effective_at": event["effective_at"],
        "issuer_key_id": row["issuer_key_id"],
    }


def _check_permit_integrity(body, args, dispatch_time, observed_dispatch, receipt_times, integrity):
    from keel_verifier.approval_evidence import require

    decision = body["permit_decision"]
    payload = decision["canonical_payload"]
    issued = _parse_iso_or_none(payload.get("issued_at"))
    source = _key_manifest_source_for_args(args)
    explicit_pin = (
        getattr(args, "expected_public_key", None) if getattr(args, "core_only", False) else None
    )
    integrity.update(
        decision_key=_permit_key_status(source, payload["binding_key_id"], issued, explicit_pin),
        revocation={"status": "unknown offline"},
        timestamp=None,
    )
    now = datetime.now(timezone.utc)
    expires = _parse_iso_or_none(payload.get("expires_at"))
    usable_now = "unknown offline"
    if issued and issued > now:
        usable_now = "not yet valid"
    elif expires and expires <= now:
        usable_now = "expired"
    elif payload.get("decision") != "allow" or payload.get("is_dry_run"):
        usable_now = "not authorized for dispatch"
    integrity["usable_now"] = usable_now
    rows = body.get("scope_evidence") or []
    for version in ("permit.decision_timestamp.v1", "permit.revoked.v1"):
        matching = [row for row in rows if isinstance(row, dict) and row.get("version") == version]
        require(
            len(matching) <= 1,
            "TAMPERED",
            "DURABLE_EVIDENCE_DUPLICATE",
            "Multiple statements occupy the same durable evidence slot.",
        )
        if not matching:
            continue
        if version == "permit.decision_timestamp.v1":
            _permit_decision_timestamp(
                matching[0],
                decision,
                getattr(args, "tsa_ca_bundle", None),
                integrity,
                dispatch_time,
                receipt_times,
            )
        else:
            revocation = _permit_revocation_statement(matching[0], payload, source, explicit_pin)
            integrity["revocation"] = revocation
            effective = _parse_iso_or_none(revocation["effective_at"])
            if effective <= now:
                integrity["usable_now"] = "revoked"
            require(
                not dispatch_time or dispatch_time < effective,
                "UNSATISFIED",
                "DISPATCH_AFTER_REVOCATION",
                "Recorded dispatch occurred after revocation took effect.",
            )
    stamp = integrity["timestamp"]
    require(
        "decision_timestamp_receipt_hash" not in receipt_times or stamp is not None,
        "INCOMPLETE",
        "TIMESTAMP_MISSING",
        "The first dispatch cites a timestamp whose token is missing.",
    )
    return bool(stamp and (not observed_dispatch or stamp.get("no_later_than_recorded_dispatch")))


def _approval_credentials(body, args, result, decision_claim, grants, required, claims):
    """Adjudicate the Keel-registered credential, then its distinct approver quorum."""
    from keel_verifier.approval_evidence import duration, require

    decision = body["permit_decision"]
    attrs = decision["resource_attributes_json"]
    supplemental = attrs.get("review_transaction_webauthn_requirement_v1")
    native = attrs.get("permit_co_signature_requirement_v1")
    if body.get("profile") not in SUPPORTED_CO_SIGNATURE_PROFILES:
        rows = [
            row
            for row in body.get("scope_evidence", [])
            if isinstance(row, dict) and row.get("version") == "permit.review_webauthn.v1"
        ]
        require(
            len(rows) <= 1,
            "TAMPERED",
            "CREDENTIAL_SLOT_DUPLICATE",
            "Multiple review credential slots were supplied.",
        )
        if rows:
            allowed = {
                "version",
                "key_status_manifest",
                "co_signature_evidence",
                "co_signature_quorum_evidence",
            }
            require(
                not (set(rows[0]) - allowed),
                "UNSUPPORTED",
                "CREDENTIAL_SLOT_FORMAT",
                "Unsupported review credential slot.",
            )
            body = {**body, **{k: v for k, v in rows[0].items() if k != "version"}}
    entries = _co_signature_evidence_entries(body, payload_type=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME)
    quorum = body.get("co_signature_quorum_evidence")
    rule = supplemental if supplemental is not None else native
    if not entries and quorum is None and rule is None:
        return
    if getattr(args, "core_only", False):
        require(
            not rule or not required,
            "INCOMPLETE",
            "CREDENTIAL_ENVELOPE_MISSING",
            "The signed credential requirement needs its authenticated export context.",
        )
        return
    if not entries and not quorum:
        require(
            not rule or not required,
            "INCOMPLETE",
            "CREDENTIAL_APPROVAL_MISSING",
            "The signed credential requirement has no matching approval.",
        )
        return
    require(
        not getattr(args, "self_attested", False),
        "UNTRUSTED SIGNER",
        "CREDENTIAL_ENVELOPE_UNTRUSTED",
        "Credential registration and quorum context need an independently trusted export.",
    )
    manifest = body.get("key_status_manifest")
    require(
        isinstance(manifest, dict),
        "INCOMPLETE",
        "CREDENTIAL_MANIFEST_MISSING",
        "The signed credential registration manifest is absent.",
    )
    require(
        _key_status_manifest_hash_from_payload(manifest) == manifest.get("manifest_hash"),
        "TAMPERED",
        "CREDENTIAL_MANIFEST_HASH",
        "Credential registry content differs from its signed digest.",
    )
    member = _co_signature_claim_from_document(
        export_document=body,
        pack_integrity_verified=True,
        pinned_key_manifest_source=_key_manifest_source_for_args(args),
        claim_name=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
        decision_claim=decision_claim,
        enforce_user_verification=True,
    )

    def checked(claim):
        if not any(existing.name == claim.name for existing in claims):
            claims.append(claim)
        failure = next(
            (subject for subject in claim.subjects if subject.verdict != "supported"), None
        )
        if failure is None and claim.aggregate_verdict == "supported":
            return
        code = failure.reason_code if failure else claim.reason_code
        verdict = {"insufficient_evidence": "INCOMPLETE", "unverifiable_scope": "UNSUPPORTED"}.get(
            claim.aggregate_verdict, "TAMPERED"
        )
        if code in {
            "CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED",
            "CO_SIGNATURE_KEY_NOT_TRUSTED",
            "CO_SIGNATURE_KEY_NOT_VALID",
        }:
            verdict = "UNTRUSTED SIGNER"
        if code and any(
            word in code for word in ("DUPLICATE", "INELIGIBLE", "SEPARATION", "TIMEOUT")
        ):
            verdict = "UNSATISFIED"
        require(False, verdict, code, failure.message if failure else claim.message)

    checked(member)
    tenant = attrs.get("tenant_id", decision["canonical_payload"].get("org_id"))
    if supplemental is None and not tenant:
        tenant = decision["canonical_payload"].get("project_id")
    require(
        tenant and manifest.get("account_id") == tenant,
        "TAMPERED",
        "CREDENTIAL_TENANT",
        "The signed credential registry belongs to a different tenant.",
    )
    result["credential_approval"] = {
        "signatures": len(member.subjects),
        "quorum": 0,
        "provenance": "Signed by credential (WebAuthn)",
    }
    if not quorum and rule is None:
        if "approval_requirement" not in attrs:
            result["credential_approval"]["quorum_status"] = "not established for this permit version"
        return
    # Adjudicate the review-only alias using precisely the native requirement check.
    # The original signed attributes have already been verified against this decision.
    require(
        decision["canonical_payload"].get("resource_attributes_canonical_hash"),
        "INCOMPLETE",
        "CREDENTIAL_REQUIREMENT_UNBOUND",
        "This binding version does not authenticate the credential policy.",
    )
    document = body
    if supplemental is not None:
        require(
            native is None or native == supplemental,
            "TAMPERED",
            "CREDENTIAL_REQUIREMENT_CONFLICT",
            "Signed review and authority credential requirements disagree.",
        )
        document = {
            **body,
            "permit_decision": {
                **decision,
                "resource_attributes_json": {
                    **attrs,
                    "permit_co_signature_requirement_v1": supplemental,
                },
            },
        }
    pending = quorum is None and supplemental is not None
    native_methods = (result.get("requirement") or {}).get("auth", {}).get("methods", [])
    hardware = "webauthn_hardware" in native_methods
    if pending:
        require(
            not required and decision["canonical_payload"]["decision"] == "challenge",
            "INCOMPLETE",
            "CREDENTIAL_QUORUM_MISSING",
            "A completed approval needs its signed credential quorum evidence.",
        )
        quorum_rule = supplemental.get("requirement")
        require(
            isinstance(quorum_rule, dict)
            and supplemental.get("requirement_canonicalization") == "rfc8785"
            and supplemental.get("requirement_digest")
            == _prefixed_sha256(rfc8785.dumps(quorum_rule))
            and quorum_rule.get("type") == "require_co_signature"
            and quorum_rule.get("phase") == "pre_execution"
            and quorum_rule.get("role") == "approver"
            and type(quorum_rule.get("min_approvals")) is int
            and quorum_rule["min_approvals"] > 0
            and type(quorum_rule.get("timeout_seconds")) is int
            and quorum_rule["timeout_seconds"] > 0,
            "TAMPERED",
            "CREDENTIAL_PENDING_POLICY",
            "Pending votes do not match a signed approval policy.",
        )
        require(
            quorum_rule.get("min_assurance", "any") == "any"
            and not quorum_rule.get("allowed_aaguids"),
            "UNSUPPORTED",
            "CO_SIGNATURE_QUORUM_ASSURANCE_UNSUPPORTED",
            "Hardware-attested credential eligibility is outside native quorum v1.",
        )
        require(
            0 < len(entries) < quorum_rule["min_approvals"],
            "INCOMPLETE",
            "CREDENTIAL_QUORUM_MISSING",
            "A complete set of votes needs its credential quorum evidence.",
        )
        issued = _parse_iso_or_none(decision["canonical_payload"]["issued_at"])
        for entry in entries:
            claim = entry["claim"]
            signed = _parse_iso_or_none(claim["signed_at"])
            require(
                claim["role"] == "approver"
                and issued
                and signed
                and 0 <= (signed - issued).total_seconds() <= quorum_rule["timeout_seconds"],
                "UNSATISFIED",
                "CREDENTIAL_PENDING_VOTE",
                "The credential vote is ineligible or outside the signed review period.",
            )
        references = {
            (e["claim"]["co_signer_id"], _prefixed_sha256(rfc8785.dumps(e["claim"])))
            for e in entries
        }
    else:
        checked(
            _adjudicate_permit_co_signature_quorum_v1(
                export_document=document, decision_claim=decision_claim, member_claim=member,
            )
        )
        quorum_rule = quorum["requirement"]
        if quorum_rule["role"] != "approver":
            result["credential_approval"]["role"] = "witness"
            return
        references = {
            (ref["co_signer_id"], ref["claim_digest"]) for ref in quorum["co_signature_refs"]
        }
    counted = {signer for signer, _ in references}
    linked = set()
    distinct_keys = set()
    if native is not None and supplemental is None and result.get("requirement"):
        approval = result["requirement"]
        require(
            not approval["threshold"] or bool(
                {"webauthn_passkey", "webauthn_hardware"}.intersection(native_methods)
            ),
            "UNSATISFIED", "CREDENTIAL_METHOD_INELIGIBLE",
            "The signed requirement does not allow these credential approvals.",
        )
        require(
            "not_requester" not in approval["separation_of_duties"]
            or quorum_rule.get("separation_of_duties") is True,
            "UNSATISFIED", "CREDENTIAL_SEPARATION_MISSING",
            "The credential policy does not enforce the signed requester separation rule.",
        )
        require(
            quorum_rule["timeout_seconds"] <= duration(approval["timeout"]).total_seconds(),
            "UNSATISFIED", "CREDENTIAL_TIMEOUT_MISMATCH",
            "The credential policy exceeds the signed approval window.",
        )
    if supplemental is not None:
        approved = {
            row["approver"]["principal_id"]: row["eligibility"]["group"]
            for row in grants.values()
            if row["decision"] == "approve"
        }
        selectors = quorum_rule.get("signer_set")
        require(
            isinstance(selectors, list) and selectors,
            "INCOMPLETE",
            "CREDENTIAL_SELECTOR_MISSING",
            "The signed supplemental review policy must identify eligible signers.",
        )
        for entry in entries:
            claim = entry["claim"]
            if (claim["co_signer_id"], _prefixed_sha256(rfc8785.dumps(claim))) not in references:
                continue
            key = _find_co_signer_key_entry(
                manifest, key_id=claim["key_id"], co_signer_id=claim["co_signer_id"]
            )
            meta = key.get("metadata") or {}
            principal = meta.get("reviewer_principal_id")
            require(
                key["account_id"] == tenant and key["public_key_cose"] not in distinct_keys,
                "UNSATISFIED",
                "CREDENTIAL_REGISTRATION_SCOPE",
                "Distinct eligible signers require distinct registered keys in this tenant.",
            )
            distinct_keys.add(key["public_key_cose"])
            require(
                meta.get("project_id") == decision["canonical_payload"]["project_id"]
                and principal in approved,
                "UNSATISFIED",
                "CREDENTIAL_REVIEWER_MISMATCH",
                "Credential registration does not match an eligible signed approval in this project.",
            )
            require(
                any(
                    selector == {"group": approved[principal]}
                    or selector == {"user_id": claim["co_signer_id"]}
                    for selector in selectors
                ),
                "UNSATISFIED",
                "CREDENTIAL_SELECTOR_MISMATCH",
                "The registered signer and recorded eligibility do not satisfy the signed credential selector.",
            )
            if quorum_rule.get("separation_of_duties"):
                requester = attrs.get("requester_principal_id")
                require(
                    requester,
                    "INCOMPLETE",
                    "CREDENTIAL_REQUESTER_MISSING",
                    "The signed requester identity is missing.",
                )
                require(
                    principal != requester,
                    "UNSATISFIED",
                    "CREDENTIAL_REQUESTER_APPROVED",
                    "The registered requester cannot count toward a separated credential quorum.",
                )
            require(
                principal not in linked,
                "UNSATISFIED",
                "CREDENTIAL_REVIEWER_DUPLICATE",
                "Multiple credentials cannot count the same approving principal twice.",
            )
            linked.add(principal)
    proof = result["credential_approval"]
    minimum = quorum_rule["min_approvals"]
    if pending:
        require(
            len(counted) == len(entries),
            "UNSATISFIED",
            "CREDENTIAL_REVIEWER_DUPLICATE",
            "A signer cannot contribute two pending votes.",
        )
        proof.update(
            pending_votes=len(counted),
            required_quorum=minimum,
            role="approver",
            eligibility_provenance="Attested by Keel",
            linked_principals=sorted(linked),
        )
        return
    if minimum == "all":
        minimum = len(quorum["eligible_co_signer_ids"])
    elif isinstance(minimum, dict):
        minimum = minimum["n"]
    proof.update(
        quorum=len(counted),
        required_quorum=minimum,
        eligibility_provenance="Attested by Keel",
        role="approver",
        linked_principals=sorted(linked),
    )
    result["verified_assurance"]["phishing_resistant"] = bool(counted)
    if hardware and quorum_rule.get("min_assurance") == "hardware_attested":
        result["verified_assurance"]["hardware_key"] = bool(counted)
    result["verified_assurance"]["quorum"] = max(
        len(counted), result["verified_assurance"]["quorum"]
    )


def _approval_key_or_transition(body, args, result, claims):
    from keel_verifier.approval_evidence import duration, require

    requirement = result.get("requirement") or {}
    if not requirement.get("threshold") or getattr(args, "core_only", False):
        return
    methods = requirement["auth"]["methods"]
    eligible = requirement["eligible"]
    decision = body["permit_decision"]["canonical_payload"]
    trust = _key_manifest_source_for_args(args)
    if "keel_operator_key" in methods:
        slots = [
            row for row in body.get("scope_evidence", [])
            if isinstance(row, dict) and row.get("version") == "permit.operator_approval.v2"
            and isinstance(row.get("permit"), dict)
        ]
        if slots:
            require(not getattr(args, "self_attested", False), "UNTRUSTED SIGNER",
                    "OPERATOR_APPROVAL_UNTRUSTED", "Operator evidence requires a trusted export.")
            require(len(slots) == 1, "TAMPERED", "OPERATOR_APPROVAL_DUPLICATE",
                    "Multiple operator approval slots were supplied.")
            scope = slots[0]
            permit = scope["permit"]
            slot = permit.get("operator_approval")
            require(isinstance(slot, dict), "INCOMPLETE", "OPERATOR_APPROVAL_MISSING",
                    "The operator approval signature slot is missing.")
            binding = body["permit_decision"]
            tenant = binding["resource_attributes_json"]["tenant_id"]
            terms, _, _ = _permit_v2_signed_payload(
                export_document=body, permit=permit, slot=slot,
                spec=PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
            )
            encoded_signature = binding["binding_signature"].removeprefix("ed25519:")
            signature = base64.b64decode(encoded_signature, validate=True)
            principal = slot.get("signer_id")
            issued = _parse_iso_or_none(decision["issued_at"])
            expires = _parse_iso_or_none(decision["expires_at"])
            approved = _parse_iso_or_none(slot.get("signed_at"))
            require(
                terms and len(signature) == 64
                and _permit_v2_permit_id(permit) == decision["permit_id"]
                and permit.get("account_id") == tenant
                and terms.get("permit_canonical_hash") == binding["binding_canonical_hash"]
                and terms.get("issuer_signature_hash") == hashlib.sha256(signature).hexdigest()
                and principal and (
                    principal == eligible.get("principal_id")
                    or (eligible.get("operator_registry") is True and "principal_id" not in eligible)
                )
                and issued and expires and approved and issued <= approved < expires
                and approved - issued <= duration(requirement["timeout"]),
                "UNSATISFIED", "OPERATOR_APPROVAL_INELIGIBLE",
                "The operator approval does not match the signed permit and eligible principal.",
            )
            claim = _adjudicate_permit_operator_approval_v2(
                export_document={**body, "permit": permit}, manifest={}, key_manifest_source=trust,
                key_status_manifest=scope.get("key_status_manifest"),
                key_status_sidecar=scope.get("checkpoint_scope_state"),
                key_status_checkpoint=scope.get("integrity_checkpoint"),
                pinned_key_manifest_source=getattr(args, "trust_root", None),
            )
            claims.append(claim)
            require(
                claim.aggregate_verdict == "supported",
                "TAMPERED" if claim.aggregate_verdict == "disproved" else "INCOMPLETE",
                claim.reason_code, claim.message,
            )
            _record_keel_approval(result, "keel_operator_key", principal)
    if "keel_review" in methods:
        # keel_review is one way to meet the signed quorum, not a rule over
        # every transition. When signed IdP or credential approvals already
        # meet it (a review-sheet approval), the Keel transition is not the
        # approval and is not judged as one. Below quorum it must qualify.
        if result["verified_assurance"]["quorum"] >= requirement["threshold"]:
            return
        transition = body.get("review_transition") or {}
        event = transition.get("signed_event") or {}
        if event.get("to_decision") != "allow":
            return
        require(not getattr(args, "self_attested", False), "UNTRUSTED SIGNER",
                "REVIEW_TRANSITION_UNTRUSTED", "Review evidence requires a trusted export.")
        claim = next(
            (c for c in claims if c.name == PERMIT_REVIEW_TRANSITION_CLAIM_NAME),
            None,
        )
        if claim is None:
            claim = _adjudicate_permit_review_transition_v1(
                export_document=body, key_manifest_source=trust,
            )
            claims.append(claim)
        require(claim.aggregate_verdict == "supported", "TAMPERED", claim.reason_code,
                claim.message)
        issued = _parse_iso_or_none(decision["issued_at"])
        expires = _parse_iso_or_none(decision["expires_at"])
        approved = _parse_iso_or_none(event.get("decision_at"))
        require(
            decision["decision"] == event.get("from_decision") == "challenge"
            and event.get("event_type") == "permit.challenge_approved"
            and event.get("permit_id") == decision["permit_id"]
            and event.get("project_id") == decision["project_id"]
            and event.get("actor_kind") == "user"
            and isinstance(event.get("actor_id"), str) and event["actor_id"]
            and (not eligible.get("principal_id") or eligible["principal_id"] == event["actor_id"])
            and issued and approved and expires and issued <= approved <= expires
            and approved - issued <= duration(requirement["timeout"]),
            "UNSATISFIED", "REVIEW_TRANSITION_INELIGIBLE",
            "The Keel review approval falls outside the signed permit or review requirement.",
        )
        _record_keel_approval(result, "keel_review", event["actor_id"])


def _record_keel_approval(result, method, principal):
    result["keel_approval"] = {
        "method": method,
        "principal_id": principal,
        "provenance": "Attested by Keel",
    }
    result["verified_assurance"]["quorum"] = max(1, result["verified_assurance"]["quorum"])


def _verify_native_review_parent(body, args, claims, nonce_digests):
    from keel_verifier.approval_evidence import EvidenceError, require
    from keel_verifier.native_action import verify_native_action_attribute

    scopes = [
        row for row in body.get("scope_evidence", [])
        if isinstance(row, dict) and row.get("version") == "permit.native_review_parent.v1"
    ]
    require(len(scopes) == 1, "INCOMPLETE", "REVIEWED_PERMIT_MISSING",
            "The signed successor cites a reviewed Permit whose proof is absent or ambiguous.")
    require(not getattr(args, "self_attested", False), "UNTRUSTED SIGNER",
            "REVIEW_PARENT_UNTRUSTED", "The review proof requires a trusted export.")
    parent = scopes[0]["reviewed_permit"]
    child_decision = body["permit_decision"]
    child_attrs = child_decision["resource_attributes_json"]
    child_payload = child_decision["canonical_payload"]
    parent_decision = parent["permit_decision"]
    parent_attrs = parent_decision["resource_attributes_json"]
    parent_payload = parent_decision["canonical_payload"]
    checked = _adjudicate_permit_decision_v1(
        export_document=parent, key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(checked)
    require(checked.aggregate_verdict == "supported", "TAMPERED",
            checked.reason_code, checked.message)
    citation = child_attrs["mcp_review_resume_v1"]
    inputs = child_payload["constraints"].get("native_decision_inputs_v1") or {}
    event = parent["review_transition"]["signed_event"]
    require(
        child_payload["decision"] == "allow"
        and parent_payload["decision"] == "challenge"
        and child_payload.get("provider") == parent_payload.get("provider") == "mcp"
        and child_payload["permit_id"] != parent_payload["permit_id"] == citation.get("reviewed_permit_id")
        and child_payload["project_id"] == parent_payload["project_id"]
        and child_payload.get("org_id") == parent_payload.get("org_id")
        and child_payload["constraints"].get("mcp_review_resume_v1") == citation
        and parent_attrs["native_action"] == child_attrs["native_action"]
        and verify_native_action_attribute(child_attrs["native_action"]) == inputs.get("action_binding_hash")
        and event.get("to_decision") == "allow"
        and event.get("permit_id") == parent_payload["permit_id"]
        and event.get("project_id") == parent_payload["project_id"]
        and _parse_iso_or_none(event["decision_at"]) <= _parse_iso_or_none(child_payload["issued_at"]),
        "TAMPERED", "NATIVE_REVIEW_PARENT_BINDING",
        "The reviewed Permit does not certify the cited native action.",
    )
    transition = _adjudicate_permit_review_transition_v1(
        export_document=parent, key_manifest_source=_key_manifest_source_for_args(args),
    )
    require(transition.aggregate_verdict == "supported", "TAMPERED",
            transition.reason_code, transition.message)
    checked_claims = [checked, transition]
    artifact = {}
    error = _apply_approval_evidence(
        parent, args, artifact, checked_claims, approval_needed=True,
        parent_verified=True, check_idp=False, nonce_digests=nonce_digests,
    )
    claims.extend(checked_claims[1:])
    if error:
        raise EvidenceError(artifact["evidence_verdict"], artifact["reason_code"], error)
    return artifact["permit_evidence"]


def _apply_approval_evidence(
    body,
    args,
    artifact,
    claims,
    *,
    approval_needed=None,
    parent_verified=False,
    check_idp=True,
    nonce_digests=None,
    reviewed_evidence=None,
):
    from keel_verifier.approval_evidence import EvidenceError, evaluate, require
    from keel_verifier.permit_exact_v2 import _signed_maximum_uses

    decision_claim = next((c for c in claims if c.name == PERMIT_DECISION_CLAIM_NAME), None)
    if decision_claim is None or decision_claim.aggregate_verdict != "supported":
        artifact["evidence_verdict"], artifact["reason_code"] = _evidence_failure(claims, artifact)
        return "The decision signature could not be verified."
    core = bool(getattr(args, "core_only", False))
    key_source = _key_manifest_source_for_args(args)

    def verify_statement(row, signed_at):
        key, _, _ = _resolve_trust_key(
            artifact_pub=None,
            artifact_key_id=row.get("issuer_key_id"),
            purpose=PERMIT_BINDING_SIGNING_PURPOSE,
            expected_public_key=getattr(args, "expected_public_key", None) if core else None,
            public_key_url=None,
            key_manifest_source=key_source,
            signing_time=signed_at,
        )
        require(
            key and _binding_key_id_from_public_key(key) == row.get("issuer_key_id"),
            "UNTRUSTED SIGNER",
            "APPROVAL_SIGNER_UNTRUSTED",
            "Approval signing key is outside the trusted manifest or pin.",
        )
        require(
            _verify_ed25519(key, row["canonical_hash"].encode("ascii"), row["signature"]),
            "TAMPERED",
            "APPROVAL_SIGNATURE",
            "Approval signature is invalid.",
        )

    permit = body["permit_decision"]
    payload = permit.get("canonical_payload", {})
    attrs, _ = _permit_decision_resource_attributes(permit)
    attrs = attrs or {}
    # Older native bindings serialize this object as a JSON string.
    body = {**body, "permit_decision": {**permit, "resource_attributes_json": attrs}}
    bounded_ok = any(
        c.name == "permit.bounded_use.v1" and c.aggregate_verdict == "supported" for c in claims
    )
    transitions = body.get("bounded_use_transitions", []) if not core else []
    if approval_needed is None and not core:
        final_choice = (artifact.get("permit") or {}).get("decision")
        if final_choice in ("allow", "deny", "challenge", "throttle"):
            approval_needed = final_choice == "allow"
    # The outer signature attests to its receipt. Stronger claims depend on their own checks.
    receipt = body.get("permit_receipt", {}) if not core else {}
    result_digests = receipt.get("result_digests") if isinstance(receipt, dict) else None
    if not isinstance(result_digests, dict):
        result_digests = {}
    times = receipt.get("timestamps") if isinstance(receipt, dict) else None
    dispatch_time = times.get("first_dispatch_at") if isinstance(times, dict) else None
    if bounded_ok and transitions:
        dispatch_times = [dispatch_time] + [
            row.get("occurred_at")
            for row in transitions
            if isinstance(row, dict) and row.get("dispatch_id")
        ]
        recorded = [
            (parsed, value) for value in dispatch_times if (parsed := _parse_iso_or_none(value))
        ]
        dispatch_time = min(recorded)[1] if recorded else None
    responded = bool(body.get("provider_receipts")) and not core
    dispatch = not core and (
        bool(
            transitions
            and bounded_ok
            and any(isinstance(t, dict) and t.get("dispatch_id") for t in transitions)
        )
        or bool(_parse_iso_or_none(dispatch_time))
        or bool(result_digests.get("provider_response_digest_v1"))
        or responded
    )
    artifact["evidence_mode"] = "core-only" if core else "full"
    evidence = {}

    def approval_checks(result, rows, required):
        from keel_verifier.review_key_vote import adjudicate as review_key_votes

        _approval_credentials(body, args, result, decision_claim, rows, required or dispatch, claims)
        review_key_votes(
            body, args, result, verify_signature=verify_statement,
            parent=reviewed_approval or reviewed_evidence,
        )
        _approval_key_or_transition(body, args, result, claims)

    try:
        reviewed_approval = None
        if not core and body.get("permit_id") and payload["permit_id"] != body["permit_id"]:
            raise EvidenceError(
                "TAMPERED",
                "PERMIT_ID_BINDING",
                "Exported Permit ID differs from its signed decision.",
            )
        if (
            "approval_requirement" in attrs
            and isinstance(attrs.get("mcp_review_resume_v1"), dict)
            and not parent_verified
        ):
            require(
                not core and isinstance(attrs.get("native_action"), dict),
                "INCOMPLETE", "REVIEWED_PERMIT_MISSING",
                "The signed successor cites a reviewed Permit whose proof is absent.",
            )
            if nonce_digests is None:
                nonce_digests = set()
            reviewed_approval = _verify_native_review_parent(body, args, claims, nonce_digests)
        evidence = evaluate(
            body,
            verify_signature=verify_statement,
            check_integrity=lambda integrity: _check_permit_integrity(
                body,
                args,
                _parse_iso_or_none(dispatch_time),
                dispatch,
                times if isinstance(times, dict) else {},
                integrity,
            ),
            check_credentials=approval_checks,
            customer_profile=getattr(args, "customer_profile", None),
            idp_records=getattr(args, "okta_records", None) if check_idp else None,
            compare_customer_profile=not parent_verified,
            external=getattr(args, "openings", None),
            core_only=core,
            observed_dispatch=dispatch,
            approval_needed=approval_needed,
            nonce_digests=nonce_digests,
            result=evidence,
        )
        if reviewed_approval is not None:
            evidence["reviewed_approval"] = reviewed_approval
        artifact["evidence_verdict"] = "VERIFIED"

        verdict, code, message = (
            "supported",
            "APPROVAL_REQUIREMENT_CHECKED",
            "Signed approval requirement checked against the review evidence.",
        )
    except EvidenceError as exc:
        artifact["evidence_verdict"], artifact["reason_code"] = exc.verdict, exc.code
        verdict = (
            "insufficient_evidence"
            if exc.verdict in ("INCOMPLETE", "UNTRUSTED SIGNER")
            else "unverifiable_scope"
            if exc.verdict == "UNSUPPORTED"
            else "disproved"
        )
        code, message = exc.code, str(exc)
    except (ValueError, TypeError, KeyError, OverflowError, AttributeError, RecursionError):
        artifact["evidence_verdict"], artifact["reason_code"] = (
            "INCOMPLETE",
            "APPROVAL_EVIDENCE_MALFORMED",
        )
        verdict, code, message = (
            "insufficient_evidence",
            "APPROVAL_EVIDENCE_MALFORMED",
            "Signed approval evidence is malformed.",
        )
    if evidence:
        evidence["execution"] = {
            "recorded_dispatch": dispatch,
            "first_dispatch_at": dispatch_time,
            "use_count": len(transitions) if bounded_ok else None,
            "provider_states": [
                r["state"]
                for r in ([] if core else body.get("provider_receipts", []))
                if isinstance(r, dict) and isinstance(r.get("state"), str)
            ],
            "response_digest": result_digests.get("provider_response_digest_v1")
            if not core
            else None,
            "closure_status": result_digests.get("closure_status") if not core else None,
        }
        issued = _parse_iso_or_none(payload.get("issued_at"))
        expires = _parse_iso_or_none(payload.get("expires_at"))
        dispatched = _parse_iso_or_none(dispatch_time)
        if issued and expires and dispatched:
            evidence["execution"]["within_validity"] = issued <= dispatched <= expires
        if not core and (artifact.get("permit") or {}).get("decision"):
            evidence["decision"]["decision"] = artifact["permit"]["decision"]
        evidence["max_uses"] = _signed_maximum_uses(payload)
        for field in ("policy_name", "rule_text"):
            if isinstance(attrs.get(field), str) and payload.get(
                "resource_attributes_canonical_hash"
            ):
                evidence["decision"][field] = attrs[field]
        citation = attrs.get("mcp_review_resume_v1")
        if isinstance(citation, dict):
            evidence["decision"]["reviewed_permit_id"] = citation.get("reviewed_permit_id")
        artifact["permit_evidence"] = evidence
    if verdict == "supported" and "approval_requirement" not in attrs:
        return None
    claim = _permit_claim(
        "permit.idp_approval.v1",
        subject_type="approval_requirement",
        subject_id=payload.get("permit_id"),
        verdict=verdict,
        reason_code=code,
        message=message,
        evidence=["body.permit_decision", "body.scope_evidence"],
    )
    claims.append(
        replace(
            claim,
            semantics=[
                {"id": PERMIT_DECISION_ID, "hash": RELEASED_ARTIFACT_HASHES[PERMIT_DECISION_ID]}
            ],
        )
    )
    return None if verdict == "supported" else message


def _core_permit_report(args, bundle, artifact):
    from keel_verifier.approval_evidence import EvidenceError, require
    from keel_verifier.permit_exact_v2 import SUPPORTED_PROFILES
    from keel_verifier.permit_presentation import resolve_permit_presentation

    artifact.update(
        kind="permit_exact", evidence_mode="core-only", evidence_trust=_evidence_trust_label(args)
    )
    claims = []
    error = None
    try:
        require(
            isinstance(bundle, dict)
            and bundle.get("schema_version") in SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS,
            "UNSUPPORTED",
            "BUNDLE_SCHEMA_UNSUPPORTED",
            "Unknown core container schema.",
        )
        body = bundle.get("body")
        require(
            isinstance(body, dict) and body.get("profile") in SUPPORTED_PROFILES,
            "UNSUPPORTED",
            "PERMIT_PROFILE_UNSUPPORTED",
            "Unsupported core Permit profile.",
        )
        decision = body.get("permit_decision")
        require(
            isinstance(decision, dict),
            "INCOMPLETE",
            "PERMIT_DECISION_EVIDENCE_MISSING",
            "Missing independently signed decision.",
        )
        claim = _adjudicate_permit_decision_v1(
            export_document={"permit_decision": decision},
            key_manifest_source=_key_manifest_source_for_args(args),
            expected_public_key=getattr(args, "expected_public_key", None),
        )
        claims.append(claim)
        error = _apply_approval_evidence(body, args, artifact, claims)
        if not error:
            attrs, _ = _permit_decision_resource_attributes(decision)
            attrs = attrs or {}
            binding = attrs.get("permit_semantic_binding_v2")
            if isinstance(binding, dict):
                selected = resolve_permit_presentation(binding)
                require(
                    selected.get("resolution") != "historical_or_unavailable_registry",
                    "UNSUPPORTED",
                    "SEMANTIC_REGISTRY_PIN",
                    "The signed selector registry pin could not be resolved.",
                )
            from keel_verifier.permit_exact_v2 import core_safe_facts

            artifact["permit"] = {
                "semantic_binding": binding,
                "authorization_facts": core_safe_facts(
                    binding, attrs.get("permit_authorization_facts_v1", {})
                ),
            }
            coverage = _standing_approval_permit_view({"permit_decision": decision})
            if coverage is not None:
                artifact["permit"]["standing_approval"] = coverage
            canonical = decision.get("canonical_payload")
            if claim.aggregate_verdict == "supported" and isinstance(canonical, dict):
                artifact["permit"]["decision_context"] = _permit_decision_context_view(canonical)
    except EvidenceError as exc:
        artifact.update(evidence_verdict=exc.verdict, reason_code=exc.code)
        error = str(exc)
    return _export_report(
        ok=not error, exit_code=int(bool(error)), artifact=artifact, claims=claims, error=error
    )
