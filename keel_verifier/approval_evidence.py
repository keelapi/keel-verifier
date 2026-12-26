"""Verification of signed AI Permit approval requirements, statements and openings."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from datetime import datetime, timedelta
from pathlib import Path

import rfc8785

from keel_verifier import strict_json
from keel_verifier.canonical.permit_binding import (
    canonical_resource_attributes_payload,
    digest_or_no_canonical_form,
)

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
PRINCIPAL = re.compile(r"hmac-sha256:[0-9a-f]{64}")
METHOD = "keel.salted_sha256_jcs.v2"
STATEMENT = "permit.idp_approval.v1"
STATEMENT_V2 = "permit.idp_approval.v2"


class EvidenceError(ValueError):
    def __init__(self, verdict: str, code: str, message: str):
        super().__init__(message)
        self.verdict = verdict
        self.code = code


def require(condition, verdict, code, message):
    if not condition:
        raise EvidenceError(verdict, code, message)


def digest(value):
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def instant(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.utcoffset() is not None:
            return parsed
    except (ValueError, TypeError, AttributeError, OverflowError):
        pass
    raise EvidenceError(
        "INCOMPLETE",
        "APPROVAL_TIME_MISSING",
        "A signed review instant is absent or has no UTC offset.",
    )


def duration(value):
    match = re.fullmatch(
        r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?", str(value)
    )
    require(match, "UNSUPPORTED", "REVIEW_TIMEOUT_FORMAT", "Unsupported review timeout.")
    days, hours, minutes, seconds = [float(item or 0) for item in match.groups()]
    window = timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds)
    require(
        window > timedelta(0), "UNSATISFIED", "REVIEW_TIMEOUT", "Review timeout must be positive."
    )
    return window


def _validate_requirement(req, attrs):
    threshold = req.get("threshold")
    require(
        type(threshold) is int and threshold >= 0,
        "INCOMPLETE",
        "APPROVAL_THRESHOLD",
        "Missing or malformed approval quorum.",
    )
    assurance = attrs.get("assurance_profile")
    require(
        isinstance(assurance, dict),
        "INCOMPLETE",
        "ASSURANCE_MISSING",
        "Signed assurance profile missing.",
    )
    required = assurance.get("required_assurance")
    require(
        isinstance(required, dict)
        and type(required.get("quorum")) is int
        and all(
            type(required.get(k)) is bool
            for k in ("phishing_resistant", "hardware_key", "timestamp")
        )
        and isinstance(assurance.get("provided_evidence"), list),
        "INCOMPLETE",
        "ASSURANCE_FORMAT",
        "Incomplete signed assurance profile.",
    )
    require(
        required["quorum"] == threshold,
        "UNSATISFIED",
        "ASSURANCE_QUORUM_CONFLICT",
        "Signed quorum requirements disagree.",
    )
    if threshold:
        eligible, auth, separation = (
            req.get("eligible"),
            req.get("auth"),
            req.get("separation_of_duties"),
        )
        require(
            isinstance(eligible, dict)
            and isinstance(auth, dict)
            and isinstance(auth.get("methods"), list)
            and bool(auth["methods"])
            and auth.get("mfa") in ("required", "optional")
            and type(auth.get("hardware_key")) is bool
            and isinstance(separation, list)
            and req.get("review_document") in ("required", "optional"),
            "INCOMPLETE",
            "APPROVAL_REQUIREMENT_FORMAT",
            "Incomplete signed approval requirement.",
        )
        require(
            all(
                item in ("distinct_approvers", "not_requester", "distinct_people")
                for item in separation
            ),
            "UNSUPPORTED",
            "APPROVAL_SEPARATION_UNKNOWN",
            "Unknown separation-of-duties rule.",
        )
        # Which registered keys count: absent means a key registered through the
        # company's sign-in. An unknown value is never read as the wider one.
        require(
            "key_registration" not in auth
            or (auth["key_registration"] == "account" and auth["hardware_key"]),
            "UNSUPPORTED",
            "APPROVAL_KEY_REGISTRATION",
            "Unknown security-key registration rule.",
        )
        def present(value):
            return isinstance(value, str) and bool(value.strip())

        for method in auth["methods"]:
            require(present(method), "INCOMPLETE", "APPROVAL_REQUIREMENT_FORMAT",
                    "Missing signed approval method.")
            if method.endswith("_sso"):
                valid = (
                    all(present(eligible.get(k)) for k in ("group", "idp", "idp_issuer"))
                    and method == f"{eligible['idp']}_sso"
                )
            elif method in ("webauthn_passkey", "webauthn_hardware"):
                credential_policy = (
                    attrs.get("review_transaction_webauthn_requirement_v1")
                    or attrs.get("permit_co_signature_requirement_v1")
                )
                rule = credential_policy.get("requirement") if isinstance(credential_policy, dict) else None
                valid = (
                    isinstance(rule, dict)
                    and isinstance(rule.get("signer_set"), list)
                    and bool(rule["signer_set"])
                    and all(
                        isinstance(selector, dict) and len(selector) == 1
                        and all(
                            key in {"group", "user_id", "selector_commitment"} and present(value)
                            for key, value in selector.items()
                        )
                        for selector in rule["signer_set"]
                    )
                )
            elif method == "keel_operator_key":
                valid = (
                    present(eligible.get("principal_id")) or eligible.get("operator_registry") is True
                    # Earlier issuers also advertised the operator flag on SSO reviews.
                    # Their IdP statements can satisfy quorum, independently of that flag.
                    or (present(eligible.get("group")) and any(
                        isinstance(name, str) and name.endswith("_sso") for name in auth["methods"]
                    ))
                )
            elif method == "keel_review":
                valid = present(eligible.get("principal_id")) or present(eligible.get("group"))
            else:
                raise EvidenceError("UNSUPPORTED", "APPROVAL_METHOD", "Unknown approval method.")
            require(valid, "INCOMPLETE", "APPROVAL_REQUIREMENT_FORMAT",
                    f"Incomplete signed approval requirement. Eligibility for {method} is missing.")
        duration(req.get("timeout"))
    return required


def _review_transaction(attrs, payload):
    terms = {
        "tenant_id": attrs["tenant_id"],
        "permit_id": payload["permit_id"],
        "request_fingerprint": payload["request_fingerprint"],
        "reviewed_document_digest": attrs["reviewed_document_digest"],
    }
    if "full_request_hash" in attrs:
        full = attrs["full_request_hash"]
        final = payload.get("final_request_hash")
        require(
            isinstance(full, str)
            and DIGEST.fullmatch(full)
            and "final_request_hash" in payload
            and (final is None or isinstance(final, str) and re.fullmatch(r"[0-9a-f]{64}", final)),
            "INCOMPLETE",
            "REVIEW_REQUEST_HASH",
            "Missing or malformed signed request hash.",
        )
        terms.update(full_request_hash=full, final_request_hash=final)
    return digest(terms)


def _challenge_time(value, *, allow_fraction=False):
    pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    if allow_fraction:
        pattern += r"(?:\.[0-9]{1,6})?"
    if isinstance(value, str) and re.fullmatch(pattern + r"(?:Z|\+00:00)", value):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            pass
    raise EvidenceError("INCOMPLETE", "APPROVAL_CHALLENGE_TIME", "Invalid signed UTC challenge time.")


def _check_challenge_window(row, signed, permit_expiry):
    issued = _challenge_time(row.get("challenge_issued_at"))
    age = signed - issued
    if "challenge_expires_at" in row:
        expires = _challenge_time(row["challenge_expires_at"], allow_fraction=True)
        valid = (
            age >= -timedelta(seconds=30)
            and signed < expires
            and timedelta(0) <= expires - issued <= timedelta(minutes=15)
            and (permit_expiry is None or expires <= instant(permit_expiry))
        )
    else:
        # Previously issued v2 statements signed only the issue time.
        valid = timedelta(0) <= age <= timedelta(seconds=120)
    require(
        valid, "UNSATISFIED", "APPROVAL_CHALLENGE_WINDOW",
        "Approval falls outside the signed challenge validity window.",
    )


def _statement(row, decision, attrs, req, verify_signature, nonce_digests):
    record_hash = row.get("canonical_hash")
    require(
        isinstance(record_hash, str) and isinstance(row.get("signature"), str) and row["signature"],
        "INCOMPLETE",
        "APPROVAL_SIGNATURE_MISSING",
        "Approval statement has no complete signature.",
    )
    require(
        digest({k: v for k, v in row.items() if k not in ("canonical_hash", "signature")})
        == record_hash,
        "TAMPERED",
        "APPROVAL_HASH",
        "Approval statement digest mismatch.",
    )
    require(
        row["signature"].startswith("ed25519:"),
        "UNSUPPORTED",
        "APPROVAL_ALGORITHM",
        "Unsupported approval signature algorithm.",
    )
    signed = instant(row.get("signed_at"))
    verify_signature(row, signed)
    payload = decision["canonical_payload"]
    expected = {
        "permit_decision_hash": decision["binding_canonical_hash"],
        "permit_id": payload["permit_id"],
        "tenant_id": attrs.get("tenant_id"),
        "reviewed_document_digest": attrs.get("reviewed_document_digest"),
        "review_transaction_digest": attrs.get("review_transaction_digest"),
    }
    require(
        all(row.get(k) == v and isinstance(v, str) and v for k, v in expected.items()),
        "TAMPERED",
        "APPROVAL_BINDING",
        "Approval does not bind the signed decision and review transaction.",
    )
    require(
        (row["version"] == STATEMENT_V2) == ("full_request_hash" in attrs),
        "TAMPERED",
        "APPROVAL_BINDING",
        "Approval version does not match the signed review transaction.",
    )
    if row["version"] == STATEMENT_V2:
        nonce = row.get("challenge_nonce_digest")
        require(
            isinstance(nonce, str) and DIGEST.fullmatch(nonce),
            "INCOMPLETE",
            "APPROVAL_NONCE_DIGEST",
            "The signed approval needs a SHA-256 challenge nonce digest.",
        )
        _check_challenge_window(row, signed, payload.get("expires_at"))
        require(
            nonce not in nonce_digests,
            "UNSATISFIED",
            "APPROVAL_NONCE_REUSED",
            f"Approval challenge nonce reused: {nonce}",
        )
        nonce_digests.add(nonce)
    approver, eligibility, sign_in = row.get("approver"), row.get("eligibility"), row.get("sign_in")
    require(
        isinstance(approver, dict)
        and PRINCIPAL.fullmatch(str(approver.get("principal_id", "")))
        and isinstance(row.get("approval_id"), str)
        and bool(row["approval_id"])
        and isinstance(eligibility, dict)
        and isinstance(sign_in, dict)
        and row.get("provenance") == "Attested by Keel"
        and isinstance(eligibility.get("source"), str)
        and bool(eligibility["source"]),
        "INCOMPLETE",
        "APPROVAL_RECORD_MISSING",
        "Approval identity or eligibility evidence is incomplete.",
    )
    display = approver.get("display_commitment")
    require(
        isinstance(display, dict)
        and display.get("method") == METHOD
        and DIGEST.fullmatch(str(display.get("digest"))),
        "INCOMPLETE",
        "APPROVAL_IDENTITY_COMMITMENT",
        "Missing v2 identity commitment.",
    )
    require(
        isinstance(row.get("method"), str) and row["method"].endswith("_sso"),
        "UNSUPPORTED",
        "APPROVAL_METHOD",
        "IdP approval record requires an OIDC sign-in.",
    )
    require(
        DIGEST.fullmatch(str(sign_in.get("id_token_digest")))
        and isinstance(sign_in.get("amr"), list)
        and all(isinstance(v, str) for v in sign_in["amr"]),
        "INCOMPLETE",
        "APPROVAL_SIGN_IN",
        "Sign-in evidence is incomplete.",
    )
    require(
        row.get("decision") in ("approve", "reject"),
        "INCOMPLETE",
        "APPROVAL_CHOICE",
        "Review choice is missing.",
    )
    if req.get("threshold"):
        eligible, auth = req["eligible"], req["auth"]
        require(
            eligibility.get("eligible") is True
            and eligibility.get("group") == eligible.get("group")
            and approver.get("idp_issuer") == eligible.get("idp_issuer")
            and row["method"] == f"{eligible.get('idp')}_sso"
            and row["method"] in auth["methods"],
            "UNSATISFIED",
            "APPROVAL_INELIGIBLE",
            "The signed approval does not meet the eligible group, issuer or sign-in method.",
        )
        require(
            auth["mfa"] != "required" or "mfa" in sign_in["amr"],
            "UNSATISFIED",
            "APPROVAL_MFA",
            "Required MFA is absent from the signed sign-in record.",
        )
        require(
            not auth["hardware_key"]
            or "webauthn_hardware" in auth["methods"],
            "INCOMPLETE",
            "APPROVAL_HARDWARE",
            "Independent hardware-key evidence is required.",
        )
        window = duration(req["timeout"])
        issued = instant(payload.get("issued_at"))
        checked = instant(eligibility.get("checked_at"))
        auth_time = instant(sign_in.get("auth_time"))
        require(
            issued <= signed <= instant(payload.get("expires_at"))
            and signed - issued <= window
            and auth_time <= signed
            and signed - auth_time <= window
            and auth_time <= checked <= signed,
            "UNSATISFIED",
            "APPROVAL_STALE",
            "Approval, eligibility check or sign-in is outside the signed time window.",
        )
        if "not_requester" in req["separation_of_duties"]:
            require(
                PRINCIPAL.fullmatch(str(attrs.get("requester_principal_id"))),
                "INCOMPLETE",
                "REQUESTER_UNKNOWN",
                "Requester principal is missing.",
            )
            require(
                approver["principal_id"] != attrs["requester_principal_id"],
                "UNSATISFIED",
                "REQUESTER_APPROVED",
                "Requester approved their own request.",
            )
    return approver["principal_id"]


def _pointer(target, path):
    for key in path.lstrip("/").split("/"):
        if not isinstance(target, dict):
            return None
        target = target.get(key.replace("~1", "/").replace("~0", "~"))
    return target


def verify_openings(records, *, attrs, facts, approvals, tenant_id, permit_id):
    opened = {}
    require(
        isinstance(records, list), "TAMPERED", "DISCLOSURE_FORMAT", "Disclosures must be an array."
    )
    for entry in records:
        require(
            isinstance(entry, dict)
            and entry.get("version") == "keel.permit_selective_disclosure.v1",
            "UNSUPPORTED",
            "DISCLOSURE_VERSION",
            "Unknown disclosure format.",
        )
        require(
            entry.get("permit_id") == permit_id
            and entry.get("fact_profile_id") == facts.get("fact_profile_id")
            and isinstance(entry.get("fields"), list),
            "TAMPERED",
            "DISCLOSURE_BINDING",
            "Disclosure belongs to a different permit or fact profile.",
        )
        for field in entry["fields"]:
            require(
                isinstance(field, dict),
                "TAMPERED",
                "DISCLOSURE_FORMAT",
                "Invalid disclosure field.",
            )
            require(
                field.get("disposition")
                in ("opening", "cleartext", "commitment", "withheld", "erased"),
                "UNSUPPORTED",
                "DISCLOSURE_DISPOSITION",
                "Unknown disclosure disposition.",
            )
            if field.get("disposition") != "opening":
                continue
            path = field.get("path")
            require(
                isinstance(path, str) and path.startswith("/") and "//" not in path,
                "TAMPERED",
                "DISCLOSURE_PATH",
                "Invalid disclosure path.",
            )
            approval_id = None
            relative = path
            target = facts
            if path.startswith("/approvals/"):
                approval_id, separator, tail = path.removeprefix("/approvals/").partition("/")
                require(
                    separator and approval_id and tail,
                    "TAMPERED",
                    "DISCLOSURE_PATH",
                    "Approval opening must identify a field.",
                )
                relative = "/" + tail
                target = approvals.get(approval_id)
            commitment = _pointer(target, relative)
            if approval_id is None:
                scoped = _pointer(attrs, relative)
                if isinstance(scoped, dict) and scoped.get("method") == METHOD:
                    commitment = scoped
            opening = field.get("opening")
            require(
                isinstance(commitment, dict)
                and isinstance(opening, dict)
                and "value" in opening
                and isinstance(opening.get("nonce"), str),
                "TAMPERED",
                "DISCLOSURE_TARGET",
                "Opening does not identify a signed commitment.",
            )
            salt = opening["nonce"]
            method = commitment.get("method")
            material = {"profile": method, "salt": salt, "value": opening["value"]}
            if method == METHOD:
                require(
                    re.fullmatch(r"[A-Za-z0-9_-]{32}", salt) and tenant_id,
                    "TAMPERED",
                    "DISCLOSURE_SALT",
                    "Invalid v2 opening salt or tenant.",
                )
                material.update(
                    tenant_id=tenant_id,
                    permit_id=permit_id,
                    approval_id=approval_id,
                    field_path=relative,
                )
            else:
                require(
                    method == "keel.salted_sha256_jcs.v1",
                    "UNSUPPORTED",
                    "DISCLOSURE_METHOD",
                    "Unknown commitment method.",
                )
                try:
                    decoded = base64.b64decode(
                        salt + "=" * (-len(salt) % 4), altchars=b"-_", validate=True
                    )
                except (ValueError, binascii.Error):
                    decoded = b""
                require(
                    len(decoded) >= 16,
                    "TAMPERED",
                    "DISCLOSURE_SALT",
                    "Legacy salt is invalid or too short.",
                )
            require(
                hmac.compare_digest(digest(material), str(commitment.get("digest"))),
                "TAMPERED",
                "DISCLOSURE_DIGEST",
                "Presented value and salt do not match the signed commitment.",
            )
            opened[path] = {"value": opening["value"], "method": method}
    return opened


def evaluate(
    body,
    *,
    verify_signature,
    check_integrity=None,
    check_credentials=None,
    customer_profile=None,
    idp_records=None,
    compare_customer_profile=True,
    external=None,
    core_only=False,
    approval_needed=None,
    nonce_digests=None,
    observed_dispatch=False,
    result=None,
):
    decision = body["permit_decision"]
    payload = decision["canonical_payload"]
    attrs = decision.get("resource_attributes_json") or {}
    facts = attrs.get("permit_authorization_facts_v1", {})
    commitment = payload.get("resource_attributes_canonical_hash")
    if commitment is None:
        require(
            not core_only
            and not external
            and not body.get("selective_disclosures")
            and "approval_requirement" not in attrs,
            "INCOMPLETE",
            "DECISION_ATTRIBUTES_MISSING",
            "This binding does not authenticate approval or disclosure attributes.",
        )
        # Historical bindings still verify the facts their native version signed.
        attrs, facts = {}, {}
    require(
        commitment is None or digest_or_no_canonical_form(canonical_resource_attributes_payload, attrs) == commitment,
        "TAMPERED",
        "DECISION_ATTRIBUTES",
        "Resource attributes do not match the signed decision.",
    )
    require(
        not payload.get("org_id")
        or "tenant_id" not in attrs
        or attrs["tenant_id"] == payload["org_id"],
        "TAMPERED",
        "DECISION_TENANT",
        "Signed tenant identifiers disagree.",
    )
    choice = payload["decision"]
    if result is None:
        result = {}
    result.update(
        decision={
            k: payload.get(k)
            for k in (
                "permit_id",
                "account_id",
                "project_id",
                "subject_id",
                "parent_permit_id",
                "decision",
                "action_name",
                "issued_at",
                "expires_at",
                "binding_key_id",
                "policy_id",
                "policy_version",
                "policy_snapshot_hash",
                "reason",
                "is_dry_run",
            )
        },
        requirement=attrs.get("approval_requirement"),
        assurance_profile=attrs.get("assurance_profile"),
        approvals=[],
        opened={},
        quorum=0,
        verified_assurance={
            "quorum": 0,
            "phishing_resistant": False,
            "hardware_key": False,
            "timestamp": False,
        },
        mode="core-only" if core_only else "full",
        provenance="Attested by Keel",
    )
    if check_integrity:
        result["integrity"] = {}
        result["verified_assurance"]["timestamp"] = check_integrity(result["integrity"])
    if observed_dispatch and choice in ("deny", "throttle"):
        raise EvidenceError(
            "UNSATISFIED", "REFUSAL_EXECUTED", "Dispatch recorded after a signed refusal."
        )
    rows = {}
    statements = [
        row
        for row in body.get("scope_evidence", [])
        if isinstance(row, dict) and str(row.get("version", "")).startswith("permit.idp_approval.")
    ]
    require(
        "approval_requirement" in attrs
        or not any(row["version"] == STATEMENT_V2 for row in statements),
        "TAMPERED",
        "APPROVAL_BINDING",
        "A v2 approval has no matching signed review requirement.",
    )
    if nonce_digests is None:
        nonce_digests = set()
    new_review = "full_request_hash" in attrs or "review_withheld_count" in attrs
    if new_review:
        require(
            isinstance(attrs.get("approval_requirement"), dict)
            and isinstance(attrs.get("full_request_hash"), str)
            and DIGEST.fullmatch(attrs["full_request_hash"])
            and type(attrs.get("review_withheld_count")) is int
            and attrs["review_withheld_count"] >= 0,
            "INCOMPLETE",
            "REVIEW_MATERIAL_FACTS",
            "Missing or invalid signed review coverage.",
        )
        result["review_withheld_count"] = attrs["review_withheld_count"]
    enforce = choice == "allow" if approval_needed is None else approval_needed
    if "approval_requirement" in attrs:
        req = attrs["approval_requirement"]
        require(
            isinstance(req, dict),
            "INCOMPLETE",
            "APPROVAL_REQUIREMENT_FORMAT",
            "Invalid signed approval requirement.",
        )
        required = _validate_requirement(req, attrs)
        require(
            type(req.get("require_complete_view", False)) is bool
            and (not req.get("require_complete_view") or new_review),
            "INCOMPLETE",
            "REVIEW_MATERIAL_FACTS",
            "Complete-view policy needs signed review coverage.",
        )
        if new_review or (
            req["threshold"] and (
                req["review_document"] == "required" or statements
                or "reviewed_document_digest" in attrs or "review_transaction_digest" in attrs
            )
        ):
            doc = attrs.get("reviewed_document_digest")
            require(
                DIGEST.fullmatch(str(doc))
                and isinstance(attrs.get("tenant_id"), str)
                and attrs["tenant_id"],
                "INCOMPLETE",
                "REVIEW_DOCUMENT_MISSING",
                "Signed review binding is missing.",
            )
            transaction = _review_transaction(attrs, payload)
            require(
                transaction == attrs.get("review_transaction_digest"),
                "TAMPERED",
                "REVIEW_TRANSACTION_BINDING",
                "Review transaction digest mismatch.",
            )
        distinct = set()
        for row in statements:
            require(
                row["version"] in (STATEMENT, STATEMENT_V2),
                "UNSUPPORTED",
                "APPROVAL_VERSION",
                "Unknown IdP approval statement version.",
            )
            principal = _statement(row, decision, attrs, req, verify_signature, nonce_digests)
            approval_id = row["approval_id"]
            require(
                approval_id not in rows,
                "UNSATISFIED",
                "APPROVAL_ID_DUPLICATE",
                "Approval ID appears more than once.",
            )
            rows[approval_id] = row
            if row["decision"] == "approve":
                require(
                    not req.get("require_complete_view") or attrs["review_withheld_count"] == 0,
                    "UNSATISFIED",
                    "APPROVAL_PARTIAL_VIEW",
                    "The approved review withheld material facts under a complete-view requirement.",
                )
                require(
                    principal not in distinct,
                    "UNSATISFIED",
                    "APPROVAL_PRINCIPAL_DUPLICATE",
                    "The same principal approved more than once.",
                )
                distinct.add(principal)
            result["approvals"].append(
                {
                    k: row[k]
                    for k in (
                        "approval_id",
                        "decision",
                        "signed_at",
                        "method",
                        "reviewed_document_digest",
                    )
                }
                | {
                    "principal_id": principal,
                    "group": row["eligibility"]["group"],
                    "checked_at": row["eligibility"]["checked_at"],
                    "amr": row["sign_in"]["amr"],
                    "auth_time": row["sign_in"]["auth_time"],
                }
            )
            if row["version"] == STATEMENT_V2:
                result["approvals"][-1].update(
                    version=row["version"],
                    challenge_nonce_digest=row["challenge_nonce_digest"],
                    challenge_issued_at=row["challenge_issued_at"],
                )
                if "challenge_expires_at" in row:
                    result["approvals"][-1]["challenge_expires_at"] = row["challenge_expires_at"]
        result["quorum"] = result["verified_assurance"]["quorum"] = len(distinct)
        if check_credentials:
            check_credentials(result, rows, enforce)
        result["quorum"] = result["verified_assurance"]["quorum"]
        if req.get("require_complete_view") and result["quorum"]:
            require(
                attrs["review_withheld_count"] == 0,
                "UNSATISFIED", "APPROVAL_PARTIAL_VIEW",
                "The approved review withheld material facts under a complete-view requirement.",
            )
        if enforce:
            require(
                not any(r["decision"] == "reject" for r in rows.values()),
                "UNSATISFIED",
                "APPROVAL_REJECTED",
                "The reviewed request was rejected.",
            )
            require(
                result["quorum"] >= req["threshold"],
                "INCOMPLETE",
                "APPROVAL_QUORUM_MISSING",
                "Required approvals are missing.",
            )
            require(
                "distinct_people" not in req.get("separation_of_duties", []),
                "INCOMPLETE",
                "APPROVAL_PERSON_MAPPING",
                "Independent person mapping is missing.",
            )
            if required["phishing_resistant"]:
                from keel_verifier.review_key_vote import PROOF_NOT_SUPPLIED

                require(
                    (result.get("credential_approval") or {}).get("quorum", 0)
                    >= max(1, req["threshold"]),
                    "INCOMPLETE",
                    "ASSURANCE_REQUIRED",
                    PROOF_NOT_SUPPLIED + "."
                    if (result.get("review_key") or {}).get("proof_not_supplied")
                    else "Required credential quorum has not been established.",
                )
            from keel_verifier.review_key_vote import missing_hardware_message

            for k in ("phishing_resistant", "hardware_key", "timestamp"):
                require(
                    not required[k] or result["verified_assurance"][k],
                    "INCOMPLETE",
                    "ASSURANCE_REQUIRED",
                    (k == "hardware_key" and missing_hardware_message(result))
                    or f"Required {k} evidence has not been established.",
                )
    elif check_credentials:
        check_credentials(result, rows, enforce)
    disclosures = body.get("selective_disclosures", [])
    if external:
        try:
            extra = strict_json.loads(Path(external).read_bytes())
        except (OSError, ValueError) as exc:
            raise EvidenceError(
                "INCOMPLETE", "OPENINGS_UNREADABLE", "Requested openings file is unreadable."
            ) from exc
        require(
            isinstance(extra, list) and extra,
            "TAMPERED",
            "OPENINGS_FORMAT",
            "Requested openings must be a nonempty disclosure array.",
        )
        require(
            isinstance(disclosures, list),
            "TAMPERED",
            "DISCLOSURE_FORMAT",
            "Invalid embedded disclosures.",
        )
        disclosures = [*disclosures, *extra]
    result["opened"] = verify_openings(
        disclosures,
        attrs=attrs,
        facts=facts,
        approvals=rows,
        tenant_id=attrs.get("tenant_id"),
        permit_id=payload["permit_id"],
    )
    from keel_verifier.permit_assurance import compare_profile, corroborate, verify_customer_policy
    verify_customer_policy(body, customer_profile, result)
    if idp_records is not None:
        corroborate(idp_records, rows, result)
    if customer_profile is not None and compare_customer_profile:
        compare_profile(customer_profile, result)
    return result
