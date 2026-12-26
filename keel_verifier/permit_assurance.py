"""Customer-selected assurance requirements and offline identity corroboration."""

import base64
from pathlib import Path

from keel_verifier import strict_json
from keel_verifier.approval_evidence import DIGEST, METHOD, require

BOOLEAN_REQUIREMENTS = {
    "phishing_resistant",
    "hardware_key",
    "timestamp",
    "identity_corroborated",
    "customer_signed_policy",
}


def local_object(value):
    body = strict_json.loads(Path(value).read_bytes())
    if not isinstance(body, dict):
        raise ValueError("expected a JSON object")
    return body


def load_customer_profile(path):
    body = local_object(path)
    if set(body) - {"required_assurance", "customer_policy_keys"}:
        raise ValueError("unknown customer policy field")
    required = body.get("required_assurance")
    if not isinstance(required, dict) or set(required) - (BOOLEAN_REQUIREMENTS | {"quorum"}):
        raise ValueError("unsupported or missing required_assurance")
    quorum = required.get("quorum", 0)
    if type(quorum) is not int or quorum < 0:
        raise ValueError("quorum must be a nonnegative integer")
    if any(type(required[k]) is not bool for k in BOOLEAN_REQUIREMENTS if k in required):
        raise ValueError("assurance switches must be booleans")
    keys = body.get("customer_policy_keys", [])
    if not isinstance(keys, list):
        raise ValueError("customer_policy_keys must be an array")
    seen = set()
    for key in keys:
        if not isinstance(key, dict) or set(key) != {"tenant_id", "key_id", "public_key"}:
            raise ValueError("invalid customer policy key")
        if not all(isinstance(v, str) and v for v in key.values()):
            raise ValueError("invalid customer policy key fields")
        identity = (key["tenant_id"], key["key_id"])
        if identity in seen or not key["public_key"].startswith("ed25519:"):
            raise ValueError("duplicate or unsupported customer policy key")
        if len(base64.b64decode(key["public_key"][8:], validate=True)) != 32:
            raise ValueError("invalid Ed25519 customer policy key")
        seen.add(identity)
    return body


def load_idp_records(path):
    body = local_object(path)
    if not all(isinstance(body.get(k), str) and body[k] for k in ("tenant_id", "issuer")):
        raise ValueError("the Okta export must identify its tenant_id and issuer")
    if not isinstance(body.get("records"), list) or not all(
        isinstance(r, dict) for r in body["records"]
    ):
        raise ValueError("records must be an array of Okta System Log events")
    return body


def _sign_in_event(record):
    outcome = record.get("outcome")
    actor = record.get("actor")
    return (
        record.get("eventType")
        in {"user.session.start", "user.authentication.sso", "user.authentication.auth_via_mfa"}
        and isinstance(outcome, dict)
        and outcome.get("result") == "SUCCESS"
        and isinstance(actor, dict)
        and actor.get("type") == "User"
        and isinstance(actor.get("id"), str)
        and bool(actor["id"])
    )


def corroborate(records, rows, result):
    verified = {}
    principals_by_identifier = {}
    result["idp_corroboration"] = verified
    eligible = [row for row in rows.values() if row["decision"] == "approve"]
    require(
        eligible,
        "INCOMPLETE",
        "IDP_APPROVAL_MISSING",
        "No signed approval is available for the requested Okta comparison.",
    )
    for row in eligible:
        approval_id = row["approval_id"]
        require(
            row["tenant_id"] == records["tenant_id"]
            and row["approver"]["idp_issuer"] == records["issuer"],
            "UNSATISFIED",
            "IDP_SCOPE_MISMATCH",
            "Customer Okta export scope differs from the approval.",
        )
        expected = {}
        for field in ("session_id", "transaction_id"):
            name = field + "_commitment"
            if name not in row["sign_in"]:
                continue
            path = f"/approvals/{approval_id}/sign_in/{name}"
            opened = result["opened"].get(path)
            require(
                opened
                and opened["method"] == METHOD
                and isinstance(opened["value"], str)
                and opened["value"],
                "INCOMPLETE",
                "IDP_OPENING_MISSING",
                "A committed Okta reference requires its valid permit-scoped opening.",
            )
            expected[field] = opened["value"]
        require(
            expected,
            "INCOMPLETE",
            "IDP_CORRELATION_MISSING",
            "This approval has no committed Okta correlation references.",
        )
        actors, identifiers = set(), set()
        for record in records["records"]:
            if not _sign_in_event(record):
                continue
            auth = record.get("authenticationContext")
            transaction = record.get("transaction")
            observed = {
                "session_id": auth.get("externalSessionId") if isinstance(auth, dict) else None,
                "transaction_id": transaction.get("id") if isinstance(transaction, dict) else None,
            }
            if all(observed[k] == v for k, v in expected.items()):
                actors.add(record["actor"]["id"])
                identifiers.update((k, v) for k, v in observed.items() if isinstance(v, str) and v)
                if isinstance(record.get("uuid"), str) and record["uuid"]:
                    identifiers.add(("event", record["uuid"]))
        require(
            len(actors) == 1,
            "UNSATISFIED",
            "IDP_RECORD_MISMATCH",
            "The opened references must match a successful sign-in by one actor in the supplied Okta export.",
        )
        identifiers.add(("actor", actors.pop()))
        principal = row["approver"]["principal_id"]
        require(
            all(principals_by_identifier.get(key, principal) == principal for key in identifiers),
            "UNSATISFIED",
            "IDP_PRINCIPAL_MISMATCH",
            "The same customer sign-in identity or record was cited for distinct approval principals.",
        )
        for key in identifiers:
            principals_by_identifier[key] = principal
        verified[approval_id] = {
            "matched_fields": sorted(expected),
            "provenance": "Attested by customer",
        }
    result["verified_assurance"]["identity_corroborated"] = True


def compare_profile(profile, result):
    required = profile["required_assurance"]
    checked = result["verified_assurance"]
    missing = [
        name
        for name in sorted(BOOLEAN_REQUIREMENTS)
        if required.get(name) and not checked.get(name)
    ]
    if checked["quorum"] < required.get("quorum", 0):
        missing.append("quorum")
    if required.get("phishing_resistant") and (result.get("credential_approval") or {}).get(
        "quorum", 0
    ) < max(required.get("quorum", 0), 1):
        if "phishing_resistant" not in missing:
            missing.append("phishing_resistant")
    result["customer_profile"] = {"required_assurance": required, "unmet": missing}
    require(
        not missing,
        "INSUFFICIENT ASSURANCE",
        "CUSTOMER_PROFILE_UNMET",
        "Customer profile requires additional evidence for " + ", ".join(missing) + ".",
    )


def verify_customer_policy(body, profile, result):
    from keel_verifier.approval_evidence import digest
    from keel_verifier.verifier import _verify_ed25519
    import rfc8785

    decision = body["permit_decision"]
    attrs = decision["resource_attributes_json"]
    payload = decision["canonical_payload"]
    pin = attrs.get("customer_policy_signature_digest")
    statements = [
        row
        for row in body.get("scope_evidence", [])
        if isinstance(row, dict) and row.get("version") == "permit.customer_policy_signature.v1"
    ]
    if pin is None and not statements:
        return
    require(
        len(statements) == 1,
        "INCOMPLETE" if not statements else "TAMPERED",
        "CUSTOMER_POLICY_SLOT",
        "A single customer policy statement must accompany its decision commitment.",
    )
    statement = statements[0]
    fields = {
        "version",
        "tenant_id",
        "policy_id",
        "policy_version",
        "key_id",
        "policy_snapshot_hash",
        "signature",
    }
    require(
        set(statement) == fields
        and DIGEST.fullmatch(str(statement["policy_snapshot_hash"]))
        and all(
            isinstance(statement[k], str) and statement[k]
            for k in ("tenant_id", "policy_id", "key_id", "signature")
        )
        and type(statement["policy_version"]) in {str, int}
        and statement["signature"].startswith("ed25519:"),
        "TAMPERED",
        "CUSTOMER_POLICY_FORMAT",
        "Malformed customer policy signature.",
    )
    require(
        pin == digest(statement)
        and payload.get("resource_attributes_canonical_hash")
        and statement["tenant_id"] == attrs.get("tenant_id", payload.get("org_id"))
        and statement["policy_id"] == payload.get("policy_id")
        and type(payload.get("policy_version")) in {str, int}
        and str(payload["policy_version"]) != ""
        and str(statement["policy_version"]) == str(payload["policy_version"])
        and statement["policy_snapshot_hash"] == payload.get("policy_snapshot_hash"),
        "TAMPERED",
        "CUSTOMER_POLICY_BINDING",
        "Customer policy statement does not match the signed decision.",
    )
    result["customer_policy_signature"] = {
        "key_id": statement["key_id"],
        "status": "customer key not supplied",
    }
    keys = (profile or {}).get("customer_policy_keys", [])
    if not keys:
        return
    key = next(
        (
            k
            for k in keys
            if (k["tenant_id"], k["key_id"]) == (statement["tenant_id"], statement["key_id"])
        ),
        None,
    )
    require(
        key,
        "UNTRUSTED SIGNER",
        "CUSTOMER_POLICY_SIGNER",
        "Customer policy signer is outside the supplied tenant trust keys.",
    )
    message = rfc8785.dumps({k: v for k, v in statement.items() if k != "signature"})
    require(
        _verify_ed25519(key["public_key"], message, statement["signature"]),
        "TAMPERED",
        "CUSTOMER_POLICY_SIGNATURE",
        "The customer signature over the policy snapshot digest does not verify.",
    )
    result["customer_policy_signature"].update(status="verified", provenance="Attested by customer")
    result["verified_assurance"]["customer_signed_policy"] = True
