"""Keel passkey step-up evidence (export profile ``keel.step_up_evidence.v1``).

A Keel step-up is a WebAuthn assertion, with user verification, whose
challenge commits to one purpose and one server-computed ``terms_digest``:

    commitment = {version, purpose, terms_digest, principal_id, project_id,
                  account_credential_id, nonce}
    challenge  = SHA-256(keel.canonical_json.payload.v1(commitment))
    terms_digest = "sha256:" + SHA-256(keel.canonical_json.payload.v1(terms))

This module checks one export offline and reports three verifier-local claims
per step-up. They are not keel-permit claim-registry ids.

``step_up.assertion.v1``
    The challenge recomputes from the commitment; ``clientDataJSON`` is a
    ``webauthn.get`` over that challenge from the recorded origin; the
    authenticator data names the recorded RP ID and carries UP and UV; the
    signature verifies under the exported COSE public key; the terms hash to
    ``terms_digest``; and the terms name the action that used the step-up.

``step_up.credential_status.v1``
    Keel's signed credential status manifest (signer pinned by a signed Keel
    trust root, purpose ``permit_binding_signing``) records this public key as
    the named user's authority-capable credential, active when the step-up
    was verified, and its status at the manifest's ``computed_at``.

``step_up.credential_attestation.v1`` (optional)
    The registration attestation is packed with ``x5c``; it attests this exact
    credential and public key for this RP; its AAGUID is admitted, exactly
    once, in the exported admission snapshot, whose hash recomputes; its
    certificate path reaches that entry's trust anchor. The attestation
    signature needs the registration ``clientDataJSON``, which Keel does not
    keep, so on a Keel export this claim stops at ``insufficient_evidence``
    with every other check reported.

An export whose signed manifest is ``keel.step_up.credential_status_manifest.v2``
must also carry Keel's signed statement of which step-ups it lists, in which
order (``step_up_export_statement``). Older exports have none. Their step-ups are
compared with the ones in the manifest, and the report says that the list may be
incomplete.

The module is pure: it reads no keys and no network. The caller supplies the
manifest signature check (see ``keel_verifier.cli``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import rfc8785
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from keel_verifier import signature_message, strict_json
from keel_verifier.permit_co_signature import (
    _decode_base64url,
    _decode_cose_public_key,
    _read_cbor_unsigned,
    _valid_es256_der,
)

STEP_UP_EVIDENCE_PROFILE = "keel.step_up_evidence.v1"
CREDENTIAL_STATUS_MANIFEST_TYPE = "keel.step_up.credential_status_manifest.v1"
# v2 adds one signed field, which says that the export must carry the statement.
CREDENTIAL_STATUS_MANIFEST_TYPE_V2 = "keel.step_up.credential_status_manifest.v2"
EXPORT_STATEMENT_DUE_FIELD = "step_up_export_statement_due"
EXPORT_STATEMENT_FIELD = "step_up_export_statement"
EXPORT_STATEMENT_VERSION = "keel.step_up_export_statement.v1"
CANONICALIZATION_PROFILE = "keel.canonical_json.payload.v1"
COMMITMENT_VERSION = "keel.step_up.commitment.v1"
PERMIT_BINDING_SIGNING_PURPOSE = "permit_binding_signing"
EXPORT_SIGNING_PURPOSE = "export_signing"
STATUS_AT_VERIFICATION_BASIS = "keel.step_up.ceremony_precondition.v1"

CLAIM_ASSERTION = "step_up.assertion.v1"
CLAIM_CREDENTIAL_STATUS = "step_up.credential_status.v1"
CLAIM_ATTESTATION = "step_up.credential_attestation.v1"
DEFAULT_REQUIRED_CLAIMS = (CLAIM_ASSERTION, CLAIM_CREDENTIAL_STATUS)

SUPPORTED = "supported"
DISPROVED = "disproved"
INSUFFICIENT = "insufficient_evidence"
UNVERIFIABLE = "unverifiable_scope"

# --- What is never established (STANDING_APPROVAL_*_NOT_ESTABLISHED style) ---

STEP_UP_HUMAN_READ_NOT_ESTABLISHED = (
    "that a human read or understood the terms (WebAuthn shows no transaction text)"
)
STEP_UP_KEY_HOLDER_NOT_ESTABLISHED = "who physically held the key"
STEP_UP_ENDPOINT_NOT_ESTABLISHED = "that the browser or endpoint was uncompromised"
STEP_UP_ROOT_IDENTITY_NOT_ESTABLISHED = (
    "the identity-provider (Okta) facts at the key's root enrollment "
    "(Keel-recorded; Keel did not verify the identity provider's authenticator "
    "assertion)"
)
STEP_UP_LATER_REVOCATION_NOT_ESTABLISHED = (
    "that the key was not revoked after the credential status manifest's "
    "computed_at (supply a newer manifest)"
)
STEP_UP_UV_METHOD_NOT_ESTABLISHED = (
    "how user verification was performed (the UV flag is the authenticator's own report)"
)
STEP_UP_EFFECT_NOT_ESTABLISHED = "that the action the terms name took effect"
STEP_UP_REDEMPTION_NOT_ESTABLISHED = (
    "that Keel redeemed this step-up exactly once (the redemption is Keel-recorded, unsigned)"
)
STEP_UP_OWNER_NOT_ESTABLISHED = (
    "whose key this is (needs a supported step_up.credential_status.v1)"
)
STEP_UP_HARDWARE_NOT_ESTABLISHED = (
    "that the key is admitted, attested hardware (needs a supported "
    "step_up.credential_attestation.v1)"
)
STEP_UP_ATTESTATION_SIGNATURE_NOT_ESTABLISHED = (
    "that the registration attestation signature binds this public key to the "
    "attested model (Keel does not keep the registration clientDataJSON)"
)

ALWAYS_NOT_ESTABLISHED = (
    STEP_UP_HUMAN_READ_NOT_ESTABLISHED,
    STEP_UP_KEY_HOLDER_NOT_ESTABLISHED,
    STEP_UP_ENDPOINT_NOT_ESTABLISHED,
    STEP_UP_ROOT_IDENTITY_NOT_ESTABLISHED,
    STEP_UP_LATER_REVOCATION_NOT_ESTABLISHED,
    STEP_UP_UV_METHOD_NOT_ESTABLISHED,
    STEP_UP_EFFECT_NOT_ESTABLISHED,
    STEP_UP_REDEMPTION_NOT_ESTABLISHED,
)

# --- Purposes and the terms that name each action --------------------------

_CREATE_TERMS_VERSIONS = frozenset(
    {"keel.standing_approval.create.v1", "keel.standing_approval.create.v2"}
)
_TRANSITION_TERMS_VERSION = "keel.standing_approval.transition.v1"
_REBIND_TERMS_VERSION = "keel.standing_approval.rebind.v1"
PURPOSE_ACTIONS = {
    "step_up.standing_approval.create": "standing_approval.create",
    "step_up.standing_approval.activate": "standing_approval.activate",
    "step_up.standing_approval.resume": "standing_approval.resume",
    "step_up.standing_approval.reconfirm": "standing_approval.reconfirm",
}

_COMMITMENT_FIELDS = frozenset(
    {
        "version",
        "purpose",
        "terms_digest",
        "principal_id",
        "project_id",
        "account_credential_id",
        "nonce",
    }
)
_ROW_FIELDS = frozenset(
    {
        "id",
        "principal_id",
        "project_id",
        "purpose",
        "terms_digest",
        "challenge_id",
        "account_credential_id",
        "credential_id",
        "commitment",
        "challenge",
        "client_data_json",
        "authenticator_data",
        "authenticator_data_sha256",
        "signature",
        "public_key_cose",
        "cose_alg",
        "rp_id",
        "origin",
        "user_verified",
        "sign_count",
        "counter_branch",
        "verified_at",
        "redeemed_at",
        "redeemed_by",
    }
)
_MANIFEST_SIGNED_FIELDS = (
    "manifest_type",
    "canonicalization_profile",
    "computed_at",
    "organization_id",
    "project_id",
    "statement",
    "credentials",
    "step_ups",
    "signer",
)
_MANIFEST_SIGNED_FIELDS_BY_TYPE = {
    CREDENTIAL_STATUS_MANIFEST_TYPE: _MANIFEST_SIGNED_FIELDS,
    CREDENTIAL_STATUS_MANIFEST_TYPE_V2: (*_MANIFEST_SIGNED_FIELDS, EXPORT_STATEMENT_DUE_FIELD),
}
_EXPORT_STATEMENT_SIGNED_FIELDS = (
    "statement_version",
    "project_id",
    "subject",
    "step_up_assertion_ids",
    "step_up_count",
    "computed_at",
)
_EXPORT_STATEMENT_FIELDS = frozenset(
    {
        *_EXPORT_STATEMENT_SIGNED_FIELDS,
        "content_hash",
        "signature",
        signature_message.SIGNATURE_MESSAGE_FIELD,
        "public_key",
        "key_id",
    }
)
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_OID_AAGUID = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

#: (ok, error) for a manifest's or an export statement's signature against a pinned
#: Keel trust root.
ManifestSignatureCheck = Callable[[Mapping[str, Any]], "tuple[bool, str | None]"]


@dataclass(frozen=True)
class StepUpClaim:
    name: str
    verdict: str
    reason_code: str
    message: str
    sentence: str | None = None
    checks: tuple[str, ...] = ()
    not_established: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim": self.name,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "message": self.message,
            "sentence": self.sentence,
            "checks": list(self.checks),
            "not_established": list(self.not_established),
            "details": dict(self.details),
        }


class _Refused(Exception):
    def __init__(self, verdict: str, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.reason_code = reason_code
        self.message = message


def _disproved(code: str, message: str) -> _Refused:
    return _Refused(DISPROVED, code, message)


# --- Encoding helpers -------------------------------------------------------


def canonical_json_bytes(value: Any) -> bytes:
    """``keel.canonical_json.payload.v1``: Keel's ``canonical_json_bytes``."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def terms_digest(terms: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json_bytes(terms)).hexdigest()


def challenge_bytes(commitment: Mapping[str, Any]) -> bytes:
    return hashlib.sha256(canonical_json_bytes(dict(commitment))).digest()


def manifest_hash(manifest: Mapping[str, Any]) -> str:
    signed_fields = _MANIFEST_SIGNED_FIELDS_BY_TYPE[manifest["manifest_type"]]
    unsigned = {key: manifest[key] for key in signed_fields}
    return hashlib.sha256(canonical_json_bytes(unsigned)).hexdigest()


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    raw = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _is_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _read_cbor_item(data: bytes, cursor: int, depth: int = 0) -> tuple[Any, int]:
    """Definite-length CBOR (majors 0-5, simple values), as CTAP2 emits."""

    if depth > 16:
        raise ValueError("CBOR nesting too deep")
    if cursor >= len(data):
        raise ValueError("truncated CBOR")
    initial = data[cursor]
    cursor += 1
    major, additional = initial >> 5, initial & 0x1F
    if major == 7:
        simple = {20: False, 21: True, 22: None}
        if additional not in simple:
            raise ValueError("unsupported CBOR simple value")
        return simple[additional], cursor
    argument, cursor = _read_cbor_unsigned(data, cursor, additional)
    if major == 0:
        return argument, cursor
    if major == 1:
        return -1 - argument, cursor
    if major in (2, 3):
        end = cursor + argument
        if end > len(data):
            raise ValueError("truncated CBOR string")
        chunk = data[cursor:end]
        return (chunk if major == 2 else chunk.decode("utf-8")), end
    if major == 4:
        items = []
        for _ in range(argument):
            item, cursor = _read_cbor_item(data, cursor, depth + 1)
            items.append(item)
        return items, cursor
    if major == 5:
        result: dict[Any, Any] = {}
        for _ in range(argument):
            key, cursor = _read_cbor_item(data, cursor, depth + 1)
            if isinstance(key, (list, dict)) or key in result:
                raise ValueError("invalid CBOR map key")
            value, cursor = _read_cbor_item(data, cursor, depth + 1)
            result[key] = value
        return result, cursor
    raise ValueError("unsupported CBOR major type")


# --- step_up.assertion.v1 ---------------------------------------------------


def _row(record: Mapping[str, Any]) -> Mapping[str, Any]:
    row = record.get("step_up_assertion")
    if not isinstance(row, Mapping) or set(row) != _ROW_FIELDS:
        raise _Refused(
            INSUFFICIENT,
            "STEP_UP_RECORD_MALFORMED",
            "step_up_assertion is missing or does not have the v1 fields",
        )
    for name in ("id", "principal_id", "project_id", "account_credential_id"):
        if not _is_uuid(row.get(name)):
            raise _disproved("STEP_UP_RECORD_MALFORMED", f"step_up_assertion.{name} is not a UUID")
    if not isinstance(row.get("terms_digest"), str) or not _DIGEST_RE.fullmatch(
        row["terms_digest"]
    ):
        raise _disproved("STEP_UP_RECORD_MALFORMED", "terms_digest is not sha256:<hex>")
    return row


def _check_commitment(row: Mapping[str, Any]) -> bytes:
    commitment = row["commitment"]
    if not isinstance(commitment, Mapping) or set(commitment) != _COMMITMENT_FIELDS:
        raise _disproved("STEP_UP_COMMITMENT_MISMATCH", "commitment fields do not match v1")
    if commitment["version"] != COMMITMENT_VERSION:
        raise _Refused(
            UNVERIFIABLE,
            "STEP_UP_COMMITMENT_VERSION_UNSUPPORTED",
            f"commitment version {commitment['version']!r} is not supported",
        )
    for name in (
        "purpose",
        "terms_digest",
        "principal_id",
        "project_id",
        "account_credential_id",
    ):
        if commitment[name] != row[name]:
            raise _disproved(
                "STEP_UP_COMMITMENT_MISMATCH",
                f"commitment.{name} does not equal the step-up's {name}",
            )
    if not isinstance(commitment["nonce"], str) or len(commitment["nonce"]) < 43:
        raise _disproved("STEP_UP_COMMITMENT_MISMATCH", "commitment nonce is missing or short")
    try:
        challenge = challenge_bytes(commitment)
    except ValueError as exc:
        raise _disproved("STEP_UP_COMMITMENT_MISMATCH", f"commitment is not canonical JSON: {exc}")
    try:
        stored = _decode_base64url(row["challenge"])
    except ValueError:
        raise _disproved("STEP_UP_CHALLENGE_MISMATCH", "stored challenge is not base64url")
    if stored != challenge:
        raise _disproved(
            "STEP_UP_CHALLENGE_MISMATCH",
            "SHA-256 of the canonical commitment does not equal the stored challenge",
        )
    return challenge


def _check_client_data(row: Mapping[str, Any], challenge: bytes) -> bytes:
    try:
        raw = _decode_base64url(row["client_data_json"])
        client_data = strict_json.loads(raw.decode("utf-8", errors="strict"))
    except (ValueError, UnicodeDecodeError):
        raise _disproved("STEP_UP_CLIENT_DATA_INVALID", "clientDataJSON is not base64url JSON")
    if not isinstance(client_data, dict):
        raise _disproved("STEP_UP_CLIENT_DATA_INVALID", "clientDataJSON is not an object")
    if client_data.get("type") != "webauthn.get":
        raise _disproved("STEP_UP_CLIENT_DATA_TYPE_INVALID", "clientDataJSON.type is not webauthn.get")
    try:
        signed_challenge = _decode_base64url(client_data.get("challenge"))
    except ValueError:
        raise _disproved("STEP_UP_CHALLENGE_MISMATCH", "clientDataJSON.challenge is not base64url")
    if signed_challenge != challenge:
        raise _disproved(
            "STEP_UP_CHALLENGE_MISMATCH",
            "clientDataJSON.challenge is not the challenge recomputed from the commitment",
        )
    if not isinstance(row.get("origin"), str) or client_data.get("origin") != row["origin"]:
        raise _disproved("STEP_UP_ORIGIN_MISMATCH", "clientDataJSON.origin is not the recorded origin")
    if client_data.get("crossOrigin") is True:
        raise _disproved("STEP_UP_CROSS_ORIGIN", "clientDataJSON.crossOrigin is true")
    if "topOrigin" in client_data and client_data["topOrigin"] != row["origin"]:
        raise _disproved("STEP_UP_CROSS_ORIGIN", "clientDataJSON.topOrigin differs from origin")
    return raw


def _check_authenticator_data(row: Mapping[str, Any]) -> tuple[bytes, int]:
    try:
        auth_data = _decode_base64url(row["authenticator_data"])
    except ValueError:
        raise _disproved("STEP_UP_AUTHENTICATOR_DATA_INVALID", "authenticatorData is not base64url")
    if len(auth_data) < 37:
        raise _disproved("STEP_UP_AUTHENTICATOR_DATA_INVALID", "authenticatorData is too short")
    if hashlib.sha256(auth_data).hexdigest() != row.get("authenticator_data_sha256"):
        raise _disproved(
            "STEP_UP_AUTHENTICATOR_DATA_INVALID",
            "authenticator_data_sha256 does not match authenticatorData",
        )
    rp_id = row.get("rp_id")
    if not isinstance(rp_id, str) or auth_data[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise _disproved("STEP_UP_RP_ID_HASH_MISMATCH", "rpIdHash is not SHA-256 of the recorded rp_id")
    flags = auth_data[32]
    if flags & 0x10 and not flags & 0x08:
        raise _disproved("STEP_UP_AUTHENTICATOR_DATA_INVALID", "BS is set without BE")
    if not flags & 0x01:
        raise _disproved("STEP_UP_USER_PRESENCE_REQUIRED", "the UP flag is not set")
    if not flags & 0x04 or row.get("user_verified") is not True:
        raise _disproved("STEP_UP_USER_VERIFICATION_REQUIRED", "the UV flag is not set")
    counter = int.from_bytes(auth_data[33:37], "big")
    if not _is_int(row.get("sign_count")) or row["sign_count"] != counter:
        raise _disproved("STEP_UP_SIGN_COUNT_MISMATCH", "sign_count does not equal the signed counter")
    return auth_data, flags


def _check_signature(row: Mapping[str, Any], auth_data: bytes, client_data: bytes) -> None:
    cose_alg = row.get("cose_alg")
    if not _is_int(cose_alg) or cose_alg not in (-7, -8):
        raise _Refused(
            UNVERIFIABLE,
            "STEP_UP_ALGORITHM_UNSUPPORTED",
            f"COSE algorithm {cose_alg!r} is not supported (ES256 and EdDSA are)",
        )
    try:
        public_key = _decode_cose_public_key(row.get("public_key_cose"), cose_alg)
    except Exception:
        raise _disproved("STEP_UP_PUBLIC_KEY_INVALID", "public_key_cose is not a valid key for cose_alg")
    try:
        signature = _decode_base64url(row.get("signature"))
    except ValueError:
        raise _disproved("STEP_UP_SIGNATURE_MALFORMED", "signature is not base64url")
    if (cose_alg == -7 and not _valid_es256_der(signature)) or (
        cose_alg == -8 and len(signature) != 64
    ):
        raise _disproved("STEP_UP_SIGNATURE_MALFORMED", "signature encoding is malformed")
    signed = auth_data + hashlib.sha256(client_data).digest()
    try:
        if cose_alg == -7:
            public_key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        else:
            public_key.verify(signature, signed)
    except (InvalidSignature, ValueError):
        raise _disproved(
            "STEP_UP_SIGNATURE_INVALID",
            "the signature does not verify under the exported public key",
        )


def _check_terms(
    record: Mapping[str, Any], row: Mapping[str, Any], subject: Mapping[str, Any]
) -> None:
    terms = record.get("terms")
    if terms is None:
        raise _Refused(
            INSUFFICIENT,
            "STEP_UP_TERMS_UNAVAILABLE",
            "the export does not carry the terms preimage "
            f"(terms_status={record.get('terms_status')!r})",
        )
    if not isinstance(terms, dict):
        raise _disproved("STEP_UP_TERMS_DIGEST_MISMATCH", "terms is not an object")
    try:
        computed = terms_digest(terms)
    except ValueError as exc:
        raise _disproved("STEP_UP_TERMS_DIGEST_MISMATCH", f"terms are not canonical JSON: {exc}")
    if computed != row["terms_digest"]:
        raise _disproved(
            "STEP_UP_TERMS_DIGEST_MISMATCH",
            "SHA-256 of the canonical terms does not equal terms_digest",
        )
    action = record.get("action")
    if not isinstance(action, Mapping):
        raise _disproved("STEP_UP_ACTION_MISMATCH", "the action reference is missing")
    expected_kind = PURPOSE_ACTIONS[row["purpose"]]
    if action.get("kind") != expected_kind:
        raise _disproved("STEP_UP_ACTION_MISMATCH", f"action.kind is not {expected_kind}")
    if action.get("standing_approval_id") != subject.get("id"):
        raise _disproved("STEP_UP_ACTION_MISMATCH", "action does not name the exported standing approval")
    if action.get("redeemed_by") != row.get("redeemed_by"):
        raise _disproved("STEP_UP_ACTION_MISMATCH", "action.redeemed_by differs from the row")

    def need(condition: bool, message: str) -> None:
        if not condition:
            raise _disproved("STEP_UP_TERMS_ACTION_MISMATCH", message)

    need(terms.get("project_id") == row["project_id"], "terms do not name the step-up's project")
    version_id = action.get("standing_approval_version_id")
    if expected_kind == "standing_approval.create":
        need(terms.get("version") in _CREATE_TERMS_VERSIONS, "terms are not standing-approval creation terms")
        need(terms.get("authorized_by_user_id") == row["principal_id"], "terms do not name the signer as authorizer")
        need(terms.get("state") == "watching", "creation terms do not create a watching approval")
        need(
            row.get("redeemed_by") == f"standing_approval_version:{version_id}",
            "the step-up was not redeemed by the named version",
        )
    elif expected_kind == "standing_approval.activate":
        need(terms.get("version") == _TRANSITION_TERMS_VERSION, "terms are not a transition body")
        need(terms.get("standing_approval_id") == subject.get("id"), "terms name another standing approval")
        need(terms.get("standing_approval_version_id") == version_id, "terms name another version")
        need(
            terms.get("to_state") == "active" and terms.get("reason_code") == "activated",
            "terms are not an activation",
        )
        need(
            row.get("redeemed_by") == f"standing_approval_transition:{action.get('transition_id')}",
            "the step-up was not redeemed by the named transition",
        )
    else:
        rebind = expected_kind.rsplit(".", 1)[1]
        need(terms.get("version") == _REBIND_TERMS_VERSION, "terms are not rebind terms")
        need(terms.get("rebind_action") == rebind, f"terms are not a {rebind}")
        need(terms.get("authorized_by_user_id") == row["principal_id"], "terms do not name the signer as authorizer")
        need(terms.get("state") == "active", "rebind terms do not activate")
        need(
            row.get("redeemed_by") == f"standing_approval_version:{version_id}",
            "the step-up was not redeemed by the named version",
        )


def check_assertion(
    record: Mapping[str, Any], *, subject: Mapping[str, Any], project_id: Any
) -> StepUpClaim:
    checks: list[str] = []
    try:
        row = _row(record)
        if row["project_id"] != project_id:
            raise _disproved("STEP_UP_RECORD_MALFORMED", "the step-up names another project")
        if row["purpose"] not in PURPOSE_ACTIONS:
            raise _Refused(
                UNVERIFIABLE,
                "STEP_UP_PURPOSE_UNSUPPORTED",
                f"purpose {row['purpose']!r} has no terms profile in this verifier",
            )
        challenge = _check_commitment(row)
        checks.append("challenge recomputed from the commitment")
        client_data = _check_client_data(row, challenge)
        checks.append("clientDataJSON type, challenge and origin")
        auth_data, _flags = _check_authenticator_data(row)
        checks.append("rpIdHash, UP, UV and signed counter")
        _check_signature(row, auth_data, client_data)
        checks.append("signature under the exported public key")
        _check_terms(record, row, subject)
        checks.append("terms hash to terms_digest and name the action")
    except _Refused as refused:
        return StepUpClaim(
            name=CLAIM_ASSERTION,
            verdict=refused.verdict,
            reason_code=refused.reason_code,
            message=refused.message,
            checks=tuple(checks),
            not_established=ALWAYS_NOT_ESTABLISHED,
        )
    return StepUpClaim(
        name=CLAIM_ASSERTION,
        verdict=SUPPORTED,
        reason_code="STEP_UP_ASSERTION_VERIFIED",
        message="the WebAuthn assertion verifies over the commitment to these terms",
        sentence=(
            f"A WebAuthn key with the exported public key returned a user-verified "
            f"assertion over a challenge committing to these exact terms "
            f"({row['terms_digest']}) for {row['purpose']}, at relying party "
            f"{row['rp_id']} from origin {row['origin']}."
        ),
        checks=tuple(checks),
        not_established=ALWAYS_NOT_ESTABLISHED,
        details={
            "step_up_assertion_id": row["id"],
            "purpose": row["purpose"],
            "terms_digest": row["terms_digest"],
            "principal_id": row["principal_id"],
            "rp_id": row["rp_id"],
            "origin": row["origin"],
            "action": dict(record["action"]),
        },
    )


# --- step_up.credential_status.v1 -------------------------------------------


def manifest_schema_error(manifest: Any) -> str | None:
    if not isinstance(manifest, Mapping):
        return "credential status manifest must be an object"
    manifest_type = manifest.get("manifest_type")
    signed_fields = (
        _MANIFEST_SIGNED_FIELDS_BY_TYPE.get(manifest_type) if isinstance(manifest_type, str) else None
    )
    if signed_fields is None:
        return "manifest_type is unsupported"
    if set(manifest) != {*signed_fields, "manifest_hash", "signature"}:
        return f"credential status manifest fields do not match {manifest_type.rpartition('.')[2]}"
    if manifest_type == CREDENTIAL_STATUS_MANIFEST_TYPE_V2 and (
        manifest[EXPORT_STATEMENT_DUE_FIELD] is not True
    ):
        return f"{EXPORT_STATEMENT_DUE_FIELD} must be true"
    if manifest.get("canonicalization_profile") != CANONICALIZATION_PROFILE:
        return "canonicalization_profile is unsupported"
    if _parse_time(manifest.get("computed_at")) is None:
        return "computed_at is missing or malformed"
    signer = manifest.get("signer")
    if (
        not isinstance(signer, Mapping)
        or set(signer) != {"purpose", "key_id", "algorithm"}
        or signer.get("purpose") != PERMIT_BINDING_SIGNING_PURPOSE
        or signer.get("algorithm") != "ed25519"
        or not isinstance(signer.get("key_id"), str)
    ):
        return "signer must be an ed25519 permit_binding_signing key"
    if not isinstance(manifest.get("manifest_hash"), str) or not _HEX64_RE.fullmatch(
        manifest["manifest_hash"]
    ):
        return "manifest_hash must be lowercase sha256 hex"
    if not isinstance(manifest.get("credentials"), list) or not isinstance(
        manifest.get("step_ups"), list
    ):
        return "credentials and step_ups must be arrays"
    return None


@dataclass(frozen=True)
class ManifestResult:
    verdict: str
    reason_code: str
    message: str
    manifest: Mapping[str, Any] | None = None


def check_manifest(
    manifest: Any, *, verify_signature: ManifestSignatureCheck | None
) -> ManifestResult:
    if manifest is None:
        return ManifestResult(
            INSUFFICIENT,
            "STEP_UP_CREDENTIAL_STATUS_MANIFEST_MISSING",
            "the export carries no credential status manifest",
        )
    error = manifest_schema_error(manifest)
    if error is not None:
        return ManifestResult(DISPROVED, "STEP_UP_CREDENTIAL_STATUS_MANIFEST_INVALID", error)
    try:
        recomputed = manifest_hash(manifest)
    except ValueError as exc:
        return ManifestResult(DISPROVED, "STEP_UP_CREDENTIAL_STATUS_MANIFEST_INVALID", str(exc))
    if recomputed != manifest["manifest_hash"]:
        return ManifestResult(
            DISPROVED,
            "STEP_UP_CREDENTIAL_STATUS_MANIFEST_HASH_MISMATCH",
            "manifest_hash does not match the signed fields",
        )
    if verify_signature is None:
        return ManifestResult(
            INSUFFICIENT,
            "STEP_UP_CREDENTIAL_STATUS_SIGNER_UNTRUSTED",
            "no Keel trust root was supplied for the manifest signer",
        )
    ok, reason = verify_signature(manifest)
    if not ok:
        return ManifestResult(
            DISPROVED,
            "STEP_UP_CREDENTIAL_STATUS_SIGNATURE_INVALID",
            reason or "the manifest signature does not verify under a pinned Keel key",
        )
    return ManifestResult(SUPPORTED, "STEP_UP_CREDENTIAL_STATUS_MANIFEST_VERIFIED", "verified", manifest)


def check_credential_status(
    record: Mapping[str, Any], manifest: ManifestResult
) -> StepUpClaim:
    not_established = ALWAYS_NOT_ESTABLISHED
    if manifest.verdict != SUPPORTED or manifest.manifest is None:
        return StepUpClaim(
            name=CLAIM_CREDENTIAL_STATUS,
            verdict=manifest.verdict,
            reason_code=manifest.reason_code,
            message=manifest.message,
            not_established=not_established,
        )
    body = manifest.manifest
    row = record.get("step_up_assertion")
    if not isinstance(row, Mapping):
        return StepUpClaim(
            CLAIM_CREDENTIAL_STATUS,
            INSUFFICIENT,
            "STEP_UP_RECORD_MALFORMED",
            "step_up_assertion is missing",
            not_established=not_established,
        )

    def mismatch(message: str) -> StepUpClaim:
        return StepUpClaim(
            CLAIM_CREDENTIAL_STATUS,
            DISPROVED,
            "STEP_UP_CREDENTIAL_STATUS_MISMATCH",
            message,
            checks=("manifest hash and pinned Keel signature",),
            not_established=not_established,
        )

    if body.get("project_id") != row.get("project_id"):
        return mismatch("the manifest names another project")
    credentials = [
        entry
        for entry in body["credentials"]
        if isinstance(entry, Mapping)
        and entry.get("account_credential_id") == row.get("account_credential_id")
    ]
    if len(credentials) != 1:
        return mismatch("the manifest does not list the step-up's credential exactly once")
    credential = credentials[0]
    principal = credential.get("principal")
    if principal != {"kind": "user", "id": row.get("principal_id")}:
        return mismatch("the manifest records another owner for this credential")
    for name in ("credential_id", "public_key_cose", "cose_alg", "rp_id"):
        if credential.get(name) != row.get(name):
            return mismatch(f"the manifest's {name} differs from the step-up's")
    if row.get("origin") not in (credential.get("allowed_origins") or []):
        return mismatch("the step-up origin is not one the manifest allows for this credential")
    if credential.get("authority_class") != "authority_capable":
        return mismatch("the manifest does not record an authority-capable credential")
    try:
        auth_data = _decode_base64url(row.get("authenticator_data"))
        flags = auth_data[32]
    except (ValueError, IndexError):
        return mismatch("authenticatorData is unreadable")
    if credential.get("backup_eligible") is not None and bool(flags & 0x08) != bool(
        credential["backup_eligible"]
    ):
        return mismatch("the assertion's BE flag differs from the registered credential's")
    statuses = [
        entry
        for entry in body["step_ups"]
        if isinstance(entry, Mapping) and entry.get("step_up_assertion_id") == row.get("id")
    ]
    if len(statuses) != 1:
        return mismatch("the manifest does not list this step-up exactly once")
    status = statuses[0]
    for name in (
        "account_credential_id",
        "principal_id",
        "project_id",
        "purpose",
        "terms_digest",
        "verified_at",
        "redeemed_by",
    ):
        if status.get(name) != row.get(name):
            return mismatch(f"the manifest's step-up {name} differs from the record")
    if (
        status.get("credential_status_at_verified_at") != "active"
        or status.get("basis") != STATUS_AT_VERIFICATION_BASIS
    ):
        return mismatch("the manifest does not state the credential was active at verification")
    computed_at = body["computed_at"]
    later = credential.get("status")
    organization = credential.get("organization_id")
    sentence = (
        f"Keel's signed credential status manifest (computed {computed_at}) records "
        f"credential {row['account_credential_id']} as user {row['principal_id']}'s "
        f"authority-capable key"
        + (f" in organization {organization}" if organization else "")
        + f", active when this step-up was verified at {row['verified_at']}; its "
        f"status at {computed_at} was {later}."
    )
    return StepUpClaim(
        name=CLAIM_CREDENTIAL_STATUS,
        verdict=SUPPORTED,
        reason_code="STEP_UP_CREDENTIAL_STATUS_VERIFIED",
        message="Keel's signed manifest binds this public key to the user",
        sentence=sentence,
        checks=(
            "manifest hash and pinned Keel signature",
            "credential, owner, key, RP, origin and BE flag match",
            "Keel states the credential was active at verification",
        ),
        not_established=not_established,
        details={
            "computed_at": computed_at,
            "organization_id": organization,
            "principal_id": row["principal_id"],
            "status_at_computed_at": later,
            "revoked_at": credential.get("revoked_at"),
            "suspended_at": credential.get("suspended_at"),
            "compromised_at": credential.get("compromised_at"),
            "basis": STATUS_AT_VERIFICATION_BASIS,
            "aaguid": credential.get("aaguid"),
            "admission_snapshot_hash": credential.get("admission_snapshot_hash"),
            "registered_at": credential.get("registered_at"),
        },
    )


# --- step_up.credential_attestation.v1 --------------------------------------


def _parse_attested_auth_data(auth_data: bytes) -> tuple[int, bytes, bytes, bytes]:
    if len(auth_data) < 55:
        raise ValueError("authenticatorData has no attested credential data")
    flags = auth_data[32]
    if not flags & 0x40:
        raise ValueError("the AT flag is not set")
    aaguid = auth_data[37:53]
    length = int.from_bytes(auth_data[53:55], "big")
    credential_id = auth_data[55 : 55 + length]
    if len(credential_id) != length:
        raise ValueError("truncated credential id")
    start = 55 + length
    _key, end = _read_cbor_item(auth_data, start)
    if end != len(auth_data) and not flags & 0x80:
        raise ValueError("trailing bytes after the credential public key")
    return flags, aaguid, credential_id, auth_data[start:end]


def _load_der(value: Any) -> x509.Certificate:
    if isinstance(value, bytes):
        return x509.load_der_x509_certificate(value)
    return x509.load_der_x509_certificate(base64.b64decode(value, validate=True))


def _valid_at(certificate: x509.Certificate, at: datetime) -> bool:
    return certificate.not_valid_before_utc <= at <= certificate.not_valid_after_utc


def _is_ca(certificate: x509.Certificate) -> bool:
    try:
        return bool(certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(parent)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _chain_to_anchor(
    leaf: x509.Certificate,
    pool: list[x509.Certificate],
    anchors: list[x509.Certificate],
    at: datetime,
) -> x509.Certificate | None:
    """Walk issuer signatures from the leaf to one of ``anchors``."""

    current = leaf
    for _depth in range(6):
        if not _valid_at(current, at):
            return None
        for anchor in anchors:
            # A trust anchor issues the path; the leaf is never its own anchor.
            if current is not leaf and current == anchor:
                return anchor
            if _is_ca(anchor) and _valid_at(anchor, at) and _issued_by(current, anchor):
                return anchor
        parents = [
            candidate
            for candidate in pool
            if candidate != current and _is_ca(candidate) and _issued_by(current, candidate)
        ]
        if len(parents) != 1:
            return None
        current = parents[0]
    return None


def _verify_attestation_signature(
    leaf: x509.Certificate, alg: Any, signature: bytes, signed: bytes
) -> bool:
    key = leaf.public_key()
    try:
        if alg == -7 and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == -257 and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        elif alg == -8 and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, signed)
        else:
            return False
        return True
    except (InvalidSignature, ValueError):
        return False


def check_attestation(
    record: Mapping[str, Any],
    *,
    credential_status: StepUpClaim,
    pinned_snapshot_hashes: tuple[str, ...] = (),
) -> StepUpClaim:
    checks: list[str] = []
    not_established = ALWAYS_NOT_ESTABLISHED
    registration = record.get("credential_registration")
    row = record.get("step_up_assertion") if isinstance(record.get("step_up_assertion"), Mapping) else {}
    if not isinstance(registration, Mapping):
        return StepUpClaim(
            CLAIM_ATTESTATION,
            INSUFFICIENT,
            "STEP_UP_ATTESTATION_NOT_EXPORTED",
            "the export carries no registration artifact for this credential",
            not_established=not_established + (STEP_UP_HARDWARE_NOT_ESTABLISHED,),
        )
    try:
        try:
            attestation, end = _read_cbor_item(_decode_base64url(registration.get("attestation_object")), 0)
        except ValueError as exc:
            raise _disproved("STEP_UP_ATTESTATION_INVALID", f"attestation object is unreadable: {exc}")
        if not isinstance(attestation, dict) or set(attestation) != {"fmt", "attStmt", "authData"}:
            raise _disproved("STEP_UP_ATTESTATION_INVALID", "attestation object fields are not fmt/attStmt/authData")
        statement = attestation["attStmt"]
        if attestation["fmt"] != "packed" or not isinstance(statement, dict):
            raise _Refused(UNVERIFIABLE, "STEP_UP_ATTESTATION_FORMAT_UNSUPPORTED", "only packed attestation is supported")
        x5c = statement.get("x5c")
        if not isinstance(x5c, list) or not x5c or not all(isinstance(c, bytes) for c in x5c):
            raise _Refused(UNVERIFIABLE, "STEP_UP_ATTESTATION_FORMAT_UNSUPPORTED", "self attestation (no x5c) is not supported")
        auth_data = attestation["authData"]
        if not isinstance(auth_data, bytes):
            raise _disproved("STEP_UP_ATTESTATION_INVALID", "authData is not bytes")
        try:
            _flags, aaguid_bytes, credential_id, public_key = _parse_attested_auth_data(auth_data)
        except ValueError as exc:
            raise _disproved("STEP_UP_ATTESTATION_INVALID", str(exc))
        aaguid = str(uuid.UUID(bytes=aaguid_bytes))
        rp_id = row.get("rp_id")
        if not isinstance(rp_id, str) or auth_data[:32] != hashlib.sha256(rp_id.encode()).digest():
            raise _disproved("STEP_UP_ATTESTATION_RP_ID_HASH_MISMATCH", "the attestation is for another RP ID")
        try:
            exported_id = _decode_base64url(row.get("credential_id"))
            exported_key = _decode_base64url(row.get("public_key_cose"))
        except ValueError:
            raise _disproved("STEP_UP_ATTESTATION_KEY_MISMATCH", "the step-up's credential id or key is unreadable")
        if credential_id != exported_id:
            raise _disproved("STEP_UP_ATTESTATION_KEY_MISMATCH", "the attestation is for another credential id")
        if public_key != exported_key and _read_cbor_item(public_key, 0)[0] != _read_cbor_item(exported_key, 0)[0]:
            raise _disproved("STEP_UP_ATTESTATION_KEY_MISMATCH", "the attestation attests another public key")
        checks.append("attests this credential id and public key for this RP")
        if registration.get("aaguid") != aaguid:
            raise _disproved("STEP_UP_ATTESTATION_AAGUID_MISMATCH", "the exported AAGUID differs from the attested one")
        try:
            leaf = _load_der(x5c[0])
            pool = [_load_der(c) for c in x5c[1:]] + [
                _load_der(c) for c in registration.get("path_building_intermediates") or []
            ]
        except ValueError:
            raise _disproved("STEP_UP_ATTESTATION_CHAIN_INVALID", "a certificate is unreadable")
        try:
            extension = leaf.extensions.get_extension_for_oid(_OID_AAGUID)
        except x509.ExtensionNotFound:
            extension = None
        if extension is not None and (
            extension.critical or extension.value.value != b"\x04\x10" + aaguid_bytes
        ):
            raise _disproved("STEP_UP_ATTESTATION_AAGUID_MISMATCH", "the leaf certificate names another AAGUID")
        checks.append("AAGUID matches the attested credential data and the leaf certificate")

        snapshot = registration.get("admission_snapshot")
        document = snapshot.get("document") if isinstance(snapshot, Mapping) else None
        if not isinstance(document, Mapping):
            raise _Refused(INSUFFICIENT, "STEP_UP_ATTESTATION_SNAPSHOT_MISSING", "no admission snapshot was exported")
        unsigned = {key: value for key, value in document.items() if key != "snapshot_hash"}
        snapshot_hash = "sha256:" + hashlib.sha256(rfc8785.dumps(unsigned)).hexdigest()
        if snapshot_hash != document.get("snapshot_hash") or snapshot_hash != snapshot.get("snapshot_hash"):
            raise _disproved("STEP_UP_ATTESTATION_SNAPSHOT_HASH_MISMATCH", "the admission snapshot hash does not recompute")
        signed = credential_status.details if credential_status.verdict == SUPPORTED else {}
        if signed and (
            signed.get("admission_snapshot_hash") != snapshot_hash
            or signed.get("aaguid") != aaguid
        ):
            raise _disproved(
                "STEP_UP_ATTESTATION_SNAPSHOT_HASH_MISMATCH",
                "Keel's signed manifest records another snapshot or AAGUID for this key",
            )
        if not signed and snapshot_hash not in pinned_snapshot_hashes:
            # An unpinned snapshot is whatever the export says, trust anchors
            # included, so nothing below it would mean anything.
            raise _Refused(
                INSUFFICIENT,
                "STEP_UP_ATTESTATION_SNAPSHOT_UNPINNED",
                "the admission snapshot is pinned neither by Keel's signed manifest "
                "nor by --admission-snapshot-hash",
            )
        checks.append(
            "admission snapshot hash recomputes (RFC 8785) and is pinned"
            + (" by Keel's signed manifest" if signed else " by the caller")
        )
        entries = [
            entry
            for entry in document.get("entries") or []
            if isinstance(entry, Mapping)
            and aaguid in (entry.get("aaguids") or [])
            and entry.get("status") == "admitted"
        ]
        if len(entries) != 1:
            raise _disproved("STEP_UP_ATTESTATION_AAGUID_NOT_ADMITTED", "the AAGUID is not admitted exactly once in the snapshot")
        entry = entries[0]
        # Prefer Keel's signed registration time; the export's copy is unsigned.
        registered_at = _parse_time(signed.get("registered_at") or registration.get("registered_at"))
        if registered_at is None:
            raise _Refused(INSUFFICIENT, "STEP_UP_ATTESTATION_TIME_MISSING", "registered_at is missing")
        valid_from = _parse_time(document.get("valid_from"))
        valid_until = _parse_time(document.get("valid_until"))
        if valid_from is None or valid_until is None or not valid_from <= registered_at < valid_until:
            raise _disproved("STEP_UP_ATTESTATION_SNAPSHOT_NOT_EFFECTIVE", "the snapshot was not effective at registration")
        try:
            anchors = [_load_der(anchor.get("der_base64")) for anchor in entry.get("trust_anchors") or []]
        except (ValueError, AttributeError):
            raise _disproved("STEP_UP_ATTESTATION_CHAIN_INVALID", "a trust anchor is unreadable")
        anchor = _chain_to_anchor(leaf, pool, anchors, registered_at)
        if anchor is None:
            raise _disproved(
                "STEP_UP_ATTESTATION_CHAIN_INVALID",
                "the x5c path does not reach the admitted entry's trust anchor at registration time",
            )
        checks.append("x5c path reaches the admitted entry's trust anchor")
    except _Refused as refused:
        return StepUpClaim(
            CLAIM_ATTESTATION,
            refused.verdict,
            refused.reason_code,
            refused.message,
            checks=tuple(checks),
            not_established=not_established + (STEP_UP_HARDWARE_NOT_ESTABLISHED,),
        )
    details = {
        "aaguid": aaguid,
        "admission_entry_id": entry.get("entry_id"),
        "vendor": entry.get("vendor"),
        "model": entry.get("model"),
        "snapshot_id": document.get("snapshot_id"),
        "snapshot_hash": snapshot_hash,
        "trust_anchor_sha256": "sha256:" + hashlib.sha256(
            anchor.public_bytes(encoding=Encoding.DER)
        ).hexdigest(),
    }
    client_data_b64 = registration.get("registration_client_data_json")
    if client_data_b64 is None:
        return StepUpClaim(
            CLAIM_ATTESTATION,
            INSUFFICIENT,
            "STEP_UP_ATTESTATION_SIGNATURE_UNCHECKED",
            "every attestation check passed except the attestation signature, "
            "which needs the registration clientDataJSON that Keel does not keep",
            checks=tuple(checks),
            not_established=not_established
            + (STEP_UP_ATTESTATION_SIGNATURE_NOT_ESTABLISHED, STEP_UP_HARDWARE_NOT_ESTABLISHED),
            details=details,
        )
    try:
        client_data = _decode_base64url(client_data_b64)
        parsed = strict_json.loads(client_data.decode("utf-8"))
        signature = statement.get("sig")
        if not isinstance(parsed, dict) or parsed.get("type") != "webauthn.create":
            raise ValueError("registration clientDataJSON is not webauthn.create")
        if not isinstance(signature, bytes):
            raise ValueError("attStmt.sig is missing")
    except (ValueError, UnicodeDecodeError) as exc:
        return StepUpClaim(
            CLAIM_ATTESTATION, DISPROVED, "STEP_UP_ATTESTATION_SIGNATURE_INVALID", str(exc),
            checks=tuple(checks),
            not_established=not_established + (STEP_UP_HARDWARE_NOT_ESTABLISHED,),
            details=details,
        )
    if not _verify_attestation_signature(
        leaf, statement.get("alg"), signature, auth_data + hashlib.sha256(client_data).digest()
    ):
        return StepUpClaim(
            CLAIM_ATTESTATION, DISPROVED, "STEP_UP_ATTESTATION_SIGNATURE_INVALID",
            "the attestation signature does not verify under the leaf certificate",
            checks=tuple(checks),
            not_established=not_established + (STEP_UP_HARDWARE_NOT_ESTABLISHED,),
            details=details,
        )
    checks.append("attestation signature under the leaf certificate")
    return StepUpClaim(
        CLAIM_ATTESTATION,
        SUPPORTED,
        "STEP_UP_ATTESTATION_VERIFIED",
        "the registration attestation verifies to an admitted model",
        sentence=(
            f"The key's registration attestation verifies to admitted entry "
            f"{entry.get('entry_id')} ({entry.get('vendor')} {entry.get('model')}) in "
            f"admission snapshot {document.get('snapshot_id')} ({snapshot_hash}), "
            f"AAGUID {aaguid}, and attests this exact public key."
        ),
        checks=tuple(checks),
        not_established=not_established,
        details=details,
    )


# --- Whole document ---------------------------------------------------------

# For an export without Keel's statement.
STEP_UP_LIST_COMPLETENESS = {
    "verdict": "not_established",
    "reason_code": "STEP_UP_LIST_NOT_SIGNED",
    "message": (
        "Keel did not sign this export's list of step-ups, so the list may be incomplete. "
        "A step-up named in a verified credential status manifest must be present"
    ),
}


def export_statement_hash(statement: Mapping[str, Any]) -> str:
    unsigned = {key: statement[key] for key in _EXPORT_STATEMENT_SIGNED_FIELDS}
    return "sha256:" + hashlib.sha256(canonical_json_bytes(unsigned)).hexdigest()


def _present_ids(document: Mapping[str, Any]) -> list[Any]:
    rows = (
        record.get("step_up_assertion") if isinstance(record, Mapping) else None
        for record in document["step_ups"]
    )
    return [row.get("id") if isinstance(row, Mapping) else None for row in rows]


def _manifest_list_problem(
    document: Mapping[str, Any], manifest: ManifestResult
) -> tuple[str, str, str] | None:
    """Why the step-ups are not the ones Keel's signed manifest names, or None.

    The manifest sorts them its own way, so the order proves nothing here. A
    repeated or unlisted step-up already fails where it is checked itself.
    """

    if manifest.verdict != SUPPORTED or manifest.manifest is None:
        return None
    present = _present_ids(document)
    named = [
        entry.get("step_up_assertion_id") if isinstance(entry, Mapping) else None
        for entry in manifest.manifest["step_ups"]
    ]
    missing = [item for item in named if item not in present]
    if not missing:
        return None
    return (
        DISPROVED,
        "STEP_UP_LIST_MISMATCH",
        f"{len(missing)} step-up(s) named in Keel's signed credential status manifest are "
        "missing from the file",
    )


def _export_statement_problem(
    document: Mapping[str, Any],
    manifest: ManifestResult,
    verify_signature: ManifestSignatureCheck | None,
) -> tuple[str, str, str] | None:
    """Why Keel's statement does not cover exactly this list, or None."""

    statement = document.get(EXPORT_STATEMENT_FIELD)
    if statement is None:
        return (
            DISPROVED,
            "STEP_UP_EXPORT_STATEMENT_MISSING",
            "Keel's signed manifest says this export carries a signed list of its step-ups, "
            "but the list was removed",
        )
    if not isinstance(statement, Mapping):
        return DISPROVED, "STEP_UP_EXPORT_STATEMENT_INVALID", "the statement is not an object"
    if statement.get("statement_version") != EXPORT_STATEMENT_VERSION:
        return (
            INSUFFICIENT,
            "STEP_UP_EXPORT_STATEMENT_UNSUPPORTED",
            "the statement has a version this verifier cannot check; use a newer keel-verifier",
        )
    if set(statement) != _EXPORT_STATEMENT_FIELDS:
        return DISPROVED, "STEP_UP_EXPORT_STATEMENT_INVALID", "the statement's fields do not match v1"
    if manifest.verdict != SUPPORTED or manifest.manifest is None:
        return (
            INSUFFICIENT,
            "STEP_UP_EXPORT_STATEMENT_UNCHECKED",
            "the statement belongs to the credential status manifest, which was not verified",
        )
    if export_statement_hash(statement) != statement["content_hash"]:
        return (
            DISPROVED,
            "STEP_UP_EXPORT_STATEMENT_INVALID",
            "content_hash does not match the signed fields",
        )
    if verify_signature is None:
        return (
            INSUFFICIENT,
            "STEP_UP_EXPORT_STATEMENT_UNCHECKED",
            "no Keel trust root was supplied for the statement's signer",
        )
    ok, reason = verify_signature(statement)
    if not ok:
        return (
            DISPROVED,
            "STEP_UP_EXPORT_STATEMENT_SIGNATURE_INVALID",
            reason or "the statement signature does not verify under a pinned Keel key",
        )
    if (
        statement["project_id"] != document.get("project_id")
        or statement["subject"] != document.get("subject")
        or statement["computed_at"] != manifest.manifest["computed_at"]
    ):
        return (
            DISPROVED,
            "STEP_UP_EXPORT_STATEMENT_SCOPE_MISMATCH",
            "the statement was made for another export",
        )
    listed = statement["step_up_assertion_ids"]
    count = statement["step_up_count"]
    if (
        not isinstance(listed, list)
        or not all(isinstance(item, str) for item in listed)
        or len(set(listed)) != len(listed)
        or isinstance(count, bool)
        or not isinstance(count, int)
        or count != len(listed)
    ):
        return (
            DISPROVED,
            "STEP_UP_EXPORT_STATEMENT_INVALID",
            "the statement's count does not match its own list",
        )
    present = _present_ids(document)
    if present != listed:
        missing = [item for item in listed if item not in present]
        extra = [item for item in present if item not in listed]
        if missing:
            detail = f"{len(missing)} listed step-up(s) missing from the file"
        elif extra:
            detail = f"{len(extra)} step-up(s) in the file that Keel did not list"
        else:
            detail = "the step-ups are repeated or in another order"
        return (
            DISPROVED,
            "STEP_UP_LIST_MISMATCH",
            f"the file does not hold the {count} step-up(s) Keel signed: {detail}",
        )
    return None


def _list_completeness(
    document: Mapping[str, Any],
    manifest: ManifestResult,
    verify_signature: ManifestSignatureCheck | None,
) -> tuple[bool, dict[str, Any]]:
    """Whether the list of step-ups may pass, and what is established about it.

    An export from before statements existed may pass and is never called
    complete. What makes a statement due is the signed manifest, so removing the
    statement alone is noticed.
    """

    stated = document.get("credential_status_manifest")
    due = (
        isinstance(stated, Mapping)
        and stated.get("manifest_type") == CREDENTIAL_STATUS_MANIFEST_TYPE_V2
    )
    stated_list = due or EXPORT_STATEMENT_FIELD in document
    try:
        problem = None
        if stated_list:
            problem = _export_statement_problem(document, manifest, verify_signature)
        problem = problem or _manifest_list_problem(document, manifest)
    except Exception as exc:  # noqa: BLE001 - hostile input is a refusal, never a crash
        problem = (
            DISPROVED,
            "STEP_UP_EXPORT_STATEMENT_INVALID",
            f"the statement is malformed: {type(exc).__name__}",
        )
    if problem is not None:
        verdict, code, message = problem
        return False, {"verdict": verdict, "reason_code": code, "message": message}
    if not stated_list:
        return True, dict(STEP_UP_LIST_COMPLETENESS)
    statement = document[EXPORT_STATEMENT_FIELD]
    return True, {
        "verdict": "established",
        "reason_code": "STEP_UP_LIST_SIGNED",
        "message": (
            f"Keel signed this list of {statement['step_up_count']} step-up(s), in this order, "
            f"as every step-up it recorded for this approval by {statement['computed_at']}"
        ),
    }


SENTENCE_HARDWARE = (
    "A registered hardware security key of an admitted model, with user "
    "verification reported by the key, signed these exact approval terms."
)


def _summary_sentence(claims: Mapping[str, StepUpClaim]) -> str | None:
    assertion = claims[CLAIM_ASSERTION]
    status = claims[CLAIM_CREDENTIAL_STATUS]
    attestation = claims[CLAIM_ATTESTATION]
    if assertion.verdict != SUPPORTED:
        return None
    if status.verdict == SUPPORTED and attestation.verdict == SUPPORTED:
        return SENTENCE_HARDWARE
    if status.verdict == SUPPORTED:
        return (
            "A key that Keel's signed manifest records as "
            f"user {assertion.details['principal_id']}'s active authority-capable "
            "credential returned a user-verified assertion over these exact terms. "
            "That it is admitted, attested hardware is not established."
        )
    return (
        "A WebAuthn key with the exported public key returned a user-verified "
        "assertion over these exact terms. Whose key it is, and that it is "
        "attested hardware, are not established."
    )


def _guarded(name: str, run: Callable[[], StepUpClaim]) -> StepUpClaim:
    """Hostile input fails its claim; it never crashes the verification."""

    try:
        return run()
    except Exception as exc:  # noqa: BLE001 - every malformed shape is a refusal
        return StepUpClaim(
            name,
            DISPROVED,
            "STEP_UP_EVIDENCE_MALFORMED",
            f"the evidence is malformed: {type(exc).__name__}",
            not_established=ALWAYS_NOT_ESTABLISHED,
        )


def verify_step_up_evidence(
    document: Any,
    *,
    verify_manifest_signature: ManifestSignatureCheck | None,
    required_claims: tuple[str, ...] = DEFAULT_REQUIRED_CLAIMS,
    pinned_snapshot_hashes: tuple[str, ...] = (),
    verify_statement_signature: ManifestSignatureCheck | None = None,
) -> dict[str, Any]:
    """Check a ``keel.step_up_evidence.v1`` export. Returns a JSON-able report."""

    if not isinstance(document, Mapping) or document.get("profile") != STEP_UP_EVIDENCE_PROFILE:
        return {
            "profile": STEP_UP_EVIDENCE_PROFILE,
            "ok": False,
            "error": "STEP_UP_EVIDENCE_SCHEMA: the document is not keel.step_up_evidence.v1",
            "step_ups": [],
        }
    subject = document.get("subject")
    records = document.get("step_ups")
    if not isinstance(subject, Mapping) or subject.get("kind") != "standing_approval":
        return {
            "profile": STEP_UP_EVIDENCE_PROFILE,
            "ok": False,
            "error": "STEP_UP_EVIDENCE_SCHEMA: subject must be a standing approval",
            "step_ups": [],
        }
    if not isinstance(records, list) or not records:
        return {
            "profile": STEP_UP_EVIDENCE_PROFILE,
            "ok": False,
            "error": "STEP_UP_EVIDENCE_EMPTY: the export carries no step-ups",
            "step_ups": [],
        }
    manifest = check_manifest(
        document.get("credential_status_manifest"),
        verify_signature=verify_manifest_signature,
    )
    if manifest.manifest is not None and manifest.manifest.get("project_id") != document.get("project_id"):
        manifest = ManifestResult(
            DISPROVED,
            "STEP_UP_CREDENTIAL_STATUS_MISMATCH",
            "the manifest names another project than the export",
        )
    results = []
    ok, completeness = _list_completeness(document, manifest, verify_statement_signature)
    seen: set[str] = set()
    for record in records:
        if not isinstance(record, Mapping):
            ok = False
            results.append({"error": "STEP_UP_RECORD_MALFORMED"})
            continue
        assertion = _guarded(
            CLAIM_ASSERTION,
            lambda: check_assertion(
                record, subject=subject, project_id=document.get("project_id")
            ),
        )
        status = _guarded(
            CLAIM_CREDENTIAL_STATUS, lambda: check_credential_status(record, manifest)
        )
        attestation = _guarded(
            CLAIM_ATTESTATION,
            lambda: check_attestation(
                record,
                credential_status=status,
                pinned_snapshot_hashes=pinned_snapshot_hashes,
            ),
        )
        claims = {
            CLAIM_ASSERTION: assertion,
            CLAIM_CREDENTIAL_STATUS: status,
            CLAIM_ATTESTATION: attestation,
        }
        if any(claims[name].verdict != SUPPORTED for name in required_claims):
            ok = False
        not_established = list(ALWAYS_NOT_ESTABLISHED)
        if status.verdict != SUPPORTED:
            not_established.append(STEP_UP_OWNER_NOT_ESTABLISHED)
        if attestation.verdict != SUPPORTED:
            not_established.append(STEP_UP_HARDWARE_NOT_ESTABLISHED)
            if attestation.reason_code == "STEP_UP_ATTESTATION_SIGNATURE_UNCHECKED":
                not_established.append(STEP_UP_ATTESTATION_SIGNATURE_NOT_ESTABLISHED)
        row = record.get("step_up_assertion") if isinstance(record.get("step_up_assertion"), Mapping) else {}
        repeated = str(row.get("id")) in seen
        seen.add(str(row.get("id")))
        if repeated:
            ok = False
        results.append(
            {
                **({"error": "STEP_UP_RECORD_REPEATED"} if repeated else {}),
                "step_up_assertion_id": row.get("id"),
                "purpose": row.get("purpose"),
                "claims": [claim.to_dict() for claim in claims.values()],
                "sentence": _summary_sentence(claims),
                "not_established": not_established,
            }
        )
    return {
        "profile": STEP_UP_EVIDENCE_PROFILE,
        "ok": ok,
        "subject": dict(subject),
        "required_claims": list(required_claims),
        "credential_status_manifest": {
            "verdict": manifest.verdict,
            "reason_code": manifest.reason_code,
            "message": manifest.message,
        },
        "step_ups": results,
        "step_up_count": len(results),
        "completeness": completeness,
    }


__all__ = [
    "ALWAYS_NOT_ESTABLISHED",
    "CLAIM_ASSERTION",
    "CLAIM_ATTESTATION",
    "CLAIM_CREDENTIAL_STATUS",
    "CREDENTIAL_STATUS_MANIFEST_TYPE",
    "CREDENTIAL_STATUS_MANIFEST_TYPE_V2",
    "DEFAULT_REQUIRED_CLAIMS",
    "EXPORT_STATEMENT_VERSION",
    "SENTENCE_HARDWARE",
    "STEP_UP_EVIDENCE_PROFILE",
    "STEP_UP_LIST_COMPLETENESS",
    "StepUpClaim",
    "canonical_json_bytes",
    "challenge_bytes",
    "check_assertion",
    "check_attestation",
    "check_credential_status",
    "check_manifest",
    "export_statement_hash",
    "manifest_hash",
    "terms_digest",
    "verify_step_up_evidence",
]
