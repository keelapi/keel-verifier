"""Ed25519 signature checks and the bytes they cover."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from keel_verifier.canonical.permit_binding import (
    digest_or_no_canonical_form,
    compute_canonical_binding_hash as _canonical_permit_binding_hash,
)
from keel_verifier import signature_message as _signature_message
from keel_verifier.signature_message import SignatureProblem


def _verify_ed25519(pub_b64: str, signed_message: bytes, sig_b64: str) -> bool:
    try:
        pub_bytes = base64.b64decode(pub_b64.removeprefix("ed25519:"), validate=True)
        sig_bytes = base64.b64decode(sig_b64.removeprefix("ed25519:"), validate=True)
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(sig_bytes, signed_message)
        return True
    except Exception:
        return False


def _digest_signature_problem(
    holder: Mapping[str, Any],
    *,
    name: str,
    digest: str,
    public_key: str,
    signature: Any,
    signed_at: datetime | None = None,
    old_message: bytes | None = None,
) -> SignatureProblem | None:
    """Check a signature over a digest for the document type the caller expects."""

    return _signature_message.check_digest_signature(
        holder,
        name=name,
        digest=digest,
        public_key=public_key,
        signature=signature,
        verify=_verify_ed25519,
        signed_at=signed_at,
        old_message=old_message,
    )


def _public_key_fingerprint(pub_b64: str) -> str:
    raw = base64.b64decode(pub_b64.removeprefix("ed25519:"))
    return f"sha256:{hashlib.sha256(raw).hexdigest()[:32]}"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_json_bytes(value: Any) -> bytes:
    return _canonical_json(value).encode("utf-8")


def _bundle_canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _compute_canonical_binding_hash(payload: dict[str, Any]) -> str:
    return str(digest_or_no_canonical_form(_canonical_permit_binding_hash, payload))


def _binding_key_id_from_public_key(public_key: str) -> str:
    raw = base64.b64decode(public_key.removeprefix("ed25519:"))
    return hashlib.sha256(raw).hexdigest()[:16]
