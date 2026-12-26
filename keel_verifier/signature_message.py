"""What Keel's digest signatures sign, and for which kind of document.

The first signatures cover only ``sha256:<hex>``. Such a signature does not say
what it was made for, so one made over a checkpoint also verifies over an export
with the same digest. Newer ones cover the digest inside a DSSE v1 frame that
names the type::

    "DSSEv1" SP len(type) SP type SP len(digest) SP digest

They carry ``signature_message: "dsse-digest-v1"`` beside the signature.

The type always comes from what the caller is checking, never from the document.
The field only selects one of the two messages, so adding or removing it makes
the signature fail.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

SIGNATURE_MESSAGE_FIELD = "signature_message"
DSSE_DIGEST_V1 = "dsse-digest-v1"

COMPLIANCE_EXPORT = "compliance_export"
EXPORT_ENVELOPE = "export_envelope"
INTEGRITY_CHECKPOINT = "integrity_checkpoint"
PUBLIC_KEY_MANIFEST = "public_key_manifest"
EVIDENCE_BUNDLE = "evidence_bundle"
SCOPE_STATE = "scope_state"
STEP_UP_EXPORT = "step_up_export"
WORKFLOW_EVIDENCE = "workflow_evidence"
SCOPE_STATE_DELTA = "scope_state_delta"
EXECUTION_EVENT = "execution_event"
NAMES = frozenset(
    {
        COMPLIANCE_EXPORT, EXPORT_ENVELOPE, INTEGRITY_CHECKPOINT, PUBLIC_KEY_MANIFEST, EVIDENCE_BUNDLE,
        SCOPE_STATE, STEP_UP_EXPORT, WORKFLOW_EVIDENCE, SCOPE_STATE_DELTA, EXECUTION_EVENT,
    }
)
# Keel never signed these without a type, so a missing field is not an older document.
ALWAYS_TYPED = frozenset({STEP_UP_EXPORT})

# Set this to refuse old-format signatures on documents dated from then on. It can
# be set only once Keel's service signs every document type with its type. A public
# key list has no signed date, so this does not reach one.
OLD_FORMAT_REFUSED_FROM: datetime | None = None

UNSUPPORTED = "SIGNATURE_MESSAGE_UNSUPPORTED"
TYPE_REQUIRED = "SIGNATURE_MESSAGE_REQUIRED"
INVALID = "SIGNATURE_VERIFICATION_FAILED"

Verify = Callable[[str, bytes, str], bool]


@dataclass(frozen=True)
class SignatureProblem:
    reason_code: str
    message: str

    @property
    def verdict(self) -> str:
        """An unknown format is not evidence of tampering; it is still never a pass."""
        return "insufficient_evidence" if self.reason_code == UNSUPPORTED else "disproved"

    def code(self, invalid: str) -> str:
        """The reason code to report, where the caller has its own name for a bad signature."""
        return invalid if self.reason_code == INVALID else self.reason_code

    def text(self, invalid: str) -> str:
        return invalid if self.reason_code == INVALID else self.message


def typed_message(name: str, digest: str) -> bytes:
    if name not in NAMES:
        raise ValueError(f"unknown signed document type {name!r}")
    payload_type = f"application/vnd.keel.{name}.digest.v1".encode("ascii")
    body = digest.encode("ascii")
    return b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type, len(body), body)


def check_digest_signature(
    holder: Mapping[str, Any],
    *,
    name: str,
    digest: str,
    public_key: str,
    signature: Any,
    verify: Verify,
    signed_at: datetime | None = None,
    old_message: bytes | None = None,
) -> SignatureProblem | None:
    """Return why ``signature`` is not Keel's over this type and digest, or None.

    ``holder`` is the object that carries the signature. ``old_message`` is what
    the old format signed when that was not the digest itself.
    """

    if SIGNATURE_MESSAGE_FIELD in holder:
        stated = holder[SIGNATURE_MESSAGE_FIELD]
        if stated != DSSE_DIGEST_V1:
            return SignatureProblem(
                UNSUPPORTED,
                f"signature_message {stated!r} is not a format this verifier can check; "
                "use a newer keel-verifier",
            )
        message = typed_message(name, digest)
    else:
        if name in ALWAYS_TYPED:
            return SignatureProblem(
                TYPE_REQUIRED, "the signature does not say what it signs: signature_message is missing"
            )
        if (
            OLD_FORMAT_REFUSED_FROM is not None
            and signed_at is not None
            and signed_at >= OLD_FORMAT_REFUSED_FROM
        ):
            return SignatureProblem(
                TYPE_REQUIRED,
                "the signature has the old format, which does not say what it signs, "
                "but Keel signs every document of this date with its type",
            )
        message = digest.encode("utf-8") if old_message is None else old_message
    if not isinstance(signature, str) or not verify(public_key, message, signature):
        return SignatureProblem(INVALID, "signature verification failed")
    return None
