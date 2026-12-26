#!/usr/bin/env python3
"""Write ``tests/vectors/signatures/typed_v1.json``, the shared typed-signature vectors.

Every implementation that signs or checks these formats must agree on this file.
The framing is written out here on purpose: importing the verifier's own code
would let one mistake pass on both sides.

The keys are throwaway. Each seed is the SHA-256 of a label in this file, so a
signer can reproduce every signature (Ed25519 is deterministic) and nobody can
mistake a key for a real one.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUTPUT = Path(__file__).resolve().parents[1] / "tests/vectors/signatures/typed_v1.json"

NAMES = (
    "compliance_export",
    "export_envelope",
    "integrity_checkpoint",
    "public_key_manifest",
    "evidence_bundle",
    "scope_state",
    "step_up_export",
    "workflow_evidence",
    "scope_state_delta",
    "execution_event",
)
# Signed as the bare digest before typed messages existed. ``scope_state`` signed
# its whole canonical JSON instead, and ``step_up_export`` is new.
BARE_DIGEST_NAMES = tuple(n for n in NAMES if n not in {"scope_state", "step_up_export"})
KEY_LABELS = {"a": "keel typed signature vectors key a", "b": "keel typed signature vectors key b"}
FORMAT = "dsse-digest-v1"


def payload_type(name: str) -> str:
    return f"application/vnd.keel.{name}.digest.v1"


def framed(type_: str, body: bytes, *, type_length: str | None = None, body_length: str | None = None) -> bytes:
    encoded = type_.encode("utf-8")
    return b" ".join(
        (
            b"DSSEv1",
            (type_length or str(len(encoded))).encode("ascii"),
            encoded,
            (body_length or str(len(body))).encode("ascii"),
            body,
        )
    )


def build() -> dict[str, Any]:
    keys = {
        label: Ed25519PrivateKey.from_private_bytes(hashlib.sha256(text.encode()).digest())
        for label, text in KEY_LABELS.items()
    }

    def sign(message: bytes, key: str = "a") -> str:
        return "ed25519:" + base64.b64encode(keys[key].sign(message)).decode("ascii")

    def digest(text: str) -> str:
        return "sha256:" + hashlib.sha256(text.encode()).hexdigest()

    cases: list[dict[str, Any]] = []

    def add(id_: str, checked_as: str, signed_digest: str, message: bytes, *, accepted: bool,
            reason: str, key: str = "a", **extra: Any) -> None:
        cases.append(
            {
                "id": id_,
                "checked_as": checked_as,
                "digest": signed_digest,
                "signature": sign(message, key),
                **extra,
                "accepted": accepted,
                "reason": reason,
                "signer_signed_hex": message.hex(),
            }
        )

    typed = {"signature_message": FORMAT}
    for name in NAMES:
        d = digest(f"document of type {name}")
        body = d.encode("ascii")
        good = framed(payload_type(name), body)
        add(f"{name}/typed", name, d, good, accepted=True, reason="valid", **typed)
        for other in NAMES:
            if other != name:
                add(f"{name}/signed_as_{other}", name, d, framed(payload_type(other), body),
                    accepted=False, reason="signature_invalid", **typed)
        add(f"{name}/field_removed", name, d, good, accepted=False,
            reason="signature_message_required" if name == "step_up_export" else "signature_invalid")
        if name in BARE_DIGEST_NAMES:
            add(f"{name}/old_format", name, d, body, accepted=True, reason="valid")
            add(f"{name}/field_added_to_old_format", name, d, body, accepted=False,
                reason="signature_invalid", **typed)

    name = "compliance_export"
    d = digest(f"document of type {name}")
    body = d.encode("ascii")
    type_ = payload_type(name)
    good = framed(type_, body)
    for id_, value in (
        ("unknown", "dsse-digest-v2"),
        ("empty", ""),
        ("null", None),
        ("other_case", "DSSE-digest-v1"),
        ("trailing_space", "dsse-digest-v1 "),
        ("boolean", True),
        ("list", [FORMAT]),
    ):
        add(f"field_value/{id_}", name, d, good, accepted=False,
            reason="signature_message_unsupported", signature_message=value)
    # An unknown value over an old signature must not fall back to the old message.
    add("field_value/unknown_on_old_format", name, d, body, accepted=False,
        reason="signature_message_unsupported", signature_message="dsse-digest-v2")
    for id_, message in (
        ("type_length_short", framed(type_, body, type_length=str(len(type_) - 1))),
        ("type_length_long", framed(type_, body, type_length=str(len(type_) + 1))),
        ("body_length_short", framed(type_, body, body_length=str(len(body) - 1))),
        ("body_length_long", framed(type_, body, body_length=str(len(body) + 1))),
        ("body_length_leading_zero", framed(type_, body, body_length=f"0{len(body)}")),
        ("body_length_hexadecimal", framed(type_, body, body_length=f"{len(body):x}")),
        ("body_without_prefix", framed(type_, body.removeprefix(b"sha256:"))),
        ("body_raw_digest", framed(type_, bytes.fromhex(d.removeprefix("sha256:")))),
        ("reserved_v2_type", framed(f"application/vnd.keel.{name}.v2+json", body)),
        ("type_other_case", framed(type_.upper(), body)),
        ("newline_separated", good.replace(b" ", b"\n")),
        ("trailing_newline", good + b"\n"),
    ):
        add(f"message/{id_}", name, d, message, accepted=False, reason="signature_invalid", **typed)
    add("other_digest", name, digest("another document"), good, accepted=False,
        reason="signature_invalid", **typed)
    add("other_key", name, d, good, accepted=False, reason="signature_invalid", key="b", **typed)

    return {
        "schema": "keel.typed_signature_vectors.v1",
        "note": (
            "Check each signature with public key a, for the type in checked_as, over digest. "
            "signature_message is the field beside the signature; a case without it has no such "
            "field. signer_signed_hex is what the signer signed, for debugging only: a verifier "
            "builds its own message from checked_as and digest."
        ),
        "message": "\"DSSEv1\" SP len(type) SP type SP len(digest) SP digest, lengths in bytes as decimal ASCII",
        "types": {name: payload_type(name) for name in NAMES},
        "old_format": {
            **{name: "the digest itself" for name in BARE_DIGEST_NAMES},
            "scope_state": "the canonical JSON that the digest is of (no case here)",
            "step_up_export": "none: this type was never signed without signature_message",
        },
        "keys": {
            label: {
                "test_seed": f"sha256({text!r})",
                "public_key": "ed25519:"
                + base64.b64encode(
                    keys[label].public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                ).decode("ascii"),
            }
            for label, text in KEY_LABELS.items()
        },
        "cases": cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed file differs")
    args = parser.parse_args()
    rendered = json.dumps(build(), indent=1, ensure_ascii=True) + "\n"
    if args.check:
        if OUTPUT.read_text("utf-8") != rendered:
            print(f"{OUTPUT} is out of date", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(rendered, "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
