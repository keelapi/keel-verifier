"""Which descriptive fields of an export manifest or a checkpoint Keel signed.

The first signature on both artifacts covers only a hash: the export's bytes,
or the checkpoint's chain heads. The fields around it (project, count, times,
identity, the list of required checks) need a second signature:

* an export manifest carries ``envelope_signature``;
* a checkpoint carries ``identity_signature``.

Artifacts from before those existed stay readable, and their fields are
reported as unauthenticated. Removing the second signature leads to the same
report, so it never restores a clean result. A second signature that is there
and does not verify is a failure.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import rfc8785

from keel_verifier import signature_message as _signature_message

EXPORT_ENVELOPE_VERSION = "keel.compliance_export.envelope.v1"
# What the envelope signature is for, inside the signed bytes, so that a signature
# made for one purpose never stands for another. Envelopes from before it have none.
EXPORT_ENVELOPE_PURPOSE = "keel.export_envelope.v1"
# Covers every manifest field, so nothing can be added to the manifest either.
WHOLE_MANIFEST_ENVELOPE_VERSION = "keel.export_manifest.envelope.v2"
# The exact fields a v1 envelope signs (keel-api app/services/export_signing.py). A field the
# manifest lacks is signed as null, so adding one later also breaks the signature.
EXPORT_ENVELOPE_FIELDS = (
    "export_id", "project_id", "project_region_code", "export_type", "format",
    "compressed", "record_count", "content_hash", "filters_hash", "signed_at",
    "key_id", "public_key", "chain_integrity", "artifact_ref", "keel_version",
    "manifest_version", "files", "artifact_class", "operational_label",
    "proof_boundary", "sibling_artifacts", "semantics_pins", "claim_set",
)
_EXPORT_SIGNATURE_FIELDS = (
    "signature", _signature_message.SIGNATURE_MESSAGE_FIELD, "envelope_version", "envelope_signature", "purpose",
)

CHECKPOINT_IDENTITY_VERSION = "keel.integrity_checkpoint.identity.v1"
CHECKPOINT_IDENTITY_FIELDS = (
    "checkpoint_id", "computed_at", "published_at", "composite_hash", "key_id",
    "public_key", "keel_version", "claim_set", "semantics_pins",
)

EXPORT_UNAUTHENTICATED = (
    "The manifest has no envelope signature. Keel's signature covers the export's contents, not the manifest's "
    "project, export id, record count, times, filters or list of required checks: any of them could have been "
    "changed or removed. Exports made before Keel signed manifests look like this, and so does one whose signature "
    "was removed."
)
CHECKPOINT_UNAUTHENTICATED = (
    "The checkpoint has no identity signature. Keel's signature covers its chain heads, not its id, times or list "
    "of required checks: any of them could have been changed or removed. Checkpoints made before Keel signed these "
    "fields look like this, and so does one whose signature was removed. A checkpoint bundle signs all of them."
)

Verify = Callable[[str, bytes, str], bool]


@dataclass(frozen=True)
class SignedDetails:
    status: str  # "authenticated", "unauthenticated", "disproved" or "unsupported"
    message: str
    by: str | None = None
    reason_code: str | None = None

    @property
    def failed(self) -> bool:
        return self.status in {"disproved", "unsupported"}

    @property
    def verdict(self) -> str:
        return "disproved" if self.status == "disproved" else "insufficient_evidence"

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "authenticated_by": self.by, "message": self.message}


def _prefixed_sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def export_envelope_message(manifest: Mapping[str, Any]) -> bytes:
    version = manifest.get("envelope_version")
    if version == WHOLE_MANIFEST_ENVELOPE_VERSION:
        covered = {name: value for name, value in manifest.items()
                   if name not in ("envelope_version", "envelope_signature")}
    else:
        covered = {field: manifest.get(field) for field in EXPORT_ENVELOPE_FIELDS}
    document: dict[str, Any] = {"version": version, "manifest": covered}
    if version == EXPORT_ENVELOPE_VERSION and "purpose" in manifest:
        document["purpose"] = manifest["purpose"]
    canonical = json.dumps(
        document,
        sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    return _prefixed_sha256(canonical).encode("ascii")


def checkpoint_identity_message(checkpoint: Mapping[str, Any]) -> bytes:
    """The version is part of the signed text, so this signature can never stand for a hash-only one."""

    canonical = rfc8785.dumps(
        {"version": CHECKPOINT_IDENTITY_VERSION,
         "checkpoint": {field: checkpoint.get(field) for field in CHECKPOINT_IDENTITY_FIELDS}}
    )
    return f"{CHECKPOINT_IDENTITY_VERSION}\n{_prefixed_sha256(canonical)}".encode("ascii")


def _check(
    body: Mapping[str, Any], *, public_key: str, verify: Verify, version_field: str, signature_field: str,
    versions: tuple[str, ...], message: Callable[[Mapping[str, Any]], bytes], what: str, absent: str, code: str,
) -> SignedDetails:
    # Presence is by name: a null or empty value was put there, not left out.
    if version_field not in body and signature_field not in body:
        return SignedDetails("unauthenticated", absent, reason_code=f"{code}_SIGNATURE_MISSING")
    signature = body.get(signature_field)
    if version_field in body and signature_field in body and isinstance(body[version_field], str) and (
        body[version_field] not in versions
    ):
        return SignedDetails(
            "unsupported",
            f"{what} signature has version {body[version_field]!r}, which this verifier cannot check; "
            "use a newer keel-verifier",
            reason_code=f"{code}_VERSION_UNSUPPORTED",
        )
    try:
        verified = (
            body.get(version_field) in versions
            and isinstance(signature, str)
            and verify(public_key, message(body), signature)
        )
    except (TypeError, ValueError):  # a value no signer could have serialized
        verified = False
    if not verified:
        return SignedDetails(
            "disproved", f"{what} signature does not verify: its fields were altered",
            reason_code=f"{code}_SIGNATURE_INVALID",
        )
    return SignedDetails("authenticated", f"{what} signature verified", signature_field)


def check_export_envelope(manifest: Mapping[str, Any], *, public_key: str, verify: Verify) -> SignedDetails:
    if "purpose" in manifest:
        problem = None
        if manifest["purpose"] != EXPORT_ENVELOPE_PURPOSE:
            problem = f"the manifest signature was made for {manifest['purpose']!r}, not for an export manifest"
        elif "envelope_signature" not in manifest:
            problem = "the manifest states a signed purpose, but its envelope signature was removed"
        if problem is not None:
            return SignedDetails("disproved", problem, reason_code="MANIFEST_ENVELOPE_SIGNATURE_INVALID")

    def verify_typed(key: str, message: bytes, signature: str) -> bool:
        # One signature_message covers both signatures of a manifest; each has its own type.
        return _signature_message.check_digest_signature(
            manifest, name=_signature_message.EXPORT_ENVELOPE, digest=message.decode("ascii"),
            public_key=key, signature=signature, verify=verify,
        ) is None

    return _check(
        manifest, public_key=public_key, verify=verify_typed, version_field="envelope_version",
        signature_field="envelope_signature", message=export_envelope_message,
        versions=(EXPORT_ENVELOPE_VERSION, WHOLE_MANIFEST_ENVELOPE_VERSION),
        what="manifest envelope", absent=EXPORT_UNAUTHENTICATED, code="MANIFEST_ENVELOPE",
    )


def check_checkpoint_identity(checkpoint: Mapping[str, Any], *, public_key: str, verify: Verify) -> SignedDetails:
    return _check(
        checkpoint, public_key=public_key, verify=verify, version_field="identity_version",
        signature_field="identity_signature", versions=(CHECKPOINT_IDENTITY_VERSION,),
        message=checkpoint_identity_message, what="checkpoint identity", absent=CHECKPOINT_UNAUTHENTICATED,
        code="CHECKPOINT_IDENTITY",
    )


def signed_manifest_view(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """An authenticated manifest without the fields its envelope does not cover (storage paths and the like)."""

    if manifest.get("envelope_version") == WHOLE_MANIFEST_ENVELOPE_VERSION:
        return dict(manifest)
    kept = {*EXPORT_ENVELOPE_FIELDS, *_EXPORT_SIGNATURE_FIELDS}
    return {name: value for name, value in manifest.items() if name in kept}
