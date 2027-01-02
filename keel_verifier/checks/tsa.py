"""RFC 3161 timestamps: receipts, certificate chains and revocation lists."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from keel_verifier import strict_json
from keel_verifier.checks.constants import (
    PACKAGE_ROOT,
    TSA_CHAIN_VALIDATED,
    TSA_CHAIN_NOT_VALIDATED,
    TSA_CHAIN_INVALID,
)
from keel_verifier.checks.documents import _is_self_attesting_bundle


# ─── Mode 2/3: checkpoint (+ optional TSA) ─────────────────────────


class _DerNode:
    def __init__(self, tag_class: int, constructed: bool, tag_number: int, value: bytes):
        self.tag_class = tag_class
        self.constructed = constructed
        self.tag_number = tag_number
        self.value = value

    @property
    def universal_sequence(self) -> bool:
        return self.tag_class == 0 and self.constructed and self.tag_number == 16

    @property
    def universal_octet_string(self) -> bool:
        return self.tag_class == 0 and not self.constructed and self.tag_number == 4

    def children(self) -> list["_DerNode"]:
        if not self.constructed:
            return []
        out: list[_DerNode] = []
        offset = 0
        while offset < len(self.value):
            child, offset = _read_der_node(self.value, offset)
            out.append(child)
        if offset != len(self.value):
            raise ValueError("DER child parse did not consume value")
        return out


def _read_der_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    count = first & 0x7F
    if count == 0:
        raise ValueError("indefinite DER length is not allowed")
    if count > 4 or offset + count > len(data):
        raise ValueError("invalid DER length")
    length = int.from_bytes(data[offset : offset + count], "big")
    if length < 0x80:
        raise ValueError("non-minimal DER length")
    return length, offset + count


def _read_der_node(data: bytes, offset: int = 0) -> tuple[_DerNode, int]:
    if offset >= len(data):
        raise ValueError("truncated DER tag")
    tag = data[offset]
    offset += 1
    tag_class = tag >> 6
    constructed = bool(tag & 0x20)
    tag_number = tag & 0x1F
    if tag_number == 0x1F:
        raise ValueError("high-tag-number DER is not supported")
    length, offset = _read_der_length(data, offset)
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return _DerNode(tag_class, constructed, tag_number, data[offset:end]), end


def _unwrap_explicit_context(node: _DerNode) -> _DerNode:
    if node.tag_class != 2 or not node.constructed:
        raise ValueError("expected explicit context-specific node")
    children = node.children()
    if len(children) != 1:
        raise ValueError("explicit context node must contain one child")
    return children[0]


def _extract_rfc3161_message_imprint(receipt_der: bytes) -> bytes:
    content_info, end = _read_der_node(receipt_der)
    if end != len(receipt_der) or not content_info.universal_sequence:
        raise ValueError("receipt is not a DER ContentInfo sequence")
    ci_children = content_info.children()
    if len(ci_children) < 2:
        raise ValueError("ContentInfo missing signedData content")

    signed_data = _unwrap_explicit_context(ci_children[1])
    if not signed_data.universal_sequence:
        raise ValueError("signedData content is not a sequence")
    sd_children = signed_data.children()
    if len(sd_children) < 3:
        raise ValueError("SignedData missing encapContentInfo")

    encap = sd_children[2]
    if not encap.universal_sequence:
        raise ValueError("encapContentInfo is not a sequence")
    encap_children = encap.children()
    content_node = next(
        (
            child
            for child in encap_children[1:]
            if child.tag_class == 2 and child.constructed and child.tag_number == 0
        ),
        None,
    )
    if content_node is None:
        raise ValueError("encapContentInfo missing TSTInfo content")
    octets = _unwrap_explicit_context(content_node)
    if not octets.universal_octet_string:
        raise ValueError("TSTInfo content is not an octet string")

    tst_info, tst_end = _read_der_node(octets.value)
    if tst_end != len(octets.value) or not tst_info.universal_sequence:
        raise ValueError("TSTInfo is not a DER sequence")
    tst_children = tst_info.children()
    if len(tst_children) < 3 or not tst_children[2].universal_sequence:
        raise ValueError("TSTInfo missing messageImprint")
    imprint_children = tst_children[2].children()
    if len(imprint_children) < 2 or not imprint_children[1].universal_octet_string:
        raise ValueError("messageImprint missing hashedMessage")
    return imprint_children[1].value


def _verify_tsa_receipt(receipt_b64: str, content_hash_hex: str) -> tuple[bool, str]:
    """Verify the embedded TSA receipt against the checkpoint composite_hash.

    This intentionally performs the verifier's historical offline check only:
    it parses the RFC 3161 TimeStampToken and confirms the MessageImprint
    equals the checkpoint composite hash. Full TSA certificate-chain validation
    is reported by the additive ``checkpoint.tsa_chain.v1`` verdict.
    """
    try:
        raw_der = base64.b64decode(receipt_b64)
        imprint = _extract_rfc3161_message_imprint(raw_der)
        expected = bytes.fromhex(content_hash_hex)
        if imprint != expected:
            return False, "TSA message imprint does not match composite_hash"
        return True, "TSA message imprint matches composite_hash"
    except Exception as exc:
        return False, f"TSA parse/verify failed: {exc}"


TSA_TRUST_SCOPE = (
    "CMS signature, certificate chain, and timestamping purpose are verified "
    "against the release-pinned or supplied CA material."
)
TSA_TRUST_REVOCATION_NOTE = (
    "Release-pinned DigiCert and GlobalSign CRL snapshots are checked at the "
    "RFC 3161 genTime when the bundled TSA trust store validates the chain."
)
TSA_CHAIN_VALIDATION_VALUES = {
    TSA_CHAIN_VALIDATED,
    TSA_CHAIN_NOT_VALIDATED,
    TSA_CHAIN_INVALID,
}
TSA_TRUST_BUNDLE_ID = "keel.tsa_trust_bundle.v1"
TSA_TRUST_BUNDLE_V1_PATH = (
    PACKAGE_ROOT
    / "data"
    / "tsa_trust"
    / "tsa_trust_bundle_v1.json"
)
TSA_TRUST_BUNDLE_V1_HASH = (
    "sha256:37b234aeb17a44eacc711c359191b17b214fbc40fdd94efd49beec0bee2cca54"
)


def _tsa_trust_report_skeleton(
    *,
    ca_bundle_path: str | None,
    openssl_version: str | None,
    trust_bundle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "openssl_version": openssl_version,
        "ca_bundle": (str(Path(ca_bundle_path).expanduser()) if ca_bundle_path else None),
        "trust_bundle": dict(trust_bundle) if isinstance(trust_bundle, dict) else None,
        "revocation_checked": False,
        "verification_scope": TSA_TRUST_SCOPE,
        "revocation_note": TSA_TRUST_REVOCATION_NOTE,
        "tsa_chain_validation": TSA_CHAIN_NOT_VALIDATED,
        "receipts": [],
    }


def _default_tsa_trust() -> dict[str, Any]:
    return _tsa_trust_report_skeleton(ca_bundle_path=None, openssl_version=None)


def _copy_tsa_trust(tsa_trust: dict[str, Any] | None) -> dict[str, Any]:
    source = tsa_trust if isinstance(tsa_trust, dict) else _default_tsa_trust()
    copied = dict(source)
    trust_bundle = source.get("trust_bundle")
    copied["trust_bundle"] = dict(trust_bundle) if isinstance(trust_bundle, dict) else None
    receipts = source.get("receipts")
    copied["receipts"] = (
        [dict(receipt) for receipt in receipts if isinstance(receipt, dict)]
        if isinstance(receipts, list)
        else []
    )
    return copied


def _tsa_trust_receipt_result(
    *,
    provider: str,
    tsa_trust_status: str,
    imprint_match: bool | None,
    cms_signature_valid: bool | None,
    certificate_chain_valid: bool | None,
    eku_checked: bool,
    eku_valid: bool | None,
    revocation_checked: bool = False,
    revocation_valid: bool | None = None,
    gen_time: str | None = None,
    tsa_chain_validation: str = TSA_CHAIN_NOT_VALIDATED,
    reason_code: str | None = None,
    verification_error: str | None = None,
) -> dict[str, Any]:
    if tsa_chain_validation not in TSA_CHAIN_VALIDATION_VALUES:
        raise ValueError(f"invalid TSA chain validation status: {tsa_chain_validation}")
    return {
        "provider": provider,
        "tsa_trust_status": tsa_trust_status,
        "tsa_chain_validation": tsa_chain_validation,
        "imprint_match": imprint_match,
        "cms_signature_valid": cms_signature_valid,
        "certificate_chain_valid": certificate_chain_valid,
        "eku_checked": eku_checked,
        "eku_valid": eku_valid,
        "revocation_checked": revocation_checked,
        "revocation_valid": revocation_valid,
        "gen_time": gen_time,
        "reason_code": reason_code,
        "verification_error": verification_error,
    }


def _parse_openssl_version_for_tsa(version_output: str) -> tuple[bool, str | None]:
    """Return whether an ``openssl version`` string supports TSA trust checks."""
    raw = version_output.strip()
    if not raw:
        return (
            False,
            "OpenSSL version output was empty; OpenSSL 3.x or newer is required "
            "for TSA trust validation.",
        )
    if raw.startswith("LibreSSL"):
        return (
            False,
            "LibreSSL is not supported for TSA trust validation; OpenSSL 3.x or newer is required.",
        )
    match = re.match(r"^OpenSSL\s+([0-9]+(?:\.[0-9]+){0,2}[a-z]*)\b", raw)
    if match is None:
        return (
            False,
            f"Unsupported openssl version output {raw!r}; OpenSSL 3.x or newer "
            "is required for TSA trust validation.",
        )
    version_token = match.group(1)
    major = int(version_token.split(".", 1)[0])
    if major < 3:
        return (
            False,
            f"OpenSSL {version_token} is too old for TSA trust validation; "
            "OpenSSL 3.x or newer is required.",
        )
    return True, None


def _openssl_tsa_bin() -> str:
    return os.getenv("KEEL_OPENSSL_BIN") or "openssl"


def _openssl_tsa_env() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if not key.startswith("SSL_CERT_")}


def _openssl_tsa_runtime_status(openssl_bin: str | None = None) -> dict[str, Any]:
    executable = openssl_bin or _openssl_tsa_bin()
    try:
        completed = subprocess.run(
            [executable, "version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env=_openssl_tsa_env(),
        )
    except FileNotFoundError:
        return {
            "openssl_version": None,
            "supported": False,
            "openssl_bin": executable,
            "verification_error": (
                f"OpenSSL executable not found: {executable}; OpenSSL 3.x or newer is required "
                "for TSA trust validation."
                ),
            }
    except subprocess.TimeoutExpired:
        return {
            "openssl_version": None,
            "supported": False,
            "openssl_bin": executable,
            "verification_error": (
                "OpenSSL version check timed out; OpenSSL 3.x or newer is "
                "required for TSA trust validation."
            ),
        }

    version_text = (completed.stdout or completed.stderr or "").strip()
    if completed.returncode != 0:
        detail = version_text or f"exit code {completed.returncode}"
        return {
            "openssl_version": version_text or None,
            "supported": False,
            "openssl_bin": executable,
            "verification_error": (
                f"OpenSSL version check failed: {detail}; OpenSSL 3.x or newer "
                "is required for TSA trust validation."
            ),
        }
    supported, error = _parse_openssl_version_for_tsa(version_text)
    return {
        "openssl_version": version_text or None,
        "supported": supported,
        "verification_error": error,
        "openssl_bin": executable,
    }


def _sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _load_pem_certificate(data: bytes) -> Any:
    from cryptography import x509 as crypto_x509

    return crypto_x509.load_pem_x509_certificate(data)


def _load_pem_crl(data: bytes) -> Any:
    from cryptography import x509 as crypto_x509

    return crypto_x509.load_pem_x509_crl(data)


def _datetime_to_epoch_seconds(value: datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return int(value.timestamp())


def _datetime_to_z(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _tsa_trust_bundle_error(message: str) -> dict[str, Any]:
    return {
        "ok": False,
        "manifest_path": str(TSA_TRUST_BUNDLE_V1_PATH),
        "verification_error": message,
    }


def _load_tsa_trust_bundle() -> dict[str, Any]:
    manifest_path = TSA_TRUST_BUNDLE_V1_PATH
    try:
        manifest_bytes = manifest_path.read_bytes()
    except OSError as exc:
        return _tsa_trust_bundle_error(f"TSA trust bundle manifest is not readable: {exc}")
    manifest_hash = _sha256_prefixed(manifest_bytes)
    if manifest_hash != TSA_TRUST_BUNDLE_V1_HASH:
        return _tsa_trust_bundle_error(
            "TSA trust bundle manifest hash mismatch: "
            f"expected {TSA_TRUST_BUNDLE_V1_HASH}, got {manifest_hash}"
        )
    try:
        manifest = strict_json.loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        return _tsa_trust_bundle_error(f"TSA trust bundle manifest is invalid JSON: {exc}")
    if manifest.get("id") != TSA_TRUST_BUNDLE_ID or manifest.get("version") != "v1":
        return _tsa_trust_bundle_error("TSA trust bundle manifest id/version mismatch")
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list):
        return _tsa_trust_bundle_error("TSA trust bundle manifest files must be a list")

    root_bytes: list[bytes] = []
    intermediate_bytes: list[bytes] = []
    crl_bytes: list[bytes] = []
    certificates: list[Any] = []
    crls: list[Any] = []
    files: list[dict[str, Any]] = []
    base_dir = manifest_path.parent
    for entry in raw_files:
        if not isinstance(entry, dict):
            return _tsa_trust_bundle_error("TSA trust bundle file entry is not an object")
        relative_path = entry.get("path")
        expected_hash = entry.get("sha256")
        kind = entry.get("kind")
        if not isinstance(relative_path, str) or not isinstance(expected_hash, str):
            return _tsa_trust_bundle_error("TSA trust bundle file entry missing path/hash")
        if kind not in {"root", "intermediate", "crl"}:
            return _tsa_trust_bundle_error(
                f"TSA trust bundle file {relative_path} has invalid kind {kind!r}"
            )
        path = base_dir / relative_path
        try:
            data = path.read_bytes()
        except OSError as exc:
            return _tsa_trust_bundle_error(
                f"TSA trust bundle file {relative_path} is not readable: {exc}"
            )
        actual_hash = _sha256_prefixed(data)
        if actual_hash != expected_hash:
            return _tsa_trust_bundle_error(
                f"TSA trust bundle file {relative_path} hash mismatch: "
                f"expected {expected_hash}, got {actual_hash}"
            )
        file_record = dict(entry)
        file_record["absolute_path"] = str(path)
        files.append(file_record)
        if kind == "root":
            root_bytes.append(data)
            certificates.append(_load_pem_certificate(data))
        elif kind == "intermediate":
            intermediate_bytes.append(data)
            certificates.append(_load_pem_certificate(data))
        else:
            crl_bytes.append(data)
            crls.append(_load_pem_crl(data))

    # The bundle keeps every CRL snapshot it has ever shipped. Each one must
    # still be signed by a vendored issuer certificate: the hash pins prove the
    # bytes are the ones released, this proves the release only ever admitted
    # CA-signed revocation data.
    for crl in crls:
        issuers = [cert for cert in certificates if _cert_name_equal(cert.subject, crl.issuer)]
        if not any(_crl_signed_by(crl, issuer) for issuer in issuers):
            return _tsa_trust_bundle_error(
                "TSA trust bundle CRL snapshot is not signed by a vendored issuer: "
                f"{crl.issuer.rfc4514_string()} lastUpdate "
                f"{_datetime_to_z(crl.last_update_utc)}"
            )

    return {
        "ok": True,
        "id": TSA_TRUST_BUNDLE_ID,
        "hash": manifest_hash,
        "manifest_path": str(manifest_path),
        "manifest": manifest,
        "files": files,
        "root_bytes": root_bytes,
        "intermediate_bytes": intermediate_bytes,
        "crl_bytes": crl_bytes,
        "certificates": certificates,
        "crls": crls,
    }


def _tsa_bundle_report_ref(bundle: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(bundle, dict) or not bundle.get("ok"):
        return None
    manifest = bundle.get("manifest")
    files = bundle.get("files")
    providers = sorted(
        {
            str(item.get("provider"))
            for item in files
            if isinstance(item, dict) and item.get("provider")
        }
    ) if isinstance(files, list) else []
    return {
        "id": TSA_TRUST_BUNDLE_ID,
        "hash": bundle.get("hash"),
        "manifest_path": bundle.get("manifest_path"),
        "generated_at": manifest.get("generated_at") if isinstance(manifest, dict) else None,
        "providers": providers,
    }


def _tsa_receipt_known_public_provider(receipt: dict[str, Any]) -> bool:
    parts = [
        str(receipt.get("provider") or ""),
        str(receipt.get("url") or ""),
        str(receipt.get("tsa_url") or ""),
    ]
    joined = " ".join(parts).lower()
    return "digicert" in joined or "globalsign" in joined


def _extract_rfc3161_token_details(receipt_b64: str) -> dict[str, Any]:
    try:
        from asn1crypto import cms, tsp  # type: ignore[import-untyped]
    except Exception as exc:
        raise ValueError(f"asn1crypto is required for TSA chain validation: {exc}") from exc

    token_der = base64.b64decode(receipt_b64, validate=True)
    content_info = cms.ContentInfo.load(token_der)
    if content_info["content_type"].native != "signed_data":
        raise ValueError("TSA token ContentInfo is not signed_data")
    signed_data = content_info["content"]
    encap = signed_data["encap_content_info"]
    tst_info = tsp.TSTInfo.load(encap["content"].parsed.dump())
    gen_time = tst_info["gen_time"].native
    if not isinstance(gen_time, datetime):
        raise ValueError("TSTInfo genTime is missing or invalid")
    if gen_time.tzinfo is None:
        gen_time = gen_time.replace(tzinfo=timezone.utc)
    # With no fractional digits, genTime represents a whole-second bucket.
    fraction = tst_info["gen_time"].contents.rstrip(b"Z").partition(b".")[2]
    resolution = timedelta(microseconds=10 ** (6 - min(6, len(fraction))))
    accuracy = tst_info["accuracy"].native or {}
    uncertainty = timedelta(
        seconds=accuracy.get("seconds") or 0,
        milliseconds=accuracy.get("millis") or 0,
        microseconds=accuracy.get("micros") or 0,
    )
    if uncertainty < timedelta(0):
        raise ValueError("Negative RFC 3161 time accuracy")

    asn1_certs = [
        cert.chosen
        for cert in (signed_data["certificates"] or [])
        if getattr(cert, "name", None) == "certificate"
    ]
    from cryptography import x509 as crypto_x509

    crypto_certs = [crypto_x509.load_der_x509_certificate(cert.dump()) for cert in asn1_certs]
    signer_cert = None
    signer_infos = signed_data["signer_infos"]
    if len(signer_infos) != 1:
        raise ValueError("TSA token must contain exactly one SignerInfo")
    sid = signer_infos[0]["sid"]
    if sid.name == "issuer_and_serial_number":
        issuer_and_serial = sid.chosen
        serial = int(issuer_and_serial["serial_number"].native)
        issuer_der = issuer_and_serial["issuer"].dump()
        for asn1_cert, crypto_cert in zip(asn1_certs, crypto_certs):
            if int(asn1_cert.serial_number) == serial and asn1_cert.issuer.dump() == issuer_der:
                signer_cert = crypto_cert
                break
    elif sid.name == "subject_key_identifier":
        from cryptography.x509.oid import ExtensionOID

        key_id = bytes(sid.chosen.native)
        for crypto_cert in crypto_certs:
            try:
                ski = crypto_cert.extensions.get_extension_for_oid(
                    ExtensionOID.SUBJECT_KEY_IDENTIFIER
                ).value.digest
            except Exception:
                continue
            if ski == key_id:
                signer_cert = crypto_cert
                break
    if signer_cert is None:
        raise ValueError("TSA signer certificate is not embedded in the token")
    return {
        "token_der": token_der,
        "gen_time": gen_time,
        "gen_time_iso": _datetime_to_z(gen_time),
        "time_lower": gen_time - uncertainty,
        "time_upper": gen_time + resolution + uncertainty,
        "certificates": crypto_certs,
        "signer_cert": signer_cert,
    }


def _cert_name_equal(left: Any, right: Any) -> bool:
    return left.public_bytes() == right.public_bytes()


TSA_REVOCATION_CHAIN_MAX_DEPTH = 8


def _cert_der(cert: Any) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding

    return cert.public_bytes(Encoding.DER)


def _cert_directly_issued_by(cert: Any, issuer: Any) -> bool:
    """True only when ``issuer``'s name matches AND its key verifies ``cert``."""
    try:
        cert.verify_directly_issued_by(issuer)
    except Exception:
        return False
    return True


def _tsa_bundle_trust_roots(bundle: dict[str, Any], certificates: list[Any]) -> set[bytes]:
    """DER of the bundle's self-issued trust roots (the OpenSSL CAfile set).

    A root is trusted because the release pins its bytes, not because of its
    own self-signature (DigiCert Assured ID Root CA still self-signs with
    SHA-1), so only the self-issued name is required of it here.
    """
    root_ders: set[bytes] | None = None
    root_bytes = bundle.get("root_bytes")
    if root_bytes:
        root_ders = set()
        for pem in root_bytes:
            try:
                root_ders.add(_cert_der(_load_pem_certificate(pem)))
            except Exception:
                continue
    roots = set()
    for cert in certificates:
        der = _cert_der(cert)
        if root_ders is not None and der not in root_ders:
            continue
        if _cert_name_equal(cert.subject, cert.issuer):
            roots.add(der)
    return roots


def _build_certificate_chain(
    signer_cert: Any,
    candidates: list[Any],
    trust_roots: set[bytes],
) -> list[Any] | None:
    """Resolve signer -> ... -> bundled self-signed root for revocation checks.

    Only trusted, release-pinned certificates may be passed as ``candidates``:
    the certificate set inside an RFC 3161 token is unsigned, so anything taken
    from it could be substituted. Each issuer is selected by verifying the
    child's signature with the candidate's key, not by name alone; when several
    same-name candidates verify, each is tried in order. Returns ``None`` unless
    the path ends at a certificate in ``trust_roots``.
    """

    def extend(chain: list[Any], seen: set[bytes]) -> list[Any] | None:
        current = chain[-1]
        if len(chain) > 1 and _cert_der(current) in trust_roots:
            return chain
        if len(chain) > TSA_REVOCATION_CHAIN_MAX_DEPTH:
            return None
        for candidate in candidates:
            der = _cert_der(candidate)
            if der in seen:
                continue
            if not _cert_directly_issued_by(current, candidate):
                continue
            resolved = extend(chain + [candidate], seen | {der})
            if resolved is not None:
                return resolved
        return None

    return extend([signer_cert], {_cert_der(signer_cert)})


def _issuer_crls_for_cert(cert: Any, issuer_cert: Any, crls: list[Any]) -> list[Any]:
    """Return every bundled CRL snapshot published by ``cert``'s resolved issuer.

    A snapshot counts only when its issuer name matches AND its signature
    verifies with the key of the issuer certificate in the resolved chain, so a
    same-name CRL from a different key never supplies coverage or revocations.
    """
    return [
        crl
        for crl in crls
        if _cert_name_equal(crl.issuer, cert.issuer) and _crl_signed_by(crl, issuer_cert)
    ]


def _crl_signed_by(crl: Any, issuer_cert: Any) -> bool:
    try:
        return bool(crl.is_signature_valid(issuer_cert.public_key()))
    except Exception:
        return False


def _crl_covers(crl: Any, gen_time: datetime) -> bool:
    last_update = crl.last_update_utc
    next_update = crl.next_update_utc
    return (
        last_update is not None
        and next_update is not None
        and last_update <= gen_time < next_update
    )


def _crl_invalidity_date(revoked_cert: Any) -> datetime | None:
    from cryptography.x509.oid import CRLEntryExtensionOID

    try:
        invalidity = revoked_cert.extensions.get_extension_for_oid(
            CRLEntryExtensionOID.INVALIDITY_DATE
        ).value.invalidity_date_utc
    except Exception:
        return None
    return invalidity


def _check_release_pinned_revocation(
    *,
    details: dict[str, Any],
    bundle: dict[str, Any],
) -> tuple[bool, str | None, str | None]:
    gen_time = details["gen_time"]
    signer_cert = details["signer_cert"]
    # The issuer path is built from release-pinned bundle certificates only;
    # certificates embedded in the token are unsigned and never trusted here.
    candidates = list(bundle.get("certificates") or [])
    crls = list(bundle.get("crls") or [])
    chain = _build_certificate_chain(
        signer_cert, candidates, _tsa_bundle_trust_roots(bundle, candidates)
    )
    if chain is None:
        return (
            False,
            "not_validated_release_pinned_chain_unresolved",
            "release-pinned TSA certificate chain could not be resolved",
        )

    # Snapshot selection (keel.tsa_trust_bundle.v1 crl_selection_rule): the
    # bundle keeps every CRL snapshot ever shipped, so a receipt is judged
    # against the issuer's snapshot history rather than only the newest one.
    #   1. Revocation: EVERY snapshot from the issuer is consulted, whatever
    #      its window. Any entry for the certificate with revocationDate or
    #      invalidityDate at or before genTime invalidates the chain. Later
    #      snapshots carry later knowledge (e.g. a backdated keyCompromise
    #      invalidityDate), and a later snapshot cannot hide an entry an older
    #      one carried (a certificateHold lifted later still rejects).
    #      Only snapshots signed by the resolved issuer certificate count.
    #   2. Coverage: at least one snapshot must satisfy
    #      thisUpdate <= genTime < nextUpdate. Without one the revocation status
    #      at genTime is unknown and the check fails closed as stale.
    for cert, issuer_cert in zip(chain, chain[1:]):
        issuer_crls = _issuer_crls_for_cert(cert, issuer_cert, crls)
        if not issuer_crls:
            return (
                False,
                "not_validated_revocation_snapshot_missing",
                "release-pinned CRL snapshot is missing for a TSA chain issuer",
            )
        for crl in issuer_crls:
            revoked_cert = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
            if revoked_cert is None:
                continue
            effective_dates = [revoked_cert.revocation_date_utc]
            invalidity_date = _crl_invalidity_date(revoked_cert)
            if invalidity_date is not None:
                effective_dates.append(invalidity_date)
            if any(date <= gen_time for date in effective_dates):
                return (
                    False,
                    "tsa_certificate_revoked_at_gentime",
                    "TSA certificate was revoked or invalid at TSA genTime",
                )
        if not any(_crl_covers(crl, gen_time) for crl in issuer_crls):
            return (
                False,
                "not_validated_revocation_snapshot_stale",
                "no release-pinned CRL snapshot covers TSA genTime",
            )
    return True, None, None


def _write_tsa_trust_files(
    tmpdir: Path,
    *,
    bundle: dict[str, Any] | None,
    ca_bundle_path: str | None,
) -> tuple[Path | None, Path | None, bool, str | None]:
    if bundle is not None and bundle.get("ok"):
        roots_path = tmpdir / "release-roots.pem"
        roots_path.write_bytes(b"".join(bundle.get("root_bytes") or []))
        intermediates = b"".join(bundle.get("intermediate_bytes") or [])
        intermediates_path = None
        if intermediates:
            intermediates_path = tmpdir / "release-intermediates.pem"
            intermediates_path.write_bytes(intermediates)
        return roots_path, intermediates_path, True, None

    if ca_bundle_path:
        ca_bundle = Path(ca_bundle_path).expanduser()
        if not ca_bundle.is_file():
            return None, None, False, "TSA CA bundle is not readable"
        try:
            with ca_bundle.open("rb"):
                pass
        except OSError:
            return None, None, False, "TSA CA bundle is not readable"
        return ca_bundle, None, False, None

    return None, None, False, "release-pinned TSA trust bundle is unavailable"


def _verify_tsa_receipt_authenticity_openssl(
    receipt: dict[str, Any],
    content_hash_hex: str,
    *,
    ca_bundle_path: str | None,
    trust_bundle: dict[str, Any] | None = None,
    openssl_runtime: dict[str, Any] | None = None,
) -> dict[str, Any]:
    provider = str(receipt.get("provider") or "unknown")
    if provider == "unknown" and _tsa_receipt_known_public_provider(receipt):
        provider = str(receipt.get("url") or receipt.get("tsa_url"))
    receipt_b64 = receipt.get("receipt_b64")
    if not isinstance(receipt_b64, str):
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=False,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=False,
            eku_valid=None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code="tsa_receipt_missing",
            verification_error="receipt_b64 missing",
        )

    imprint_ok, imprint_reason = _verify_tsa_receipt(receipt_b64, content_hash_hex)
    if not imprint_ok:
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=False,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=False,
            eku_valid=None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code="tsa_imprint_mismatch",
            verification_error=imprint_reason,
        )

    try:
        details = _extract_rfc3161_token_details(receipt_b64)
    except Exception as exc:
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=True,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=False,
            eku_valid=None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code="tsa_token_chain_parse_failed",
            verification_error=f"TSA token chain parse failed: {exc}",
        )
    gen_time_iso = details.get("gen_time_iso") if isinstance(details, dict) else None

    runtime = openssl_runtime or _openssl_tsa_runtime_status()
    if not runtime.get("supported"):
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="unsupported_runtime",
            imprint_match=True,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=False,
            eku_valid=None,
            gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
            tsa_chain_validation=TSA_CHAIN_NOT_VALIDATED,
            reason_code="not_validated_unsupported_openssl_runtime",
            verification_error=str(
                runtime.get("verification_error")
                or "OpenSSL 3.x or newer is required for TSA trust validation."
            ),
        )

    with tempfile.TemporaryDirectory(prefix="keel-tsa-verify-") as tmpdir:
        tmp_path = Path(tmpdir)
        ca_file, untrusted_file, release_pinned, material_error = _write_tsa_trust_files(
            tmp_path,
            bundle=trust_bundle,
            ca_bundle_path=ca_bundle_path,
        )
        if material_error is not None or ca_file is None:
            trust_status = (
                "invalid"
                if trust_bundle is not None and not trust_bundle.get("ok")
                else "not_validated"
            )
            return _tsa_trust_receipt_result(
                provider=provider,
                tsa_trust_status=trust_status,
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=False,
                eku_valid=None,
                gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
                tsa_chain_validation=(
                    TSA_CHAIN_INVALID if trust_status == "invalid" else TSA_CHAIN_NOT_VALIDATED
                ),
                reason_code=(
                    "tsa_trust_bundle_invalid"
                    if trust_status == "invalid"
                    else "not_validated_release_pinned_trust_unavailable"
                ),
                verification_error=material_error,
            )
        token_path = Path(tmpdir) / "receipt-token.der"
        token_path.write_bytes(details["token_der"])
        cmd = [
            str(runtime.get("openssl_bin") or _openssl_tsa_bin()),
            "ts",
            "-verify",
            "-token_in",
            "-digest",
            content_hash_hex,
            "-sha256",
            "-in",
            str(token_path),
            "-CAfile",
            str(ca_file),
            "-purpose",
            "timestampsign",
            "-attime",
            str(_datetime_to_epoch_seconds(details["gen_time"])),
        ]
        if untrusted_file is not None:
            cmd.extend(["-untrusted", str(untrusted_file)])
        # OpenSSL treats any CRL entry as revoked even when revocationDate is
        # after -attime for RFC 3161 verification. Keep OpenSSL on signature,
        # path, EKU, and certificate-time validation; enforce CRL temporal
        # semantics below with the release-pinned snapshots.
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                env=_openssl_tsa_env(),
            )
        except FileNotFoundError:
            return _tsa_trust_receipt_result(
                provider=provider,
                tsa_trust_status="unsupported_runtime",
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=False,
                eku_valid=None,
                gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
                tsa_chain_validation=TSA_CHAIN_NOT_VALIDATED,
                reason_code="not_validated_unsupported_openssl_runtime",
                verification_error="OpenSSL executable not found during TSA verification",
            )
        except subprocess.TimeoutExpired:
            return _tsa_trust_receipt_result(
                provider=provider,
                tsa_trust_status="invalid",
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=True,
                eku_valid=False,
                gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
                tsa_chain_validation=TSA_CHAIN_INVALID,
                reason_code="tsa_chain_validation_timeout",
                verification_error="OpenSSL TSA verification timed out",
            )

    if completed.returncode != 0:
        error_text = (completed.stderr or completed.stdout or "").strip()
        normalized_error = error_text.lower()
        unknown_chain = (
            "unable to get local issuer certificate" in normalized_error
            or "self-signed certificate" in normalized_error
            or "self signed certificate" in normalized_error
            or "unable to get issuer certificate" in normalized_error
        )
        if release_pinned and unknown_chain and not _tsa_receipt_known_public_provider(receipt):
            return _tsa_trust_receipt_result(
                provider=provider,
                tsa_trust_status="not_validated",
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=True,
                eku_valid=False,
                gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
                tsa_chain_validation=TSA_CHAIN_NOT_VALIDATED,
                reason_code="not_validated_release_pinned_trust_unavailable",
                verification_error=error_text
                or "TSA chain is outside the release-pinned trust bundle",
            )
        reason_code = "tsa_chain_validation_failed"
        if "certificate revoked" in normalized_error:
            reason_code = "tsa_certificate_revoked_at_gentime"
        elif "crl has expired" in normalized_error:
            reason_code = "not_validated_revocation_snapshot_stale"
        elif "unsuitable certificate purpose" in normalized_error:
            reason_code = "tsa_timestamping_eku_invalid"
        elif "certificate has expired" in normalized_error or "not yet valid" in normalized_error:
            reason_code = "tsa_certificate_time_invalid_at_gentime"
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=True,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=True,
            eku_valid=False,
            gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code=reason_code,
            verification_error=error_text or "OpenSSL TSA verification failed",
        )

    if not release_pinned:
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="not_validated",
            imprint_match=True,
            cms_signature_valid=True,
            certificate_chain_valid=True,
            eku_checked=True,
            eku_valid=True,
            revocation_checked=False,
            revocation_valid=None,
            gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
            tsa_chain_validation=TSA_CHAIN_NOT_VALIDATED,
            reason_code="not_validated_release_pinned_revocation_unavailable",
            verification_error=(
                "TSA chain matched the supplied CA bundle, but no release-pinned "
                "revocation snapshot is available for that bundle"
            ),
        )

    revocation_ok, revocation_reason, revocation_error = _check_release_pinned_revocation(
        details=details,
        bundle=trust_bundle or {},
    )
    if not revocation_ok:
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=True,
            cms_signature_valid=True,
            certificate_chain_valid=True,
            eku_checked=True,
            eku_valid=True,
            revocation_checked=True,
            revocation_valid=False,
            gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code=revocation_reason,
            verification_error=revocation_error,
        )

    return _tsa_trust_receipt_result(
        provider=provider,
        tsa_trust_status="valid",
        imprint_match=True,
        cms_signature_valid=True,
        certificate_chain_valid=True,
        eku_checked=True,
        eku_valid=True,
        revocation_checked=True,
        revocation_valid=True,
        gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
        tsa_chain_validation=TSA_CHAIN_VALIDATED,
        reason_code="tsa_chain_validated",
        verification_error=None,
    )


def _checkpoint_tsa_receipts(cp: dict[str, Any]) -> list[dict[str, Any]]:
    """Return TSA receipt payloads, preferring multi-receipt checkpoints."""
    raw_receipts = cp.get("tsa_receipts")
    if isinstance(raw_receipts, list):
        receipts: list[dict[str, Any]] = []
        for index, receipt in enumerate(raw_receipts, start=1):
            if isinstance(receipt, dict):
                receipts.append(receipt)
            else:
                receipts.append(
                    {
                        "_invalid": f"tsa_receipts[{index}] is not an object",
                    }
                )
        if receipts:
            return receipts

    tsa = cp.get("tsa")
    if isinstance(tsa, dict) and isinstance(tsa.get("receipt_b64"), str):
        return [tsa]
    return []


def _build_tsa_trust_report(
    raw_receipts: list[dict[str, Any]],
    content_hash_hex: str | None,
    *,
    ca_bundle_path: str | None,
) -> dict[str, Any]:
    trust_bundle = None if ca_bundle_path else _load_tsa_trust_bundle()
    if not ca_bundle_path and not raw_receipts:
        return _tsa_trust_report_skeleton(
            ca_bundle_path=None,
            openssl_version=None,
            trust_bundle=_tsa_bundle_report_ref(trust_bundle),
        )
    if not ca_bundle_path and isinstance(trust_bundle, dict) and not trust_bundle.get("ok"):
        report = _tsa_trust_report_skeleton(
            ca_bundle_path=None,
            openssl_version=None,
        )
        report["trust_bundle"] = {
            "id": TSA_TRUST_BUNDLE_ID,
            "manifest_path": trust_bundle.get("manifest_path"),
            "verification_error": trust_bundle.get("verification_error"),
        }
        report["tsa_chain_validation"] = TSA_CHAIN_INVALID
        report["receipts"] = [
            _tsa_trust_receipt_result(
                provider=str(receipt.get("provider") or "unknown"),
                tsa_trust_status="invalid",
                imprint_match=None,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=False,
                eku_valid=None,
                tsa_chain_validation=TSA_CHAIN_INVALID,
                reason_code="tsa_trust_bundle_invalid",
                verification_error=str(trust_bundle.get("verification_error")),
            )
            for receipt in raw_receipts
        ]
        return report

    runtime = _openssl_tsa_runtime_status()
    report = _tsa_trust_report_skeleton(
        ca_bundle_path=ca_bundle_path,
        openssl_version=runtime.get("openssl_version"),
        trust_bundle=_tsa_bundle_report_ref(trust_bundle),
    )
    if not content_hash_hex:
        report["receipts"] = [
            _tsa_trust_receipt_result(
                provider=str(receipt.get("provider") or "unknown"),
                tsa_trust_status="invalid",
                imprint_match=False,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=False,
                eku_valid=None,
                tsa_chain_validation=TSA_CHAIN_INVALID,
                reason_code="tsa_composite_hash_unavailable",
                verification_error=(
                    "checkpoint composite_hash unavailable; TSA trust validation cannot run"
                ),
            )
            for receipt in raw_receipts
        ]
        return report

    report["receipts"] = [
        _verify_tsa_receipt_authenticity_openssl(
            receipt,
            content_hash_hex,
            ca_bundle_path=ca_bundle_path,
            trust_bundle=trust_bundle if isinstance(trust_bundle, dict) else None,
            openssl_runtime=runtime,
        )
        for receipt in raw_receipts
    ]
    report["revocation_checked"] = any(
        isinstance(receipt, dict) and receipt.get("revocation_checked") is True
        for receipt in report["receipts"]
    )
    report["tsa_chain_validation"] = _tsa_chain_validation_aggregate(report["receipts"])
    return report


def _tsa_chain_validation_aggregate(receipts: list[dict[str, Any]] | None) -> str:
    if not receipts:
        return TSA_CHAIN_NOT_VALIDATED
    statuses = [
        receipt.get("tsa_chain_validation") for receipt in receipts if isinstance(receipt, dict)
    ]
    if any(status == TSA_CHAIN_INVALID for status in statuses):
        return TSA_CHAIN_INVALID
    if statuses and all(status == TSA_CHAIN_VALIDATED for status in statuses):
        return TSA_CHAIN_VALIDATED
    return TSA_CHAIN_NOT_VALIDATED


def _tsa_trust_has_failure(tsa_trust: dict[str, Any] | None) -> bool:
    if not isinstance(tsa_trust, dict):
        return False
    receipts = tsa_trust.get("receipts")
    if not isinstance(receipts, list):
        return False
    return any(
        isinstance(receipt, dict) and receipt.get("tsa_chain_validation") == TSA_CHAIN_INVALID
        for receipt in receipts
    )


def _tsa_chain_is_validated(tsa_trust: dict[str, Any] | None) -> bool:
    if not isinstance(tsa_trust, dict):
        return False
    return tsa_trust.get("tsa_chain_validation") == TSA_CHAIN_VALIDATED


def _load_checkpoint_body_for_tsa_trust(path: str | Path) -> dict[str, Any] | None:
    try:
        body = strict_json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None
    if _is_self_attesting_bundle(body):
        body = body.get("body")
    return body if isinstance(body, dict) else None


def _single_line_error(value: Any) -> str:
    text = str(value or "OpenSSL TSA verification failed").strip()
    return " ".join(text.split())


def _print_tsa_trust_human(tsa_trust: dict[str, Any]) -> None:
    receipts = tsa_trust.get("receipts")
    if not isinstance(receipts, list) or not receipts:
        return
    ca_bundle = tsa_trust.get("ca_bundle")
    if ca_bundle:
        print(
            "  TSA TRUST:    chain, signature, and timestamping purpose checked "
            f"against supplied CA bundle: {ca_bundle}"
        )
        print(
            "    Revocation: release-pinned revocation snapshot not available for supplied CA bundle."
        )
    elif tsa_trust.get("trust_bundle"):
        bundle = tsa_trust["trust_bundle"]
        print(
            "  TSA TRUST:    release-pinned chain, signature, timestamping purpose, "
            f"and CRL snapshot checked: {bundle.get('id')} {bundle.get('hash')}"
        )
    for index, receipt in enumerate(receipts, start=1):
        if not isinstance(receipt, dict):
            continue
        status = receipt.get("tsa_chain_validation")
        if status == "skipped":
            continue
        label = receipt.get("provider") or f"receipt {index}"
        if status == TSA_CHAIN_VALIDATED:
            print(
                f"  TSA[{index}] TRUST: VALIDATED ({label}: chain/signature/purpose "
                "and release-pinned revocation verified at genTime)"
            )
        elif status == TSA_CHAIN_NOT_VALIDATED:
            print(
                f"  TSA[{index}] TRUST: NOT VALIDATED ({label}: "
                f"{_single_line_error(receipt.get('verification_error'))})",
                file=sys.stderr,
            )
        else:
            print(
                f"  TSA[{index}] TRUST: FAILED ({label}: "
                f"{_single_line_error(receipt.get('verification_error'))})",
                file=sys.stderr,
            )
