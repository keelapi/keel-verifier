"""Append fresh release-pinned TSA CRL snapshots to the trust bundle.

The bundled CRLs expire on the CAs' own schedule (GlobalSign ~13 days, DigiCert
~21 days), while CI guards a 7-day freshness window. Without this script the
bundle rots silently and blocks every keel-verifier release until someone
notices, so refreshing is a routine chore rather than an incident.

History is append-only. A receipt is revocation-validated against any bundled
snapshot whose thisUpdate..nextUpdate window covers its genTime, so replacing
the previous snapshot would strand every receipt minted in its window. Each
refresh therefore ADDS a snapshot under
``<provider>/crl_history/<series>/<thisUpdate>.crl.pem`` and never removes or
rewrites one. ``--import-crl`` admits archived snapshots (for example from git
history) through the same verification.

Safety: a downloaded CRL is only accepted when its issuer matches the vendored
issuer certificate's subject AND its signature verifies against that
certificate's public key. The vendored CA certificate is the trust anchor, so a
wrong URL, a stale mirror, or a poisoned response cannot enter the bundle -- it
fails verification and the refresh aborts.

Usage:
    python scripts/refresh_tsa_trust_bundle.py            # refresh in place
    python scripts/refresh_tsa_trust_bundle.py --dry-run  # verify only
    python scripts/refresh_tsa_trust_bundle.py --import-crl a.crl b.crl
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any

from asn1crypto import algos, core, tsp
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

REPO_ROOT = Path(__file__).resolve().parents[1]
TSA_TRUST = REPO_ROOT / "keel_verifier" / "data" / "tsa_trust"
BUNDLE = TSA_TRUST / "tsa_trust_bundle_v1.json"
# The file that pins the bundle's hash.
HASH_PIN = REPO_ROOT / "keel_verifier" / "checks" / "tsa.py"
RECEIPTS_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "tsa" / "public_ca_receipts_v1.json"

# A CA publishes the CRL covering the certificates it ISSUES. The URL lives in
# the CRLDistributionPoints of those issued certificates, so a root's CRL URL is
# discoverable from the intermediate, but an intermediate's own CRL URL is only
# found in leaf TSA certificates. Candidates are therefore listed per CRL and
# every candidate is signature-verified before acceptance. Keys are CRL series
# (``<provider>/<issuing CA>``), one per CRL-publishing issuer.
CANDIDATE_URLS: dict[str, list[str]] = {
    "digicert/trusted_root_g4": [
        "http://crl3.digicert.com/DigiCertTrustedRootG4.crl",
    ],
    "digicert/assured_id_root_ca": [
        "http://crl3.digicert.com/DigiCertAssuredIDRootCA.crl",
    ],
    "digicert/trusted_g4_timestamping_rsa4096_sha256_2025_ca1": [
        "http://crl3.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crl",
    ],
    "globalsign/timestamping_root_r45": [
        "http://crl.globalsign.com/timestamprootr45.crl",
    ],
    "globalsign/root_r6": [
        "http://crl.globalsign.com/root-r6.crl",
    ],
    # Read from the CRLDistributionPoints of a live leaf certificate returned by
    # GlobalSign's public TSA (rfc3161timestamp.globalsign.com/advanced); an
    # intermediate's own CRL URL appears nowhere else.
    "globalsign/offline_r45_timestamping_ca_2025": [
        "http://crl.globalsign.com/gsoffliner45timestampca2025.crl",
    ],
}


def _z(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _issuer_certificate(
    bundle: dict[str, Any], issuer_dn: str, *, trust_dir: Path | None = None
) -> x509.Certificate:
    trust_dir = TSA_TRUST if trust_dir is None else trust_dir
    for entry in bundle["files"]:
        if entry.get("kind") == "crl":
            continue
        if entry.get("subject") == issuer_dn:
            return x509.load_pem_x509_certificate((trust_dir / entry["path"]).read_bytes())
    raise SystemExit(f"no vendored issuer certificate for {issuer_dn!r}")


def _fetch(url: str) -> bytes | None:
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "keel-verifier-crl-refresh"})
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read()
    except Exception as exc:  # network/HTTP failures are expected while probing
        print(f"      {url} -> {type(exc).__name__}: {exc}")
        return None


def _load_crl(raw: bytes) -> x509.CertificateRevocationList | None:
    for loader in (x509.load_der_x509_crl, x509.load_pem_x509_crl):
        try:
            return loader(raw)
        except Exception:
            continue
    return None


def _mint_timestamp(url: str, content_hash_hex: str) -> bytes:
    request = tsp.TimeStampReq({
        "version": "v1",
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "hashed_message": bytes.fromhex(content_hash_hex),
        }),
        "nonce": core.Integer(int.from_bytes(os.urandom(8), "big")),
        "cert_req": True,
    })
    http_request = urllib.request.Request(
        url,
        data=request.dump(),
        headers={
            "Content-Type": "application/timestamp-query",
            "User-Agent": "keel-verifier-tsa-fixture-refresh",
        },
    )
    with urllib.request.urlopen(http_request, timeout=30) as response:
        return response.read()


def _token_and_gen_time(response_der: bytes, content_hash_hex: str) -> tuple[bytes, dt.datetime]:
    response = tsp.TimeStampResp.load(response_der)
    status = response["status"]["status"].native
    if status not in ("granted", "granted_with_mods"):
        raise ValueError(f"TSA did not grant the timestamp: {status}")
    token = response["time_stamp_token"]
    tst_info = token["content"]["encap_content_info"]["content"].parsed
    imprint = tst_info["message_imprint"]["hashed_message"].native.hex()
    if imprint != content_hash_hex:
        raise ValueError(f"messageImprint mismatch: {imprint} != {content_hash_hex}")
    # The fixture stores the bare timeStampToken (CMS ContentInfo), not the
    # enclosing TimeStampResp -- the verifier parses it as a ContentInfo.
    return token.dump(), tst_info["gen_time"].native


def refresh_receipts(
    *, windows: dict[str, tuple[dt.datetime, dt.datetime]], dry_run: bool
) -> list[str]:
    """Re-mint the live public-CA receipt fixtures inside the newest CRL windows,
    so CI keeps proving the newest snapshots end to end. Older receipts stay
    valid through the appended history and are deliberately not re-minted."""
    fixture = json.loads(RECEIPTS_FIXTURE.read_text(encoding="utf-8"))
    now = dt.datetime.now(dt.timezone.utc)
    failures: list[str] = []
    for receipt in fixture["receipts"]:
        provider = receipt["provider"]
        print(f"   receipt: {provider} <- {receipt['url']}")
        try:
            response = _mint_timestamp(receipt["url"], receipt["content_hash_hex"])
            token, gen_time = _token_and_gen_time(response, receipt["content_hash_hex"])
        except Exception as exc:
            failures.append(f"{provider} receipt ({type(exc).__name__}: {exc})")
            print(f"      FAILED: {exc}")
            continue
        relevant = [(p, lo, hi) for p, (lo, hi) in windows.items() if provider in p]
        uncovered = [p for (p, lo, hi) in relevant if not (lo <= gen_time < hi)]
        print(f"      genTime {_z(gen_time)} covered by "
              f"{len(relevant) - len(uncovered)}/{len(relevant)} {provider} CRL windows")
        if uncovered:
            failures.append(f"{provider} receipt genTime uncovered by {uncovered}")
            continue
        if not dry_run:
            receipt["receipt_b64"] = base64.b64encode(token).decode("ascii")
            receipt["receipt_hash"] = _sha256(token)
            receipt["gen_time"] = _z(gen_time)
            receipt["requested_at"] = _z(now)
    if failures or dry_run:
        return failures
    fixture["generated_at"] = _z(now)
    RECEIPTS_FIXTURE.write_text(
        json.dumps(fixture, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print("   receipt fixtures rewritten")
    return failures


class SnapshotError(Exception):
    """A CRL that must not enter the bundle."""


def _crl_number(crl: x509.CertificateRevocationList) -> str | None:
    try:
        return str(crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number)
    except x509.ExtensionNotFound:
        return None


def _series_issuer(bundle: dict[str, Any], series: str) -> str:
    for entry in bundle["files"]:
        if entry.get("kind") == "crl" and entry.get("series") == series:
            return entry["issuer"]
    raise SystemExit(f"bundle has no CRL series {series!r}")


def _series_entries(bundle: dict[str, Any], series: str) -> list[dict[str, Any]]:
    return [
        entry
        for entry in bundle["files"]
        if entry.get("kind") == "crl" and entry.get("series") == series
    ]


def _latest_entry(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    return max(entries, key=lambda entry: entry["last_update"], default=None)


def snapshot_path(series: str, crl: x509.CertificateRevocationList) -> str:
    provider, _, name = series.partition("/")
    stamp = crl.last_update_utc.astimezone(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{provider}/crl_history/{name}/{stamp}.crl.pem"


def append_snapshot(
    bundle: dict[str, Any],
    *,
    series: str,
    crl: x509.CertificateRevocationList,
    source_url: str,
    pending: dict[str, bytes],
    trust_dir: Path | None = None,
) -> str:
    """Admit one CRL into the series history. Returns "added" or "present".

    Raises SnapshotError unless the CRL is issued AND signed by the vendored
    issuer certificate. Never removes or rewrites an existing snapshot.

    Nothing is written here: the PEM bytes of an added snapshot are queued in
    ``pending`` (keyed by bundle-relative path) and only ``write_bundle``
    puts them on disk, once every check of the run has passed.
    """
    issuer_dn = _series_issuer(bundle, series)
    issuer_cert = _issuer_certificate(bundle, issuer_dn, trust_dir=trust_dir)
    if crl.issuer != issuer_cert.subject:
        raise SnapshotError(f"{series}: issuer mismatch")
    if not crl.is_signature_valid(issuer_cert.public_key()):
        raise SnapshotError(f"{series}: SIGNATURE INVALID")
    if crl.next_update_utc is None or crl.next_update_utc <= crl.last_update_utc:
        raise SnapshotError(f"{series}: CRL has no usable nextUpdate")

    pem = crl.public_bytes(Encoding.PEM)
    digest = _sha256(pem)
    relative = snapshot_path(series, crl)
    for entry in bundle["files"]:
        if entry.get("kind") != "crl":
            continue
        if entry["sha256"] == digest:
            return "present"
        if entry["path"] == relative:
            raise SnapshotError(
                f"{series}: a different snapshot with thisUpdate "
                f"{_z(crl.last_update_utc)} is already bundled"
            )
    pending[relative] = pem
    bundle["files"].append({
        "crl_number": _crl_number(crl),
        "issuer": issuer_dn,
        "kind": "crl",
        "last_update": _z(crl.last_update_utc),
        "next_update": _z(crl.next_update_utc),
        "path": relative,
        "provider": series.partition("/")[0],
        "series": series,
        "sha256": digest,
        "source_url": source_url,
    })
    return "added"


def refresh_required_before(bundle: dict[str, Any]) -> dt.datetime:
    """Earliest nextUpdate among each series' newest snapshot."""
    series_names = sorted({e["series"] for e in bundle["files"] if e.get("kind") == "crl"})
    deadlines = []
    for series in series_names:
        latest = _latest_entry(_series_entries(bundle, series))
        assert latest is not None
        deadlines.append(dt.datetime.fromisoformat(latest["next_update"].replace("Z", "+00:00")))
    return min(deadlines)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def write_snapshots(pending: dict[str, bytes], *, trust_dir: Path | None = None) -> None:
    """Write queued snapshot PEMs; on any failure remove the ones written."""
    trust_dir = TSA_TRUST if trust_dir is None else trust_dir
    written: list[Path] = []
    try:
        for relative, pem in sorted(pending.items()):
            target = trust_dir / relative
            _atomic_write(target, pem)
            written.append(target)
    except BaseException:
        for target in written:
            target.unlink(missing_ok=True)
        raise


def write_bundle(
    bundle: dict[str, Any],
    *,
    now: dt.datetime,
    pending: dict[str, bytes],
    trust_dir: Path | None = None,
) -> str:
    """Write the queued snapshots, then the manifest, then the pinned hash.

    Called only after every check of the run passed, so a failed refresh never
    leaves snapshot files on disk that the manifest does not list.
    """
    write_snapshots(pending, trust_dir=trust_dir)
    certs = [entry for entry in bundle["files"] if entry.get("kind") != "crl"]
    crls = sorted(
        (entry for entry in bundle["files"] if entry.get("kind") == "crl"),
        key=lambda entry: (entry["series"], entry["last_update"]),
    )
    bundle["files"] = certs + crls
    bundle["generated_at"] = _z(now)
    bundle["validation"]["crl_refresh_required_before"] = _z(refresh_required_before(bundle))
    serialized = json.dumps(bundle, indent=2, sort_keys=True) + "\n"
    _atomic_write(BUNDLE, serialized.encode("utf-8"))

    digest = _sha256(BUNDLE.read_bytes())
    source = HASH_PIN.read_text(encoding="utf-8")
    start = source.index("TSA_TRUST_BUNDLE_V1_HASH = (")
    end = source.index(")", start)
    updated = f'TSA_TRUST_BUNDLE_V1_HASH = (\n    "{digest}"\n'
    _atomic_write(HASH_PIN, (source[:start] + updated + source[end:]).encode("utf-8"))
    return digest


def import_crls(paths: list[Path], *, dry_run: bool) -> int:
    bundle = json.loads(BUNDLE.read_text(encoding="utf-8"))
    series_by_issuer = {
        entry["issuer"]: entry["series"] for entry in bundle["files"] if entry.get("kind") == "crl"
    }
    added = 0
    pending: dict[str, bytes] = {}
    for path in paths:
        crl = _load_crl(path.read_bytes())
        if crl is None:
            print(f"   {path}: not a parseable CRL")
            return 1
        issuer_dn = next(
            (dn for dn, series in series_by_issuer.items()
             if _issuer_certificate(bundle, dn).subject == crl.issuer),
            None,
        )
        if issuer_dn is None:
            print(f"   {path}: issuer {crl.issuer.rfc4514_string()} is not a bundled CRL series")
            return 1
        series = series_by_issuer[issuer_dn]
        try:
            outcome = append_snapshot(
                bundle,
                series=series,
                crl=crl,
                source_url=CANDIDATE_URLS[series][0],
                pending=pending,
            )
        except SnapshotError as exc:
            print(f"   {path}: REJECTED: {exc}")
            return 1
        print(f"   {path}: {outcome} ({series} {_z(crl.last_update_utc)})")
        added += outcome == "added"
    if added and not dry_run:
        digest = write_bundle(bundle, now=dt.datetime.now(dt.timezone.utc), pending=pending)
        print(f"\n   {added} snapshot(s) appended; TSA_TRUST_BUNDLE_V1_HASH -> {digest}")
        print("   remember to regenerate the release manifest")
    return 0


def refresh(*, dry_run: bool, min_valid_days: int) -> int:
    bundle = json.loads(BUNDLE.read_text(encoding="utf-8"))
    now = dt.datetime.now(dt.timezone.utc)
    failures: list[str] = []
    windows: dict[str, tuple[dt.datetime, dt.datetime]] = {}
    added = 0
    # Snapshots admitted in memory; written only after every check passes.
    pending: dict[str, bytes] = {}

    for series in sorted({e["series"] for e in bundle["files"] if e.get("kind") == "crl"}):
        print(f"   {series}")
        accepted = None
        for url in CANDIDATE_URLS.get(series, []):
            raw = _fetch(url)
            if raw is None:
                continue
            crl = _load_crl(raw)
            if crl is None:
                print(f"      {url} -> not a parseable CRL")
                continue
            latest = _latest_entry(_series_entries(bundle, series))
            if latest is not None and _z(crl.last_update_utc) < latest["last_update"]:
                print(f"      {url} -> older than the newest bundled snapshot (ignored)")
                continue
            try:
                outcome = append_snapshot(
                    bundle, series=series, crl=crl, source_url=url, pending=pending
                )
            except SnapshotError as exc:
                print(f"      {url} -> {exc} (rejected)")
                continue
            accepted = (url, crl, outcome)
            break

        if accepted is None:
            failures.append(series)
            print("      NO VERIFIED CRL OBTAINED")
            continue

        url, crl, outcome = accepted
        added += outcome == "added"
        headroom = (crl.next_update_utc - now).days
        print(f"      verified via {url} ({outcome})")
        print(f"      next_update {_z(crl.next_update_utc)} ({headroom}d headroom)")
        if headroom < min_valid_days:
            failures.append(f"{series} (only {headroom}d headroom)")
            continue
        windows[series] = (crl.last_update_utc, crl.next_update_utc)

    if failures:
        print("\n   FAILED to refresh: " + ", ".join(failures))
        return 1

    if not added:
        print("\n   no new CRL snapshots upstream; bundle unchanged")
        return 0

    # The live receipt fixtures track the newest snapshots so CI keeps proving
    # the current CRLs end to end. Older receipt fixtures are never re-minted:
    # they prove the appended history still validates them.
    receipt_failures = refresh_receipts(windows=windows, dry_run=dry_run)
    if receipt_failures:
        print("\n   FAILED to refresh receipts: " + ", ".join(receipt_failures))
        return 1

    if dry_run:
        print(f"\n   dry run: {added} new snapshot(s) and receipts verified, nothing written")
        return 0

    digest = write_bundle(bundle, now=now, pending=pending)
    print(f"\n   {added} snapshot(s) appended; refresh required before "
          f"{bundle['validation']['crl_refresh_required_before']}")
    print(f"   TSA_TRUST_BUNDLE_V1_HASH -> {digest}")
    print("   remember to regenerate the release manifest")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--min-valid-days", type=int, default=7)
    parser.add_argument(
        "--import-crl",
        nargs="+",
        type=Path,
        metavar="PATH",
        help="append archived CRL files (DER or PEM) instead of fetching; each is "
        "signature-verified against the vendored issuer certificate",
    )
    args = parser.parse_args()
    if args.import_crl:
        return import_crls(args.import_crl, dry_run=args.dry_run)
    return refresh(dry_run=args.dry_run, min_valid_days=args.min_valid_days)


if __name__ == "__main__":
    sys.exit(main())
