"""Append-only CRL snapshot history: refresh script and freshness guard."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from keel_verifier.checks import tsa

REPO_ROOT = Path(__file__).resolve().parents[1]
BUNDLE_PATH = REPO_ROOT / "keel_verifier" / "data" / "tsa_trust" / "tsa_trust_bundle_v1.json"


def _load_script(name: str):
    path = REPO_ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_test_{name}", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


refresh = _load_script("refresh_tsa_trust_bundle")
freshness = _load_script("check_tsa_trust_bundle_freshness")


def _z(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def ca(tmp_path: Path) -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Timestamping CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=365))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    trust_dir = tmp_path / "tsa_trust"
    (trust_dir / "test").mkdir(parents=True)
    pending: dict[str, bytes] = {}
    (trust_dir / "test" / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    dn = cert.subject.rfc4514_string()
    bundle = {
        "files": [
            {"kind": "root", "path": "test/ca.pem", "subject": dn, "issuer": dn},
        ],
        "validation": {},
    }
    return {
        "key": key,
        "cert": cert,
        "dn": dn,
        "trust_dir": trust_dir,
        "bundle": bundle,
        "pending": pending,
    }


def _crl(ca: dict, last_update: datetime, *, days: int = 21, key=None):
    return (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca["cert"].subject)
        .last_update(last_update)
        .next_update(last_update + timedelta(days=days))
        .add_extension(x509.CRLNumber(int(last_update.timestamp())), critical=False)
        .sign(key or ca["key"], hashes.SHA256())
    )


def _seed_series(ca: dict, first) -> None:
    """Give the bundle one existing snapshot so the series is known."""
    ca["bundle"]["files"].append({
        "kind": "crl", "series": "test/ca", "issuer": ca["dn"], "path": "seed",
        "sha256": "sha256:seed", "last_update": _z(first.last_update_utc),
        "next_update": _z(first.next_update_utc), "provider": "test",
    })


def _append(ca: dict, crl) -> str:
    return refresh.append_snapshot(
        ca["bundle"], series="test/ca", crl=crl, source_url="http://crl.test/ca.crl",
        pending=ca["pending"], trust_dir=ca["trust_dir"],
    )


def test_refresh_appends_and_never_removes_snapshots(ca: dict) -> None:
    t0 = datetime(2026, 11, 4, 16, 40, 26, tzinfo=timezone.utc)
    first = _crl(ca, t0)
    _seed_series(ca, first)
    weekly = [_crl(ca, t0 + timedelta(days=7 * week)) for week in range(1, 4)]

    for crl in weekly:
        assert _append(ca, crl) == "added"
    # Re-fetching an already bundled CRL is a no-op, not a rewrite.
    assert _append(ca, weekly[-1]) == "present"
    # Admission only queues bytes; nothing reaches disk until write time.
    assert not (ca["trust_dir"] / "test" / "crl_history").exists()
    assert len(ca["pending"]) == 3
    refresh.write_snapshots(ca["pending"], trust_dir=ca["trust_dir"])

    crl_entries = [e for e in ca["bundle"]["files"] if e["kind"] == "crl"]
    assert len(crl_entries) == 4  # the seed plus three appended weeks
    for crl in weekly:
        relative = refresh.snapshot_path("test/ca", crl)
        assert relative.startswith("test/crl_history/ca/")
        assert (ca["trust_dir"] / relative).is_file()
        entry = next(e for e in crl_entries if e["path"] == relative)
        assert entry["last_update"] == _z(crl.last_update_utc)
        assert entry["next_update"] == _z(crl.next_update_utc)
        assert entry["crl_number"] == str(int(crl.last_update_utc.timestamp()))
    assert refresh.refresh_required_before(ca["bundle"]) == weekly[-1].next_update_utc


def test_refresh_rejects_a_snapshot_not_signed_by_the_vendored_issuer(ca: dict) -> None:
    t0 = datetime(2026, 11, 4, tzinfo=timezone.utc)
    _seed_series(ca, _crl(ca, t0))
    forged = _crl(ca, t0 + timedelta(days=7), key=ec.generate_private_key(ec.SECP256R1()))
    before = copy.deepcopy(ca["bundle"])

    with pytest.raises(refresh.SnapshotError, match="SIGNATURE INVALID"):
        _append(ca, forged)
    assert ca["bundle"] == before
    assert ca["pending"] == {}
    assert not (ca["trust_dir"] / "test" / "crl_history").exists()


def test_refresh_refuses_to_overwrite_a_different_snapshot_at_the_same_time(ca: dict) -> None:
    t0 = datetime(2026, 11, 4, tzinfo=timezone.utc)
    _seed_series(ca, _crl(ca, t0))
    assert _append(ca, _crl(ca, t0 + timedelta(days=7))) == "added"
    # Same thisUpdate, different bytes (different nextUpdate): never rewritten.
    with pytest.raises(refresh.SnapshotError, match="already bundled"):
        _append(ca, _crl(ca, t0 + timedelta(days=7), days=14))


def _bundle_body() -> dict:
    return json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))


def _write(tmp_path: Path, body: dict, name: str = "bundle.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def test_shipped_bundle_keeps_history_and_passes_the_guard_shape() -> None:
    body = _bundle_body()
    series = freshness._crl_series(body["files"])
    # Every issuer series has history, and old snapshots are expected to have
    # expired long ago without tripping the guard.
    assert len(series) == 6
    assert all(len(entries) >= 2 for entries in series.values())
    deadline = freshness._parse_z(
        body["validation"]["crl_refresh_required_before"], field="deadline"
    )
    freshness.check_bundle(
        BUNDLE_PATH, min_valid_days=7, now=deadline - timedelta(days=8)
    )
    with pytest.raises(ValueError, match="need refresh"):
        freshness.check_bundle(BUNDLE_PATH, min_valid_days=7, now=deadline - timedelta(days=7))


def test_guard_judges_freshness_on_each_series_newest_snapshot(tmp_path: Path) -> None:
    body = _bundle_body()
    # Wrongly declaring the deadline from an old, expired snapshot is caught.
    oldest = min(
        (e for e in body["files"] if e["kind"] == "crl"), key=lambda e: e["next_update"]
    )
    body["validation"]["crl_refresh_required_before"] = oldest["next_update"]
    with pytest.raises(ValueError, match="newest CRL snapshot"):
        freshness.check_bundle(_write(tmp_path, body), min_valid_days=7)


def test_guard_requires_every_snapshot_to_name_its_series(tmp_path: Path) -> None:
    body = _bundle_body()
    next(e for e in body["files"] if e["kind"] == "crl").pop("series")
    with pytest.raises(ValueError, match="does not declare its series"):
        freshness.check_bundle(_write(tmp_path, body), min_valid_days=0)


def test_guard_baseline_rejects_a_dropped_or_rewritten_snapshot(tmp_path: Path) -> None:
    baseline = _bundle_body()
    baseline_path = _write(tmp_path, baseline, "baseline.json")
    deadline = freshness._parse_z(
        baseline["validation"]["crl_refresh_required_before"], field="deadline"
    )
    now = deadline - timedelta(days=30)

    freshness.check_bundle(BUNDLE_PATH, min_valid_days=7, now=now, baseline=baseline_path)

    crl_indexes = [i for i, e in enumerate(baseline["files"]) if e["kind"] == "crl"]
    # Drop the OLDEST snapshot of a series: freshness alone would not notice.
    oldest = min(crl_indexes, key=lambda i: baseline["files"][i]["last_update"])
    dropped = copy.deepcopy(baseline)
    del dropped["files"][oldest]
    with pytest.raises(ValueError, match="append-only"):
        freshness.check_bundle(
            _write(tmp_path, dropped), min_valid_days=7, now=now, baseline=baseline_path
        )

    rewritten = copy.deepcopy(baseline)
    rewritten["files"][oldest]["sha256"] = "sha256:" + "0" * 64
    with pytest.raises(ValueError, match="append-only"):
        freshness.check_bundle(
            _write(tmp_path, rewritten), min_valid_days=7, now=now, baseline=baseline_path
        )


def test_guard_accepts_a_pre_history_baseline_whose_bytes_moved(tmp_path: Path) -> None:
    """The 3.40.0 bundle kept one CRL per issuer at a legacy path. Migrating to
    the history layout moved those bytes; the guard still sees them kept."""
    current = _bundle_body()
    legacy = copy.deepcopy(current)
    legacy["files"] = [e for e in legacy["files"] if e["kind"] != "crl"]
    for entries in freshness._crl_series(current["files"]).values():
        newest = max(entries, key=lambda e: e["last_update"])
        legacy["files"].append({**newest, "path": newest["series"] + ".crl.pem"})
    deadline = freshness._parse_z(
        current["validation"]["crl_refresh_required_before"], field="deadline"
    )
    freshness.check_bundle(
        BUNDLE_PATH,
        min_valid_days=7,
        now=deadline - timedelta(days=30),
        baseline=_write(tmp_path, legacy, "legacy.json"),
    )


EXPECTED_SERIES_ISSUERS = {
    "digicert/assured_id_root_ca": (
        "CN=DigiCert Assured ID Root CA,OU=www.digicert.com,O=DigiCert Inc,C=US"
    ),
    "digicert/trusted_root_g4": (
        "CN=DigiCert Trusted Root G4,OU=www.digicert.com,O=DigiCert Inc,C=US"
    ),
    "digicert/trusted_g4_timestamping_rsa4096_sha256_2025_ca1": (
        "CN=DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1,"
        "O=DigiCert\\, Inc.,C=US"
    ),
    "globalsign/root_r6": "CN=GlobalSign,O=GlobalSign,OU=GlobalSign Root CA - R6",
    "globalsign/timestamping_root_r45": (
        "CN=GlobalSign Timestamping Root R45,O=GlobalSign nv-sa,C=BE"
    ),
    "globalsign/offline_r45_timestamping_ca_2025": (
        "CN=GlobalSign Offline R45 Timestamping CA 2025,O=GlobalSign nv-sa,C=BE"
    ),
}


def test_every_bundled_crl_matches_its_manifest_entry() -> None:
    """The manifest metadata is what the freshness guard and the refresh script
    reason about; it must describe the CRL bytes exactly, for every snapshot."""
    body = _bundle_body()
    trust_dir = BUNDLE_PATH.parent
    certificates = [
        x509.load_pem_x509_certificate((trust_dir / e["path"]).read_bytes())
        for e in body["files"]
        if e["kind"] != "crl"
    ]
    vendored = {cert.subject.rfc4514_string(): cert for cert in certificates}
    crl_entries = [e for e in body["files"] if e["kind"] == "crl"]
    assert {e["series"] for e in crl_entries} == set(EXPECTED_SERIES_ISSUERS)

    for entry in crl_entries:
        raw = (trust_dir / entry["path"]).read_bytes()
        assert entry["sha256"] == "sha256:" + hashlib.sha256(raw).hexdigest(), entry["path"]
        crl = x509.load_pem_x509_crl(raw)
        issuer = crl.issuer.rfc4514_string()
        series = entry["series"]
        assert issuer == EXPECTED_SERIES_ISSUERS[series], entry["path"]
        assert entry["issuer"] == issuer, entry["path"]
        assert entry["provider"] == series.partition("/")[0], entry["path"]
        assert entry["last_update"] == _z(crl.last_update_utc), entry["path"]
        assert crl.next_update_utc is not None
        assert entry["next_update"] == _z(crl.next_update_utc), entry["path"]
        assert entry["crl_number"] == refresh._crl_number(crl), entry["path"]
        # The filename stamp is thisUpdate, and the path is the series' slot.
        assert entry["path"] == refresh.snapshot_path(series, crl), entry["path"]
        stamp = Path(entry["path"]).name.removesuffix(".crl.pem")
        assert stamp == crl.last_update_utc.strftime("%Y%m%dT%H%M%SZ"), entry["path"]
        assert crl.is_signature_valid(vendored[issuer].public_key()), entry["path"]


def _refresh_workspace(ca: dict, tmp_path: Path, monkeypatch, fetched) -> dict:
    """Point the refresh script at a throwaway bundle that serves ``fetched``."""
    t0 = datetime.now(timezone.utc) - timedelta(days=14)
    _seed_series(ca, _crl(ca, t0))
    bundle_path = ca["trust_dir"] / "tsa_trust_bundle_v1.json"
    bundle_path.write_text(json.dumps(ca["bundle"], indent=2, sort_keys=True) + "\n")
    verifier_path = tmp_path / "tsa.py"
    verifier_path.write_text('TSA_TRUST_BUNDLE_V1_HASH = (\n    "sha256:old"\n)\n')
    monkeypatch.setattr(refresh, "TSA_TRUST", ca["trust_dir"])
    monkeypatch.setattr(refresh, "BUNDLE", bundle_path)
    monkeypatch.setattr(refresh, "HASH_PIN", verifier_path)
    monkeypatch.setattr(refresh, "CANDIDATE_URLS", {"test/ca": ["http://crl.test/ca.crl"]})
    monkeypatch.setattr(
        refresh, "_fetch", lambda url: fetched.public_bytes(serialization.Encoding.DER)
    )
    return {"bundle": bundle_path, "verifier": verifier_path}


def _snapshot_files(ca: dict) -> list[Path]:
    return sorted((ca["trust_dir"] / "test").rglob("*.crl.pem"))


@pytest.mark.parametrize("failure", ["headroom", "receipts"])
def test_failed_refresh_leaves_no_snapshot_files_behind(
    ca: dict, tmp_path: Path, monkeypatch, failure: str
) -> None:
    now = datetime.now(timezone.utc)
    # A verified, newer CRL whose admission succeeds; a LATER check then fails.
    days = 3 if failure == "headroom" else 21
    fetched = _crl(ca, now - timedelta(hours=1), days=days)
    paths = _refresh_workspace(ca, tmp_path, monkeypatch, fetched)
    before = paths["bundle"].read_bytes()
    monkeypatch.setattr(
        refresh, "refresh_receipts", lambda **_kwargs: ["test receipt (forced failure)"]
    )

    assert refresh.refresh(dry_run=False, min_valid_days=7) == 1
    assert _snapshot_files(ca) == []
    assert paths["bundle"].read_bytes() == before
    assert "sha256:old" in paths["verifier"].read_text()


def test_successful_refresh_writes_listed_snapshots_only(
    ca: dict, tmp_path: Path, monkeypatch
) -> None:
    fetched = _crl(ca, datetime.now(timezone.utc) - timedelta(hours=1))
    paths = _refresh_workspace(ca, tmp_path, monkeypatch, fetched)
    monkeypatch.setattr(refresh, "refresh_receipts", lambda **_kwargs: [])

    assert refresh.refresh(dry_run=False, min_valid_days=7) == 0
    written = _snapshot_files(ca)
    assert [p.relative_to(ca["trust_dir"]).as_posix() for p in written] == [
        refresh.snapshot_path("test/ca", fetched)
    ]
    listed = {e["path"] for e in json.loads(paths["bundle"].read_text())["files"]}
    assert refresh.snapshot_path("test/ca", fetched) in listed
    assert "sha256:old" not in paths["verifier"].read_text()
    # No temporary files are left next to the written ones.
    assert not [p for p in ca["trust_dir"].rglob(".*tmp-*")]


def test_failed_import_leaves_no_snapshot_files_behind(
    ca: dict, tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(timezone.utc)
    paths = _refresh_workspace(ca, tmp_path, monkeypatch, _crl(ca, now))
    good = tmp_path / "good.crl"
    good.write_bytes(_crl(ca, now - timedelta(hours=1)).public_bytes(serialization.Encoding.DER))
    forged = tmp_path / "forged.crl"
    forged.write_bytes(
        _crl(ca, now - timedelta(hours=2), key=ec.generate_private_key(ec.SECP256R1()))
        .public_bytes(serialization.Encoding.DER)
    )
    before = paths["bundle"].read_bytes()

    assert refresh.import_crls([good, forged], dry_run=False) == 1
    assert _snapshot_files(ca) == []
    assert paths["bundle"].read_bytes() == before


def test_the_refresh_script_updates_the_hash_the_verifier_reads() -> None:
    source = refresh.HASH_PIN.read_text(encoding="utf-8")
    assert source.count("TSA_TRUST_BUNDLE_V1_HASH = (") == 1
    assert Path(tsa.__file__).resolve() == refresh.HASH_PIN
