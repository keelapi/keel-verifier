"""TSA revocation chain resolution: bundle certificates only, signature-checked.

The certificate set inside an RFC 3161 token is not covered by the token
signature, so the issuer path used for revocation checks must come from the
release-pinned bundle and each link must verify cryptographically.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import subprocess
from pathlib import Path

import pytest
from asn1crypto import cms
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from keel_verifier import verifier

REPO_ROOT = Path(__file__).resolve().parents[1]
FROZEN_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "tsa" / "public_ca_receipts_2026-11-20_v1.json"
UTC = dt.timezone.utc
GEN_TIME = dt.datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)


def _require_openssl_3() -> None:
    message = None
    try:
        completed = subprocess.run(
            [verifier._openssl_tsa_bin(), "version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        supported, error = verifier._parse_openssl_version_for_tsa(
            (completed.stdout or completed.stderr or "").strip()
        )
        if not supported:
            message = error or "OpenSSL 3.x or newer required for TSA trust tests"
    except FileNotFoundError:
        message = "openssl executable not available"
    if message is not None:
        if os.getenv("KEEL_TSA_REQUIRE_OPENSSL3") == "1":
            pytest.fail(message)
        pytest.skip(message)


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _cert(subject: str, issuer: str, *, key, signing_key, serial: int, ca: bool = True):
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(GEN_TIME - dt.timedelta(days=365))
        .not_valid_after(GEN_TIME + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(signing_key, hashes.SHA256())
    )


@pytest.fixture
def pki() -> dict:
    """root -> intermediate -> TSA signer, the shape of the public TSA chains."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    inter_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    root = _cert("Test Root", "Test Root", key=root_key, signing_key=root_key, serial=1)
    inter = _cert("Test TSA CA", "Test Root", key=inter_key, signing_key=root_key, serial=2)
    leaf = _cert(
        "Test TSA Signer", "Test TSA CA", key=leaf_key, signing_key=inter_key, serial=3, ca=False
    )
    return {
        "root_key": root_key,
        "inter_key": inter_key,
        "root": root,
        "inter": inter,
        "leaf": leaf,
    }


def _crl(issuer_name: str, key, *, last_update, next_update, revoked_serial=None):
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(_name(issuer_name))
        .last_update(last_update)
        .next_update(next_update)
    )
    if revoked_serial is not None:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(revoked_serial)
            .revocation_date(GEN_TIME - dt.timedelta(days=1))
            .build()
        )
    return builder.sign(key, hashes.SHA256())


def _covering(issuer_name: str, key, **kwargs):
    return _crl(
        issuer_name,
        key,
        last_update=GEN_TIME - dt.timedelta(days=1),
        next_update=GEN_TIME + dt.timedelta(days=20),
        **kwargs,
    )


def _bundle(pki: dict, crls: list, *, certificates=None) -> dict:
    return {
        "root_bytes": [pki["root"].public_bytes(serialization.Encoding.PEM)],
        "certificates": certificates if certificates is not None else [pki["root"], pki["inter"]],
        "crls": crls,
    }


def _details(pki: dict, embedded: list | None = None) -> dict:
    return {
        "gen_time": GEN_TIME,
        "signer_cert": pki["leaf"],
        "certificates": [pki["leaf"], *(embedded or [])],
    }


def _fake_issuer(subject: x509.Name, serial: int = 12345):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(dt.datetime(2020, 1, 1, tzinfo=UTC))
        .not_valid_after(dt.datetime(2040, 1, 1, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


def test_chain_resolution_happy_path_checks_every_link(pki: dict) -> None:
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki),
        bundle=_bundle(pki, [
            _covering("Test Root", pki["root_key"]),
            _covering("Test TSA CA", pki["inter_key"]),
        ]),
    )
    assert (ok, reason) == (True, None)


def test_chain_resolution_ignores_an_injected_issuer_and_catches_a_revoked_intermediate(
    pki: dict,
) -> None:
    """A self-signed certificate named like the signer's issuer, embedded in the
    token, used to end the chain early so the intermediate was never checked."""
    fake = _fake_issuer(pki["leaf"].issuer)
    bundle = _bundle(pki, [
        # The intermediate is revoked before genTime in the root's covering CRL.
        _covering("Test Root", pki["root_key"], revoked_serial=pki["inter"].serial_number),
        _covering("Test TSA CA", pki["inter_key"]),
    ])
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki, embedded=[fake]), bundle=bundle
    )
    assert (ok, reason) == (False, "tsa_certificate_revoked_at_gentime")


def test_chain_resolution_revoked_intermediate_found_in_a_later_history_snapshot(
    pki: dict,
) -> None:
    revoked_later = _crl(
        "Test Root",
        pki["root_key"],
        last_update=GEN_TIME + dt.timedelta(days=6),
        next_update=GEN_TIME + dt.timedelta(days=27),
        revoked_serial=pki["inter"].serial_number,
    )
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki),
        bundle=_bundle(pki, [
            _covering("Test Root", pki["root_key"]),
            revoked_later,
            _covering("Test TSA CA", pki["inter_key"]),
        ]),
    )
    assert (ok, reason) == (False, "tsa_certificate_revoked_at_gentime")


def test_chain_resolution_embedded_certificates_never_resolve_the_path(pki: dict) -> None:
    """The intermediate exists only inside the token: the path is unresolved."""
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki, embedded=[pki["inter"]]),
        bundle=_bundle(
            pki,
            [_covering("Test Root", pki["root_key"]), _covering("Test TSA CA", pki["inter_key"])],
            certificates=[pki["root"]],
        ),
    )
    assert (ok, reason) == (False, "not_validated_release_pinned_chain_unresolved")


def test_chain_resolution_same_name_wrong_key_issuer_fails_closed(pki: dict) -> None:
    impostor = _cert(
        "Test TSA CA",
        "Test Root",
        key=ec.generate_private_key(ec.SECP256R1()),
        signing_key=pki["root_key"],
        serial=99,
    )
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki),
        bundle=_bundle(pki, [], certificates=[pki["root"], impostor]),
    )
    assert (ok, reason) == (False, "not_validated_release_pinned_chain_unresolved")


def test_chain_resolution_picks_the_verifying_candidate_among_same_name_issuers(
    pki: dict,
) -> None:
    impostor = _cert(
        "Test TSA CA",
        "Test Root",
        key=ec.generate_private_key(ec.SECP256R1()),
        signing_key=pki["root_key"],
        serial=99,
    )
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki),
        bundle=_bundle(
            pki,
            [_covering("Test Root", pki["root_key"]), _covering("Test TSA CA", pki["inter_key"])],
            certificates=[impostor, pki["root"], pki["inter"]],
        ),
    )
    assert (ok, reason) == (True, None)


def test_chain_resolution_must_end_at_a_bundled_root(pki: dict) -> None:
    # The intermediate is bundled but the root is not a trust anchor.
    bundle = _bundle(pki, [_covering("Test TSA CA", pki["inter_key"])])
    bundle["certificates"] = [pki["inter"]]
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki), bundle=bundle
    )
    assert (ok, reason) == (False, "not_validated_release_pinned_chain_unresolved")


def test_chain_resolution_cross_certified_loop_terminates() -> None:
    key_a = ec.generate_private_key(ec.SECP256R1())
    key_b = ec.generate_private_key(ec.SECP256R1())
    a_by_b = _cert("CA A", "CA B", key=key_a, signing_key=key_b, serial=10)
    b_by_a = _cert("CA B", "CA A", key=key_b, signing_key=key_a, serial=11)
    leaf = _cert("Signer", "CA A", key=ec.generate_private_key(ec.SECP256R1()),
                 signing_key=key_a, serial=12, ca=False)
    assert verifier._build_certificate_chain(leaf, [a_by_b, b_by_a], set()) is None
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details={"gen_time": GEN_TIME, "signer_cert": leaf, "certificates": [leaf]},
        bundle={"certificates": [a_by_b, b_by_a], "crls": []},
    )
    assert (ok, reason) == (False, "not_validated_release_pinned_chain_unresolved")


def test_chain_resolution_crl_from_a_different_key_is_not_coverage(pki: dict) -> None:
    other_key = ec.generate_private_key(ec.SECP256R1())
    stale_genuine = _crl(
        "Test TSA CA",
        pki["inter_key"],
        last_update=GEN_TIME - dt.timedelta(days=30),
        next_update=GEN_TIME - dt.timedelta(days=9),
    )
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki),
        bundle=_bundle(pki, [
            _covering("Test Root", pki["root_key"]),
            stale_genuine,
            # Right issuer name, covering window, wrong signing key.
            _covering("Test TSA CA", other_key),
        ]),
    )
    assert (ok, reason) == (False, "not_validated_revocation_snapshot_stale")

    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki),
        bundle=_bundle(pki, [
            _covering("Test Root", pki["root_key"]),
            _covering("Test TSA CA", other_key),
        ]),
    )
    assert (ok, reason) == (False, "not_validated_revocation_snapshot_missing")


def test_chain_resolution_crl_from_another_issuer_name_is_not_coverage(pki: dict) -> None:
    ok, reason, _error = verifier._check_release_pinned_revocation(
        details=_details(pki),
        bundle=_bundle(pki, [
            _covering("Test Root", pki["root_key"]),
            # A covering CRL, but published by the root, not the signer's issuer.
            _crl(
                "Test Root",
                pki["root_key"],
                last_update=GEN_TIME - dt.timedelta(days=2),
                next_update=GEN_TIME + dt.timedelta(days=2),
            ),
        ]),
    )
    assert (ok, reason) == (False, "not_validated_revocation_snapshot_missing")


def _inject_fake_issuer(receipt: dict) -> tuple[dict, x509.Certificate]:
    details = verifier._extract_rfc3161_token_details(receipt["receipt_b64"])
    fake = _fake_issuer(details["signer_cert"].issuer)
    content_info = cms.ContentInfo.load(base64.b64decode(receipt["receipt_b64"]))
    signed_data = content_info["content"]
    injected = cms.CertificateChoices(
        name="certificate",
        value=asn1_x509.Certificate.load(fake.public_bytes(serialization.Encoding.DER)),
    )
    signed_data["certificates"] = cms.CertificateSet(
        [injected, *list(signed_data["certificates"])]
    )
    tampered = dict(receipt)
    tampered["receipt_b64"] = base64.b64encode(content_info.dump(force=True)).decode()
    return tampered, fake


@pytest.mark.parametrize("provider", ["digicert", "globalsign"])
def test_chain_resolution_real_receipt_with_injected_issuer_checks_full_chain(
    monkeypatch, provider: str
) -> None:
    _require_openssl_3()
    receipts = json.loads(FROZEN_FIXTURE.read_text(encoding="utf-8"))["receipts"]
    receipt = next(item for item in receipts if item["provider"] == provider)
    tampered, fake = _inject_fake_issuer(receipt)
    bundle = verifier._load_tsa_trust_bundle()
    assert bundle["ok"]
    bundle_ders = {
        cert.public_bytes(serialization.Encoding.DER) for cert in bundle["certificates"]
    }

    checked: list[tuple[x509.Certificate, x509.Certificate]] = []
    original = verifier._issuer_crls_for_cert

    def spy(cert, issuer_cert, crls):
        checked.append((cert, issuer_cert))
        return original(cert, issuer_cert, crls)

    monkeypatch.setattr(verifier, "_issuer_crls_for_cert", spy)
    report = verifier._build_tsa_trust_report(
        [tampered], receipt["content_hash_hex"], ca_bundle_path=None
    )
    trust_receipt = report["receipts"][0]

    # Every non-root link is revocation-checked against a bundled issuer; the
    # injected certificate never takes part. Both public chains are
    # signer -> issuing CA -> cross-signed root -> bundled root.
    assert len(checked) == 3
    assert all(
        issuer.public_bytes(serialization.Encoding.DER) in bundle_ders for _c, issuer in checked
    )
    assert all(
        fake.public_bytes(serialization.Encoding.DER)
        not in {c.public_bytes(serialization.Encoding.DER), i.public_bytes(serialization.Encoding.DER)}
        for c, i in checked
    )
    assert trust_receipt["revocation_checked"] is True
    assert trust_receipt["tsa_trust_status"] == "valid"
    assert trust_receipt["reason_code"] == "tsa_chain_validated"
