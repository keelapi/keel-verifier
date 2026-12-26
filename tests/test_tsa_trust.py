from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from argparse import Namespace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from keel_verifier import verifier
from keel_verifier.semantics import (
    CHECKPOINT_COMPOSITE_HASH_HASH,
    CHECKPOINT_COMPOSITE_HASH_ID,
    CHECKPOINT_SIGNATURE_HASH,
    CHECKPOINT_SIGNATURE_ID,
    CHECKPOINT_TSA_CHAIN_HASH,
    CHECKPOINT_TSA_CHAIN_ID,
    CHECKPOINT_TSA_IMPRINT_HASH,
    CHECKPOINT_TSA_IMPRINT_ID,
    CLAIM_REGISTRY_HASH,
    CLAIM_REGISTRY_ID,
    RELEASED_ARTIFACT_PATHS,
    SEMANTICS_PINS_VERSION,
)
from keel_verifier.verdicts import ClaimVerdict


REPO_ROOT = Path(__file__).resolve().parents[1]


def _json_result(result):
    assert result.stdout, result.stderr
    return json.loads(result.stdout)


def _sample_checkpoint() -> dict:
    return json.loads((REPO_ROOT / "sample" / "export.json").read_text(encoding="utf-8"))


def _write_checkpoint(tmp_path: Path, checkpoint: dict) -> Path:
    checkpoint_path = tmp_path / "checkpoint.json"
    checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")
    return checkpoint_path


def test_checkpoint_tsa_claim_empty_subject_domain_is_insufficient() -> None:
    claim = verifier._checkpoint_tsa_claim([])

    assert claim.aggregate_verdict == "insufficient_evidence"
    assert claim.reason_code == "CHECKPOINT_TSA_IMPRINT_MISSING"
    assert claim.subjects == []


def _run_openssl(args: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [verifier._openssl_tsa_bin(), *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )


def _require_openssl_3_for_tsa() -> str:
    def skip_or_fail(message: str) -> None:
        if os.getenv("KEEL_TSA_REQUIRE_OPENSSL3") == "1":
            pytest.fail(message)
        pytest.skip(message)

    openssl_bin = verifier._openssl_tsa_bin()
    try:
        completed = subprocess.run(
            [openssl_bin, "version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except FileNotFoundError:
        skip_or_fail(f"openssl executable not available: {openssl_bin}")
    version = (completed.stdout or completed.stderr or "").strip()
    if completed.returncode != 0:
        skip_or_fail(f"openssl version failed: {version or completed.returncode}")
    supported, error = verifier._parse_openssl_version_for_tsa(version)
    if not supported:
        skip_or_fail(error or "OpenSSL 3.x or newer required for TSA trust tests")
    return version


def _openssl_tsa_receipt(
    tmp_path: Path,
    content_hash: bytes,
) -> tuple[dict, Path, Path]:
    _require_openssl_3_for_tsa()
    workdir = tmp_path / "openssl-tsa-cli"
    workdir.mkdir()
    (workdir / "serial.txt").write_text("01\n", encoding="utf-8")
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-subj",
            "/CN=Keel Test TSA Root",
            "-days",
            "2",
        ],
        cwd=workdir,
    )
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "wrong-ca.key",
            "-out",
            "wrong-ca.pem",
            "-subj",
            "/CN=Keel Wrong TSA Root",
            "-days",
            "2",
        ],
        cwd=workdir,
    )
    _run_openssl(
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "tsa.key",
            "-out",
            "tsa.csr",
            "-subj",
            "/CN=Keel Test TSA",
        ],
        cwd=workdir,
    )
    (workdir / "tsa_ext.cnf").write_text(
        "\n".join(
            [
                "[tsa_ext]",
                "basicConstraints=critical,CA:FALSE",
                "keyUsage=critical,digitalSignature,nonRepudiation",
                "extendedKeyUsage=critical,timeStamping",
                "subjectKeyIdentifier=hash",
                "authorityKeyIdentifier=keyid,issuer",
                "",
            ]
        ),
        encoding="utf-8",
    )
    _run_openssl(
        [
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "tsa.pem",
            "-days",
            "2",
            "-extfile",
            "tsa_ext.cnf",
            "-extensions",
            "tsa_ext",
        ],
        cwd=workdir,
    )
    (workdir / "ts.cnf").write_text(
        "\n".join(
            [
                "[ tsa ]",
                "default_tsa = tsa_config1",
                "",
                "[ tsa_config1 ]",
                "serial = serial.txt",
                "signer_cert = tsa.pem",
                "certs = ca.pem",
                "signer_key = tsa.key",
                "signer_digest = sha256",
                "default_policy = 1.2.3.4.1",
                "other_policies = 1.2.3.4.1",
                "digests = sha256",
                "accuracy = secs:1",
                "ordering = yes",
                "tsa_name = yes",
                "ess_cert_id_chain = yes",
                "ess_cert_id_alg = sha256",
                "",
            ]
        ),
        encoding="utf-8",
    )
    _run_openssl(
        [
            "ts",
            "-query",
            "-digest",
            content_hash.hex(),
            "-sha256",
            "-cert",
            "-out",
            "req.tsq",
        ],
        cwd=workdir,
    )
    _run_openssl(
        [
            "ts",
            "-reply",
            "-queryfile",
            "req.tsq",
            "-config",
            "ts.cnf",
            "-out",
            "resp.tsr",
        ],
        cwd=workdir,
    )
    _run_openssl(
        [
            "ts",
            "-reply",
            "-in",
            "resp.tsr",
            "-token_out",
            "-out",
            "token.der",
        ],
        cwd=workdir,
    )
    token_der = (workdir / "token.der").read_bytes()
    return (
        {
            "provider": "local_test_tsa",
            "url": "https://tsa.local/tsr",
            "requested_at": "2026-05-17T00:00:00Z",
            "receipt_b64": base64.b64encode(token_der).decode("ascii"),
            "receipt_hash": f"sha256:{hashlib.sha256(token_der).hexdigest()}",
        },
        workdir / "ca.pem",
        workdir / "wrong-ca.pem",
    )


def _manual_rfc3161_receipt(
    tmp_path: Path,
    content_hash: bytes,
    *,
    provider: str = "local_test_tsa",
    include_tsa_eku: bool = True,
    gen_time: datetime = datetime(2026, 6, 15, 12, tzinfo=timezone.utc),
    signer_not_before_delta: timedelta = -timedelta(days=1),
    signer_not_after_delta: timedelta = timedelta(days=30),
) -> tuple[dict, Path, Path, dict]:
    _require_openssl_3_for_tsa()
    from asn1crypto import algos, cms, core, tsp
    from asn1crypto import x509 as asn1_x509
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    workdir = tmp_path / "manual-rfc3161-tsa"
    workdir.mkdir()

    def make_ca(common_name: str, serial: int):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(private_key.public_key())
            .serial_number(serial)
            .not_valid_before(gen_time - timedelta(days=30))
            .not_valid_after(gen_time + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=None,
                    decipher_only=None,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
                critical=False,
            )
            .sign(private_key=private_key, algorithm=hashes.SHA256())
        )
        return cert, private_key

    ca_cert, ca_key = make_ca("Keel Manual TSA Root", 1001)
    wrong_ca_cert, _wrong_ca_key = make_ca("Keel Wrong Manual TSA Root", 1002)
    signer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Keel Manual TSA")])
    signer_builder = (
        x509.CertificateBuilder()
        .subject_name(signer_name)
        .issuer_name(ca_cert.subject)
        .public_key(signer_key.public_key())
        .serial_number(2001)
        .not_valid_before(gen_time + signer_not_before_delta)
        .not_valid_after(gen_time + signer_not_after_delta)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(signer_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    if include_tsa_eku:
        signer_builder = signer_builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=True,
        )
    signer_cert = signer_builder.sign(private_key=ca_key, algorithm=hashes.SHA256())

    tst_info = tsp.TSTInfo(
        {
            "version": "v1",
            "policy": "1.2.3.4.1",
            "message_imprint": tsp.MessageImprint(
                {
                    "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                    "hashed_message": content_hash,
                }
            ),
            "serial_number": 12345,
            "gen_time": core.GeneralizedTime(gen_time),
            "ordering": True,
        }
    )
    tst_der = tst_info.dump()
    signer_der = signer_cert.public_bytes(serialization.Encoding.DER)
    signer_asn1 = asn1_x509.Certificate.load(signer_der)
    ca_asn1 = asn1_x509.Certificate.load(ca_cert.public_bytes(serialization.Encoding.DER))
    signing_cert_v2 = tsp.SigningCertificateV2(
        {
            "certs": [
                tsp.ESSCertIDv2(
                    {
                        "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                        "cert_hash": hashlib.sha256(signer_der).digest(),
                    }
                )
            ]
        }
    )
    signed_attrs = cms.CMSAttributes(
        [
            tsp.CMSAttribute({"type": "content_type", "values": ["tst_info"]}),
            tsp.CMSAttribute(
                {"type": "signing_time", "values": [cms.Time({"utc_time": core.UTCTime(gen_time)})]}
            ),
            tsp.CMSAttribute(
                {"type": "message_digest", "values": [hashlib.sha256(tst_der).digest()]}
            ),
            tsp.CMSAttribute(
                {"type": "signing_certificate_v2", "values": [signing_cert_v2]}
            ),
        ]
    )
    signature = signer_key.sign(
        signed_attrs.untag().dump(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    signer_info = cms.SignerInfo(
        {
            "version": "v1",
            "sid": cms.SignerIdentifier(
                {
                    "issuer_and_serial_number": cms.IssuerAndSerialNumber(
                        {
                            "issuer": signer_asn1.issuer,
                            "serial_number": signer_asn1.serial_number,
                        }
                    )
                }
            ),
            "digest_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "signed_attrs": signed_attrs,
            "signature_algorithm": algos.SignedDigestAlgorithm(
                {"algorithm": "rsassa_pkcs1v15"}
            ),
            "signature": signature,
        }
    )
    signed_data = cms.SignedData(
        {
            "version": "v3",
            "digest_algorithms": [algos.DigestAlgorithm({"algorithm": "sha256"})],
            "encap_content_info": cms.EncapsulatedContentInfo(
                {
                    "content_type": "tst_info",
                    "content": core.ParsableOctetString(tst_der),
                }
            ),
            "certificates": [signer_asn1, ca_asn1],
            "signer_infos": [signer_info],
        }
    )
    token_der = cms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()
    ca_bundle = workdir / "ca.pem"
    wrong_ca_bundle = workdir / "wrong-ca.pem"
    ca_bundle.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    wrong_ca_bundle.write_bytes(wrong_ca_cert.public_bytes(serialization.Encoding.PEM))

    receipt = {
        "provider": provider,
        "url": "https://tsa.local/manual",
        "requested_at": "2026-06-15T12:00:00Z",
        "receipt_b64": base64.b64encode(token_der).decode("ascii"),
        "receipt_hash": f"sha256:{hashlib.sha256(token_der).hexdigest()}",
    }
    materials = {
        "ca_cert": ca_cert,
        "ca_key": ca_key,
        "signer_cert": signer_cert,
        "gen_time": gen_time,
    }
    return receipt, ca_bundle, wrong_ca_bundle, materials


def _manual_tsa_crl(
    materials: dict,
    *,
    last_update_delta: timedelta = -timedelta(days=1),
    next_update_delta: timedelta = timedelta(days=30),
    revocation_delta: timedelta | None = None,
):
    gen_time = materials["gen_time"]
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(materials["ca_cert"].subject)
        .last_update(gen_time + last_update_delta)
        .next_update(gen_time + next_update_delta)
    )
    if revocation_delta is not None:
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(materials["signer_cert"].serial_number)
            .revocation_date(gen_time + revocation_delta)
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)
    return builder.sign(private_key=materials["ca_key"], algorithm=hashes.SHA256())


def _manual_release_pinned_bundle(materials: dict, crl) -> dict:
    return {
        "ok": True,
        "id": verifier.TSA_TRUST_BUNDLE_ID,
        "hash": "sha256:manual-test-bundle",
        "manifest_path": "manual-test-bundle",
        "manifest": {"generated_at": "2026-06-15T12:00:00Z"},
        "files": [{"provider": "manual"}],
        "root_bytes": [materials["ca_cert"].public_bytes(serialization.Encoding.PEM)],
        "intermediate_bytes": [],
        "crl_bytes": [crl.public_bytes(serialization.Encoding.PEM)],
        "certificates": [materials["ca_cert"]],
        "crls": [crl],
    }


def _checkpoint_with_receipt(tmp_path: Path, receipt: dict) -> Path:
    checkpoint = _sample_checkpoint()
    checkpoint["tsa"] = receipt
    checkpoint["tsa_receipts"] = [receipt]
    return _write_checkpoint(tmp_path, checkpoint)


def _artifact_pin(artifact_id: str, artifact_hash: str) -> dict[str, str]:
    return {
        "id": artifact_id,
        "hash": artifact_hash,
        "path": RELEASED_ARTIFACT_PATHS[artifact_id],
    }


def test_openssl_version_parser_for_tsa_runtime_gate():
    supported, error = verifier._parse_openssl_version_for_tsa(
        "OpenSSL 3.0.13 30 Jan 2024"
    )
    assert supported is True
    assert error is None

    supported, error = verifier._parse_openssl_version_for_tsa(
        "OpenSSL 1.1.1w 11 Sep 2023"
    )
    assert supported is False
    assert "too old" in str(error)

    supported, error = verifier._parse_openssl_version_for_tsa("LibreSSL 3.3.6")
    assert supported is False
    assert "LibreSSL" in str(error)


def test_openssl_tsa_env_strips_operator_ssl_cert_overrides(monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", "/operator/ca.pem")
    monkeypatch.setenv("SSL_CERT_DIR", "/operator/certs")
    monkeypatch.setenv("PATH", "/bin")

    env = verifier._openssl_tsa_env()

    assert env["PATH"] == "/bin"
    assert "SSL_CERT_FILE" not in env
    assert "SSL_CERT_DIR" not in env


def test_tsa_trust_runtime_gate_missing_openssl(monkeypatch, tmp_path: Path):
    checkpoint = _sample_checkpoint()
    content_hash_hex = checkpoint["composite_hash"].removeprefix("sha256:")
    receipt, _ca_bundle, _wrong_ca_bundle = _openssl_tsa_receipt(
        tmp_path,
        bytes.fromhex(content_hash_hex),
    )
    ca_bundle = tmp_path / "ca.pem"
    ca_bundle.write_text("not a real ca", encoding="utf-8")

    def fake_run(cmd, *_args, **_kwargs):
        if cmd[-1:] == ["version"]:
            raise FileNotFoundError
        raise AssertionError("openssl ts -verify should not run")

    monkeypatch.setattr(verifier.subprocess, "run", fake_run)
    report = verifier._build_tsa_trust_report(
        [receipt],
        content_hash_hex,
        ca_bundle_path=str(ca_bundle),
    )

    receipt = report["receipts"][0]
    assert receipt["tsa_trust_status"] == "unsupported_runtime"
    assert receipt["imprint_match"] is True
    assert "not found" in receipt["verification_error"]


def test_checkpoint_tsa_trust_custom_bundle_json_and_human_output(
    tmp_path: Path,
    run_cli,
):
    checkpoint = _sample_checkpoint()
    content_hash = bytes.fromhex(checkpoint["composite_hash"].removeprefix("sha256:"))
    receipt, ca_bundle, _wrong_ca_bundle = _openssl_tsa_receipt(
        tmp_path,
        content_hash,
    )
    checkpoint_path = _checkpoint_with_receipt(tmp_path, receipt)

    result = run_cli(
        "checkpoint",
        "--json",
        str(checkpoint_path),
        "--self-attested",
        "--tsa-ca-bundle",
        str(ca_bundle),
    )
    payload = _json_result(result)

    assert result.returncode == 0, result.stderr
    assert payload["ok"] is True
    assert payload["exit_code"] == 0
    assert payload["tsa_chain_validation"] == "not_validated"
    assert payload["tsa_trust"]["ca_bundle"] == str(ca_bundle)
    assert payload["tsa_trust"]["openssl_version"].startswith("OpenSSL ")
    assert payload["tsa_trust"]["revocation_checked"] is False
    trust_receipt = payload["tsa_trust"]["receipts"][0]
    assert trust_receipt["provider"] == "local_test_tsa"
    assert trust_receipt["tsa_trust_status"] == "not_validated"
    assert trust_receipt["tsa_chain_validation"] == "not_validated"
    assert trust_receipt["imprint_match"] is True
    assert trust_receipt["cms_signature_valid"] is True
    assert trust_receipt["certificate_chain_valid"] is True
    assert trust_receipt["eku_checked"] is True
    assert trust_receipt["eku_valid"] is True
    assert trust_receipt["revocation_checked"] is False
    assert trust_receipt["revocation_valid"] is None
    assert (
        trust_receipt["reason_code"]
        == "not_validated_release_pinned_revocation_unavailable"
    )
    assert "no release-pinned revocation snapshot" in trust_receipt["verification_error"]

    human = run_cli(
        "checkpoint",
        str(checkpoint_path),
        "--self-attested",
        "--tsa-ca-bundle",
        str(ca_bundle),
    )
    assert human.returncode == 0, human.stderr
    assert "TSA[1] TRUST: NOT VALIDATED" in human.stderr
    assert "against supplied CA bundle" in human.stdout
    assert "release-pinned revocation snapshot not available" in human.stdout

    strict = run_cli(
        "checkpoint",
        "--json",
        str(checkpoint_path),
        "--self-attested",
        "--tsa-ca-bundle",
        str(ca_bundle),
        "--require-tsa-chain",
    )
    strict_payload = _json_result(strict)
    assert strict.returncode == 1
    assert strict_payload["ok"] is False
    assert strict_payload["exit_code"] == 1
    assert strict_payload["tsa_chain_validation"] == "not_validated"
    assert "required but not validated" in strict_payload["error"]


def test_checkpoint_tsa_trust_wrong_ca_bundle_fails(
    tmp_path: Path,
    run_cli,
):
    checkpoint = _sample_checkpoint()
    content_hash = bytes.fromhex(checkpoint["composite_hash"].removeprefix("sha256:"))
    receipt, _ca_bundle, wrong_ca_bundle = _openssl_tsa_receipt(
        tmp_path,
        content_hash,
    )
    checkpoint_path = _checkpoint_with_receipt(tmp_path, receipt)

    result = run_cli(
        "checkpoint",
        "--json",
        str(checkpoint_path),
        "--self-attested",
        "--tsa-ca-bundle",
        str(wrong_ca_bundle),
    )
    payload = _json_result(result)

    # The caller named the authority, and the token is not from it.
    assert result.returncode == 1
    assert payload["ok"] is False
    assert payload["exit_code"] == 1
    assert payload["tsa_chain_validation"] == "invalid"
    trust_receipt = payload["tsa_trust"]["receipts"][0]
    assert trust_receipt["tsa_trust_status"] == "invalid"
    assert trust_receipt["tsa_chain_validation"] == "invalid"
    assert trust_receipt["imprint_match"] is True
    assert trust_receipt["cms_signature_valid"] is False
    assert trust_receipt["certificate_chain_valid"] is False
    assert trust_receipt["eku_checked"] is True
    assert trust_receipt["eku_valid"] is False
    assert trust_receipt["verification_error"]

    strict = run_cli(
        "checkpoint",
        "--json",
        str(checkpoint_path),
        "--self-attested",
        "--tsa-ca-bundle",
        str(wrong_ca_bundle),
        "--require-tsa-chain",
    )
    strict_payload = _json_result(strict)
    assert strict.returncode == 1
    assert strict_payload["ok"] is False
    assert strict_payload["exit_code"] == 1
    assert strict_payload["tsa_chain_validation"] == "invalid"


def test_checkpoint_custom_bundle_reenforces_required_tsa_chain_claim(
    monkeypatch,
    tmp_path: Path,
    capsys,
) -> None:
    checkpoint_path = _write_checkpoint(
        tmp_path,
        {
            "checkpoint_id": "ckpt-required-chain",
            "composite_hash": "sha256:" + "a" * 64,
            "tsa_receipts": [{"provider": "test", "receipt_b64": "abc"}],
            "claim_set": {
                "version": "verifier-claims.v0",
                "registry": {
                    "id": CLAIM_REGISTRY_ID,
                    "hash": CLAIM_REGISTRY_HASH,
                    "path": RELEASED_ARTIFACT_PATHS[CLAIM_REGISTRY_ID],
                },
                "claims": [
                    {"name": "checkpoint.composite_hash.v1", "required": True},
                    {"name": "checkpoint.signature.v1", "required": True},
                    {"name": "checkpoint.tsa_imprint.v1", "required": True},
                    {"name": "checkpoint.tsa_chain.v1", "required": True},
                ],
            },
            "semantics_pins": {
                "version": SEMANTICS_PINS_VERSION,
                "mode": "pinned",
                "artifacts": [
                    _artifact_pin(CHECKPOINT_COMPOSITE_HASH_ID, CHECKPOINT_COMPOSITE_HASH_HASH),
                    _artifact_pin(CHECKPOINT_SIGNATURE_ID, CHECKPOINT_SIGNATURE_HASH),
                    _artifact_pin(CHECKPOINT_TSA_IMPRINT_ID, CHECKPOINT_TSA_IMPRINT_HASH),
                    _artifact_pin(CHECKPOINT_TSA_CHAIN_ID, CHECKPOINT_TSA_CHAIN_HASH),
                ],
            },
        },
    )
    ca_bundle = tmp_path / "custom-ca.pem"
    ca_bundle.write_text("not used by monkeypatch", encoding="utf-8")
    validated_report = {
        "tsa_chain_validation": "validated",
        "receipts": [
            verifier._tsa_trust_receipt_result(
                provider="test",
                tsa_trust_status="valid",
                imprint_match=True,
                cms_signature_valid=True,
                certificate_chain_valid=True,
                eku_checked=True,
                eku_valid=True,
                tsa_chain_validation=verifier.TSA_CHAIN_VALIDATED,
                reason_code="tsa_chain_validated",
            )
        ],
    }
    invalid_report = {
        "tsa_chain_validation": "invalid",
        "receipts": [
            verifier._tsa_trust_receipt_result(
                provider="test",
                tsa_trust_status="invalid",
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=True,
                eku_valid=False,
                tsa_chain_validation=verifier.TSA_CHAIN_INVALID,
                reason_code="tsa_chain_validation_failed",
                verification_error="custom bundle rejected the TSA chain",
            )
        ],
    }

    monkeypatch.setattr(
        verifier,
        "verify_checkpoint",
        lambda *_args, **_kwargs: verifier.VerifyResult(
            ok=True,
            exit_code=0,
            checkpoint_id="ckpt-required-chain",
            composite_hash="sha256:" + "a" * 64,
            tsa_trust=validated_report,
            tsa_chain_validation=verifier.TSA_CHAIN_VALIDATED,
            claims=[
                ClaimVerdict(
                    name="checkpoint.tsa_chain.v1",
                    required=True,
                    verdict="supported",
                    reason_code="CHECKPOINT_TSA_CHAIN_VALIDATED",
                    message="release-pinned TSA chain validated",
                )
            ],
        ),
    )
    monkeypatch.setattr(
        verifier,
        "_load_checkpoint_body_for_tsa_trust",
        lambda _path: {"tsa_receipts": [{"provider": "test", "receipt_b64": "abc"}]},
    )
    monkeypatch.setattr(
        verifier,
        "_build_tsa_trust_report",
        lambda *_args, **_kwargs: invalid_report,
    )

    exit_code = verifier.cmd_checkpoint(
        Namespace(
            checkpoint_file=str(checkpoint_path),
            expected_public_key=None,
            public_key_url=None,
            key_manifest=None,
            key_manifest_url=None,
            self_attested=True,
            tsa_ca_bundle=str(ca_bundle),
            require_tsa_chain=False,
            as_report=False,
            as_json=True,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    chain_claim = next(
        claim for claim in payload["claims"] if claim["name"] == "checkpoint.tsa_chain.v1"
    )

    assert exit_code == 1
    assert payload["ok"] is False
    assert payload["error"] == "required claims not supported: checkpoint.tsa_chain.v1"
    assert chain_claim["required"] is True
    assert chain_claim["verdict"] == "disproved"


def test_checkpoint_default_release_bundle_is_additive_and_imprint_claim_stable(
    tmp_path: Path,
    run_cli,
):
    checkpoint = _sample_checkpoint()
    content_hash = bytes.fromhex(checkpoint["composite_hash"].removeprefix("sha256:"))
    receipt, ca_bundle, _wrong_ca_bundle = _openssl_tsa_receipt(
        tmp_path,
        content_hash,
    )
    checkpoint_path = _checkpoint_with_receipt(tmp_path, receipt)

    plain = run_cli(
        "checkpoint",
        "--json",
        str(checkpoint_path),
        "--self-attested",
    )
    trusted = run_cli(
        "checkpoint",
        "--json",
        str(checkpoint_path),
        "--self-attested",
        "--tsa-ca-bundle",
        str(ca_bundle),
    )
    plain_payload = _json_result(plain)
    trusted_payload = _json_result(trusted)

    assert plain.returncode == 0, plain.stderr
    assert trusted.returncode == 0, trusted.stderr
    plain_receipt = plain_payload["tsa_trust"]["receipts"][0]
    assert plain_receipt["tsa_trust_status"] == "not_validated"
    assert plain_receipt["tsa_chain_validation"] == "not_validated"
    assert plain_receipt["reason_code"] == "not_validated_release_pinned_trust_unavailable"
    assert plain_payload["ok"] == trusted_payload["ok"]
    plain_imprint = next(
        claim
        for claim in plain_payload["claims"]
        if claim["name"] == "checkpoint.tsa_imprint.v1"
    )
    trusted_imprint = next(
        claim
        for claim in trusted_payload["claims"]
        if claim["name"] == "checkpoint.tsa_imprint.v1"
    )
    assert plain_imprint == trusted_imprint
    assert plain_payload["semantics"] == trusted_payload["semantics"]
    assert plain_payload["tsa"] == trusted_payload["tsa"]
    assert plain_payload["tsa_receipts"] == trusted_payload["tsa_receipts"]

    human_plain = run_cli(
        "checkpoint",
        str(checkpoint_path),
        "--self-attested",
    )
    assert human_plain.returncode == 0, human_plain.stderr
    assert "TSA TRUST" not in human_plain.stdout
    assert "TSA[1] TRUST" not in human_plain.stderr


def test_release_pinned_public_ca_receipts_validate_offline() -> None:
    _require_openssl_3_for_tsa()
    fixtures = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "tsa" / "public_ca_receipts_v1.json")
        .read_text(encoding="utf-8")
    )

    for receipt in fixtures["receipts"]:
        report = verifier._build_tsa_trust_report(
            [receipt],
            receipt["content_hash_hex"],
            ca_bundle_path=None,
        )

        trust_receipt = report["receipts"][0]
        assert report["trust_bundle"]["id"] == verifier.TSA_TRUST_BUNDLE_ID
        assert report["trust_bundle"]["hash"] == verifier.TSA_TRUST_BUNDLE_V1_HASH
        assert report["tsa_chain_validation"] == "validated"
        assert report["revocation_checked"] is True
        assert trust_receipt["provider"] == receipt["provider"]
        assert trust_receipt["tsa_trust_status"] == "valid"
        assert trust_receipt["tsa_chain_validation"] == "validated"
        assert trust_receipt["imprint_match"] is True
        assert trust_receipt["cms_signature_valid"] is True
        assert trust_receipt["certificate_chain_valid"] is True
        assert trust_receipt["eku_checked"] is True
        assert trust_receipt["eku_valid"] is True
        assert trust_receipt["revocation_checked"] is True
        assert trust_receipt["revocation_valid"] is True
        assert trust_receipt["reason_code"] == "tsa_chain_validated"
        assert trust_receipt["verification_error"] is None


def test_release_pinned_public_ca_receipt_tamper_rejects_imprint() -> None:
    _require_openssl_3_for_tsa()
    fixtures = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "tsa" / "public_ca_receipts_v1.json")
        .read_text(encoding="utf-8")
    )
    receipt = fixtures["receipts"][0]

    report = verifier._build_tsa_trust_report(
        [receipt],
        "0" * 64,
        ca_bundle_path=None,
    )

    trust_receipt = report["receipts"][0]
    assert report["tsa_chain_validation"] == "invalid"
    assert trust_receipt["tsa_trust_status"] == "invalid"
    assert trust_receipt["tsa_chain_validation"] == "invalid"
    assert trust_receipt["imprint_match"] is False
    assert trust_receipt["reason_code"] == "tsa_imprint_mismatch"


def test_self_signed_receipt_is_not_validated_by_release_bundle(tmp_path: Path) -> None:
    checkpoint = _sample_checkpoint()
    content_hash_hex = checkpoint["composite_hash"].removeprefix("sha256:")
    receipt, _ca_bundle, _wrong_ca_bundle = _openssl_tsa_receipt(
        tmp_path,
        bytes.fromhex(content_hash_hex),
    )

    report = verifier._build_tsa_trust_report(
        [receipt],
        content_hash_hex,
        ca_bundle_path=None,
    )

    trust_receipt = report["receipts"][0]
    assert report["tsa_chain_validation"] == "not_validated"
    assert trust_receipt["tsa_trust_status"] == "not_validated"
    assert trust_receipt["tsa_chain_validation"] == "not_validated"
    assert trust_receipt["imprint_match"] is True
    assert trust_receipt["reason_code"] == "not_validated_release_pinned_trust_unavailable"


@pytest.mark.parametrize(
    ("case_name", "fixture_kwargs", "bundle_selector", "reason_code"),
    [
        (
            "missing_eku",
            {"include_tsa_eku": False},
            "ca",
            "tsa_timestamping_eku_invalid",
        ),
        (
            "expired_at_gentime",
            {
                "signer_not_before_delta": -timedelta(days=30),
                "signer_not_after_delta": -timedelta(seconds=1),
            },
            "ca",
            "tsa_certificate_time_invalid_at_gentime",
        ),
        (
            "not_yet_valid_at_gentime",
            {
                "signer_not_before_delta": timedelta(seconds=1),
                "signer_not_after_delta": timedelta(days=30),
            },
            "ca",
            "tsa_certificate_time_invalid_at_gentime",
        ),
        (
            "wrong_issuer",
            {},
            "wrong_ca",
            "tsa_chain_validation_failed",
        ),
    ],
)
def test_real_cert_negative_tsa_chain_failures_are_end_to_end(
    tmp_path: Path,
    case_name: str,
    fixture_kwargs: dict,
    bundle_selector: str,
    reason_code: str,
) -> None:
    content_hash = hashlib.sha256(f"real-cert-negative-{case_name}".encode()).digest()
    receipt, ca_bundle, wrong_ca_bundle, _materials = _manual_rfc3161_receipt(
        tmp_path,
        content_hash,
        **fixture_kwargs,
    )
    selected_bundle = ca_bundle if bundle_selector == "ca" else wrong_ca_bundle

    report = verifier._build_tsa_trust_report(
        [receipt],
        content_hash.hex(),
        ca_bundle_path=str(selected_bundle),
    )

    trust_receipt = report["receipts"][0]
    assert report["tsa_chain_validation"] == "invalid"
    assert trust_receipt["tsa_trust_status"] == "invalid"
    assert trust_receipt["tsa_chain_validation"] == "invalid"
    assert trust_receipt["imprint_match"] is True
    assert trust_receipt["cms_signature_valid"] is False
    assert trust_receipt["certificate_chain_valid"] is False
    assert trust_receipt["eku_checked"] is True
    assert trust_receipt["eku_valid"] is False
    assert trust_receipt["reason_code"] == reason_code
    assert trust_receipt["verification_error"]


@pytest.mark.parametrize(
    (
        "case_name",
        "revocation_delta",
        "last_update_delta",
        "expected_chain_validation",
        "expected_trust_status",
        "expected_revocation_valid",
        "expected_reason_code",
    ),
    [
        (
            "revocation_at_gentime_fails",
            timedelta(seconds=0),
            -timedelta(days=1),
            "invalid",
            "invalid",
            False,
            "tsa_certificate_revoked_at_gentime",
        ),
        (
            "this_update_at_gentime_passes",
            None,
            timedelta(seconds=0),
            "validated",
            "valid",
            True,
            "tsa_chain_validated",
        ),
        (
            "revocation_after_gentime_still_validates",
            timedelta(seconds=1),
            -timedelta(days=1),
            "validated",
            "valid",
            True,
            "tsa_chain_validated",
        ),
    ],
)
def test_release_pinned_revocation_real_crl_boundaries_end_to_end(
    monkeypatch,
    tmp_path: Path,
    case_name: str,
    revocation_delta: timedelta | None,
    last_update_delta: timedelta,
    expected_chain_validation: str,
    expected_trust_status: str,
    expected_revocation_valid: bool,
    expected_reason_code: str,
) -> None:
    content_hash = hashlib.sha256(f"real-crl-boundary-{case_name}".encode()).digest()
    receipt, _ca_bundle, _wrong_ca_bundle, materials = _manual_rfc3161_receipt(
        tmp_path,
        content_hash,
        provider="digicert",
    )
    crl = _manual_tsa_crl(
        materials,
        last_update_delta=last_update_delta,
        revocation_delta=revocation_delta,
    )
    monkeypatch.setattr(
        verifier,
        "_load_tsa_trust_bundle",
        lambda: _manual_release_pinned_bundle(materials, crl),
    )

    report = verifier._build_tsa_trust_report(
        [receipt],
        content_hash.hex(),
        ca_bundle_path=None,
    )

    trust_receipt = report["receipts"][0]
    assert report["tsa_chain_validation"] == expected_chain_validation
    assert trust_receipt["tsa_trust_status"] == expected_trust_status
    assert trust_receipt["tsa_chain_validation"] == expected_chain_validation
    assert trust_receipt["imprint_match"] is True
    assert trust_receipt["cms_signature_valid"] is True
    assert trust_receipt["certificate_chain_valid"] is True
    assert trust_receipt["eku_checked"] is True
    assert trust_receipt["eku_valid"] is True
    assert trust_receipt["revocation_checked"] is True
    assert trust_receipt["revocation_valid"] is expected_revocation_valid
    assert trust_receipt["reason_code"] == expected_reason_code


@pytest.mark.parametrize(
    ("openssl_error", "reason_code"),
    [
        ("Verify error: unsuitable certificate purpose", "tsa_timestamping_eku_invalid"),
        (
            "Verify error: certificate has expired",
            "tsa_certificate_time_invalid_at_gentime",
        ),
        (
            "Verify error: unable to get local issuer certificate",
            "tsa_chain_validation_failed",
        ),
        ("Verify error: CRL has expired", "not_validated_revocation_snapshot_stale"),
        ("Verify error: certificate revoked", "tsa_certificate_revoked_at_gentime"),
    ],
)
def test_release_pinned_chain_openssl_failures_fail_closed(
    monkeypatch,
    tmp_path: Path,
    openssl_error: str,
    reason_code: str,
) -> None:
    checkpoint = _sample_checkpoint()
    content_hash_hex = checkpoint["composite_hash"].removeprefix("sha256:")
    receipt, _ca_bundle, _wrong_ca_bundle = _openssl_tsa_receipt(
        tmp_path,
        bytes.fromhex(content_hash_hex),
    )
    receipt["provider"] = "digicert"

    def fake_run(cmd, *_args, **_kwargs):
        if cmd[-1:] == ["version"]:
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout="OpenSSL 3.2.0 23 Nov 2023\n",
                stderr="",
            )
        if "ts" in cmd and "-verify" in cmd:
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout="",
                stderr=openssl_error,
            )
        raise AssertionError(f"unexpected subprocess command: {cmd!r}")

    monkeypatch.setattr(verifier.subprocess, "run", fake_run)

    report = verifier._build_tsa_trust_report(
        [receipt],
        content_hash_hex,
        ca_bundle_path=None,
    )

    trust_receipt = report["receipts"][0]
    assert report["tsa_chain_validation"] == "invalid"
    assert trust_receipt["tsa_trust_status"] == "invalid"
    assert trust_receipt["tsa_chain_validation"] == "invalid"
    assert trust_receipt["reason_code"] == reason_code


def _revocation_details_for_local_receipt(tmp_path: Path):
    checkpoint = _sample_checkpoint()
    content_hash_hex = checkpoint["composite_hash"].removeprefix("sha256:")
    receipt, ca_bundle, _wrong_ca_bundle = _openssl_tsa_receipt(
        tmp_path,
        bytes.fromhex(content_hash_hex),
    )
    workdir = ca_bundle.parent
    details = verifier._extract_rfc3161_token_details(receipt["receipt_b64"])
    ca_cert = x509.load_pem_x509_certificate((workdir / "ca.pem").read_bytes())
    ca_key = serialization.load_pem_private_key(
        (workdir / "ca.key").read_bytes(),
        password=None,
    )
    return details, ca_cert, ca_key


def test_release_pinned_revocation_stale_snapshot_fails_closed(tmp_path: Path) -> None:
    details, ca_cert, ca_key = _revocation_details_for_local_receipt(tmp_path)
    gen_time = details["gen_time"]
    stale_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(gen_time - timedelta(days=2))
        .next_update(gen_time)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    ok, reason_code, error = verifier._check_release_pinned_revocation(
        details=details,
        bundle={"certificates": [ca_cert], "crls": [stale_crl]},
    )

    assert ok is False
    assert reason_code == "not_validated_revocation_snapshot_stale"
    assert "covers TSA genTime" in str(error)


def test_release_pinned_revocation_future_snapshot_fails_closed(tmp_path: Path) -> None:
    details, ca_cert, ca_key = _revocation_details_for_local_receipt(tmp_path)
    gen_time = details["gen_time"]
    future_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(gen_time + timedelta(seconds=1))
        .next_update(gen_time + timedelta(days=1))
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    ok, reason_code, error = verifier._check_release_pinned_revocation(
        details=details,
        bundle={"certificates": [ca_cert], "crls": [future_crl]},
    )

    assert ok is False
    assert reason_code == "not_validated_revocation_snapshot_stale"
    assert "covers TSA genTime" in str(error)


def test_release_pinned_revocation_invalidity_before_gentime_fails(
    tmp_path: Path,
) -> None:
    details, ca_cert, ca_key = _revocation_details_for_local_receipt(tmp_path)
    gen_time = details["gen_time"]
    signer_cert = details["signer_cert"]
    revoked = (
        x509.RevokedCertificateBuilder()
        .serial_number(signer_cert.serial_number)
        .revocation_date(gen_time + timedelta(days=1))
        .add_extension(x509.InvalidityDate(gen_time - timedelta(seconds=1)), critical=False)
        .build()
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(gen_time - timedelta(days=1))
        .next_update(gen_time + timedelta(days=1))
        .add_revoked_certificate(revoked)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    ok, reason_code, error = verifier._check_release_pinned_revocation(
        details=details,
        bundle={"certificates": [ca_cert], "crls": [crl]},
    )

    assert ok is False
    assert reason_code == "tsa_certificate_revoked_at_gentime"
    assert "revoked or invalid" in str(error)


def _parse_z(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _load_receipts(name: str) -> list[dict]:
    return json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "tsa" / name).read_text(encoding="utf-8")
    )["receipts"]


@pytest.mark.parametrize("provider", ["digicert", "globalsign"])
def test_release_pinned_revocation_real_crl_boundaries_bundle_window(
    provider: str,
) -> None:
    """The shipped history covers exactly [first, last) for the provider chain.

    Each CRL series keeps every snapshot ever shipped. A chain is covered from
    the latest series start (max over series of the oldest lastUpdate) to the
    earliest series end (min over series of the newest nextUpdate). Bounds come
    from the bundle manifest, not the verifier's own chain building, so a check
    that skipped an issuer's series fails here; they are derived rather than
    hardcoded so they keep holding as refreshes append snapshots.
    """
    receipt = next(
        item for item in _load_receipts("public_ca_receipts_v1.json")
        if item["provider"] == provider
    )
    bundle = verifier._load_tsa_trust_bundle()
    assert bundle["ok"] is True

    series: dict[str, list[dict]] = {}
    for entry in bundle["manifest"]["files"]:
        if entry["kind"] == "crl" and entry["provider"] == provider:
            series.setdefault(entry["series"], []).append(entry)
    assert len(series) >= 2
    history_start = max(
        min(_parse_z(entry["last_update"]) for entry in entries) for entries in series.values()
    )
    history_end = min(
        max(_parse_z(entry["next_update"]) for entry in entries) for entries in series.values()
    )

    details = verifier._extract_rfc3161_token_details(receipt["receipt_b64"])
    assert history_start <= details["gen_time"] < history_end

    def check(gen_time: datetime) -> tuple[bool, str | None, str | None]:
        # Copy the extracted details so the signed receipt is never altered.
        return verifier._check_release_pinned_revocation(
            details={**details, "gen_time": gen_time},
            bundle=bundle,
        )

    one_second = timedelta(seconds=1)
    assert check(history_start) == (True, None, None)
    assert check(history_end - one_second) == (True, None, None)
    for outside in (history_start - one_second, history_end):
        ok, reason_code, error = check(outside)
        assert ok is False
        assert reason_code == "not_validated_revocation_snapshot_stale"
        assert "covers TSA genTime" in str(error)


# --- CRL snapshot history -------------------------------------------------
#
# Frozen copy of tests/fixtures/tsa/public_ca_receipts_v1.json as shipped with
# keel-verifier 3.39.0 (git 2957c8da). 3.40.0 replaced the DigiCert CRL
# snapshots and these genuine receipts stopped validating. They must never be
# re-minted: they prove each refresh keeps the snapshots older receipts need.
FROZEN_2026_11_20_FIXTURE = "public_ca_receipts_2026-11-20_v1.json"
FROZEN_2026_11_20_SHA256 = "a5ca390596506f5f95928172cb5f26081a89b80fc9912ad2a68ef5a511997cfb"


def test_frozen_2026_11_20_fixture_is_never_reminted() -> None:
    raw = (REPO_ROOT / "tests" / "fixtures" / "tsa" / FROZEN_2026_11_20_FIXTURE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == FROZEN_2026_11_20_SHA256
    receipts = json.loads(raw)["receipts"]
    assert {item["provider"] for item in receipts} == {"digicert", "globalsign"}
    assert {item["gen_time"] for item in receipts} == {"2026-11-20T19:33:28Z"}


@pytest.mark.parametrize("provider", ["digicert", "globalsign"])
def test_frozen_2026_11_20_receipts_validate_offline_from_snapshot_history(
    provider: str,
) -> None:
    _require_openssl_3_for_tsa()
    receipt = next(
        item for item in _load_receipts(FROZEN_2026_11_20_FIXTURE)
        if item["provider"] == provider
    )

    report = verifier._build_tsa_trust_report(
        [receipt],
        receipt["content_hash_hex"],
        ca_bundle_path=None,
    )

    trust_receipt = report["receipts"][0]
    assert report["trust_bundle"]["hash"] == verifier.TSA_TRUST_BUNDLE_V1_HASH
    assert report["tsa_chain_validation"] == "validated"
    assert trust_receipt["gen_time"] == "2026-11-20T19:33:28Z"
    assert trust_receipt["tsa_trust_status"] == "valid"
    assert trust_receipt["cms_signature_valid"] is True
    assert trust_receipt["certificate_chain_valid"] is True
    assert trust_receipt["revocation_checked"] is True
    assert trust_receipt["revocation_valid"] is True
    assert trust_receipt["reason_code"] == "tsa_chain_validated"


def _newest_snapshot_only(bundle: dict) -> dict:
    """The pre-history bundle shape: one snapshot per issuer (the newest)."""
    newest: dict = {}
    for crl in bundle["crls"]:
        key = crl.issuer.public_bytes()
        if key not in newest or crl.last_update_utc > newest[key].last_update_utc:
            newest[key] = crl
    return {**bundle, "crls": list(newest.values())}


def test_frozen_digicert_receipt_needs_the_history_not_only_the_newest_snapshot() -> None:
    """Regression for 3.40.0: with only the newest snapshots it reads as stale."""
    receipt = next(
        item for item in _load_receipts(FROZEN_2026_11_20_FIXTURE)
        if item["provider"] == "digicert"
    )
    details = verifier._extract_rfc3161_token_details(receipt["receipt_b64"])
    bundle = verifier._load_tsa_trust_bundle()
    assert bundle["ok"] is True

    assert verifier._check_release_pinned_revocation(
        details=details, bundle=bundle
    ) == (True, None, None)
    ok, reason_code, _error = verifier._check_release_pinned_revocation(
        details=details, bundle=_newest_snapshot_only(bundle)
    )
    assert ok is False
    assert reason_code == "not_validated_revocation_snapshot_stale"


def test_real_history_gap_stays_not_validated() -> None:
    """No snapshot of DigiCert Assured ID Root CA's CRL was ever captured for
    2026-09-16T21:36:52Z..2026-09-17T23:47:20Z. A receipt there must fail
    closed instead of borrowing a neighbouring snapshot."""
    receipt = next(
        item for item in _load_receipts(FROZEN_2026_11_20_FIXTURE)
        if item["provider"] == "digicert"
    )
    details = verifier._extract_rfc3161_token_details(receipt["receipt_b64"])
    bundle = verifier._load_tsa_trust_bundle()

    def check(value: str):
        return verifier._check_release_pinned_revocation(
            details={**details, "gen_time": _parse_z(value)}, bundle=bundle
        )

    assert check("2026-09-16T21:36:51Z") == (True, None, None)
    for inside_gap in ("2026-09-16T21:36:52Z", "2026-09-17T12:00:00Z", "2026-09-17T23:47:19Z"):
        ok, reason_code, error = check(inside_gap)
        assert ok is False
        assert reason_code == "not_validated_revocation_snapshot_stale"
        assert "covers TSA genTime" in str(error)
    assert check("2026-09-17T23:47:20Z") == (True, None, None)


# DigiCert genTime windows that a single-snapshot release stranded: each
# verified under an earlier release and read as stale under every later one
# (keel-api docs/06-operations/09-r2c-binding-v7-cutover.md lists them).
STRANDED_DIGICERT_WINDOWS = [
    ("3.29.1", "2026-10-23T17:42:35Z", "2026-10-30T17:42:35Z"),
    ("3.30.1", "2026-10-30T17:42:35Z", "2026-11-06T17:42:35Z"),
    ("3.32.1", "2026-11-06T17:42:35Z", "2026-11-13T17:42:35Z"),
    ("3.36.0", "2026-11-13T17:42:35Z", "2026-11-18T16:40:26Z"),
    ("3.37.1", "2026-11-18T16:40:26Z", "2026-11-20T17:42:35Z"),
    ("3.40.0", "2026-11-20T17:42:35Z", "2026-11-27T17:42:35Z"),
]


@pytest.mark.parametrize(("release", "start", "end"), STRANDED_DIGICERT_WINDOWS)
def test_previously_stranded_digicert_windows_are_covered_by_history(
    release: str, start: str, end: str
) -> None:
    receipt = next(
        item for item in _load_receipts(FROZEN_2026_11_20_FIXTURE)
        if item["provider"] == "digicert"
    )
    details = verifier._extract_rfc3161_token_details(receipt["receipt_b64"])
    bundle = verifier._load_tsa_trust_bundle()
    lo, hi = _parse_z(start), _parse_z(end)
    for gen_time in (lo, lo + (hi - lo) / 2, hi - timedelta(seconds=1)):
        assert verifier._check_release_pinned_revocation(
            details={**details, "gen_time": gen_time}, bundle=bundle
        ) == (True, None, None), (release, gen_time)


def _history_bundle(materials: dict, crls: list) -> dict:
    bundle = _manual_release_pinned_bundle(materials, crls[0])
    bundle["crls"] = list(crls)
    bundle["crl_bytes"] = [crl.public_bytes(serialization.Encoding.PEM) for crl in crls]
    return bundle


def _signed_crl(materials: dict, *, last_update, next_update, revoked=None):
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(materials["ca_cert"].subject)
        .last_update(last_update)
        .next_update(next_update)
    )
    if revoked is not None:
        builder = builder.add_revoked_certificate(revoked)
    return builder.sign(private_key=materials["ca_key"], algorithm=hashes.SHA256())


def _report_for(monkeypatch, tmp_path: Path, name: str, build_crls):
    content_hash = hashlib.sha256(f"crl-history-{name}".encode()).digest()
    receipt, _ca_bundle, _wrong, materials = _manual_rfc3161_receipt(
        tmp_path, content_hash, provider="digicert"
    )
    crls = build_crls(materials)
    monkeypatch.setattr(
        verifier, "_load_tsa_trust_bundle", lambda: _history_bundle(materials, crls)
    )
    report = verifier._build_tsa_trust_report(
        [receipt], content_hash.hex(), ca_bundle_path=None
    )
    return report, report["receipts"][0]


def test_history_selects_the_snapshot_covering_gentime_end_to_end(
    monkeypatch, tmp_path: Path
) -> None:
    def crls(materials):
        gen = materials["gen_time"]
        return [
            # Older and newer snapshots that do not cover genTime are ignored
            # for coverage; the middle one covers it.
            _signed_crl(materials, last_update=gen - timedelta(days=30),
                        next_update=gen - timedelta(days=9)),
            _signed_crl(materials, last_update=gen - timedelta(days=2),
                        next_update=gen + timedelta(days=19)),
            _signed_crl(materials, last_update=gen + timedelta(days=5),
                        next_update=gen + timedelta(days=26)),
        ]

    report, trust_receipt = _report_for(monkeypatch, tmp_path, "select", crls)
    assert report["tsa_chain_validation"] == "validated"
    assert trust_receipt["revocation_valid"] is True
    assert trust_receipt["reason_code"] == "tsa_chain_validated"


def test_history_without_a_covering_snapshot_stays_not_validated_end_to_end(
    monkeypatch, tmp_path: Path
) -> None:
    def crls(materials):
        gen = materials["gen_time"]
        return [
            _signed_crl(materials, last_update=gen - timedelta(days=30),
                        next_update=gen),  # nextUpdate == genTime is exclusive
            _signed_crl(materials, last_update=gen + timedelta(seconds=1),
                        next_update=gen + timedelta(days=21)),
        ]

    report, trust_receipt = _report_for(monkeypatch, tmp_path, "gap", crls)
    assert report["tsa_chain_validation"] != "validated"
    assert trust_receipt["tsa_chain_validation"] != "validated"
    assert trust_receipt["tsa_trust_status"] != "valid"
    assert trust_receipt["revocation_valid"] is False
    assert trust_receipt["reason_code"] == "not_validated_revocation_snapshot_stale"


@pytest.mark.parametrize(
    ("case", "revocation_delta", "invalidity_delta", "listed_in"),
    [
        # A covering snapshot lists the revocation.
        ("covering_snapshot", -timedelta(seconds=1), None, "covering"),
        # Only a LATER snapshot knows: the covering one predates the revocation
        # being published. History must not let the earlier snapshot hide it.
        ("later_snapshot_revocation_date", -timedelta(seconds=1), None, "later"),
        ("later_snapshot_invalidity_date", timedelta(days=3), -timedelta(hours=1), "later"),
        # An older snapshot no longer covering genTime still counts.
        ("older_snapshot", -timedelta(days=20), None, "older"),
    ],
)
def test_history_revoked_certificate_still_fails_end_to_end(
    monkeypatch,
    tmp_path: Path,
    case: str,
    revocation_delta: timedelta,
    invalidity_delta: timedelta | None,
    listed_in: str,
) -> None:
    def crls(materials):
        gen = materials["gen_time"]
        builder = (
            x509.RevokedCertificateBuilder()
            .serial_number(materials["signer_cert"].serial_number)
            .revocation_date(gen + revocation_delta)
        )
        if invalidity_delta is not None:
            builder = builder.add_extension(
                x509.InvalidityDate(gen + invalidity_delta), critical=False
            )
        revoked = builder.build()
        windows = {
            "older": (gen - timedelta(days=19), gen - timedelta(seconds=1)),
            "covering": (gen - timedelta(days=1), gen + timedelta(days=20)),
            "later": (gen + timedelta(days=6), gen + timedelta(days=27)),
        }
        return [
            _signed_crl(
                materials,
                last_update=lo,
                next_update=hi,
                revoked=revoked if name == listed_in else None,
            )
            for name, (lo, hi) in windows.items()
        ]

    report, trust_receipt = _report_for(monkeypatch, tmp_path, case, crls)
    assert report["tsa_chain_validation"] == "invalid"
    assert trust_receipt["tsa_trust_status"] == "invalid"
    assert trust_receipt["revocation_valid"] is False
    assert trust_receipt["reason_code"] == "tsa_certificate_revoked_at_gentime"


def test_history_revocation_after_gentime_does_not_invalidate(
    monkeypatch, tmp_path: Path
) -> None:
    def crls(materials):
        gen = materials["gen_time"]
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(materials["signer_cert"].serial_number)
            .revocation_date(gen + timedelta(days=4))
            .build()
        )
        return [
            _signed_crl(materials, last_update=gen - timedelta(days=1),
                        next_update=gen + timedelta(days=20)),
            _signed_crl(materials, last_update=gen + timedelta(days=6),
                        next_update=gen + timedelta(days=27), revoked=revoked),
        ]

    report, trust_receipt = _report_for(monkeypatch, tmp_path, "after", crls)
    assert report["tsa_chain_validation"] == "validated"
    assert trust_receipt["reason_code"] == "tsa_chain_validated"


def test_bundle_load_rejects_a_snapshot_not_signed_by_the_vendored_issuer(
    monkeypatch, tmp_path: Path
) -> None:
    import shutil

    from cryptography.hazmat.primitives.asymmetric import ec

    source = verifier.TSA_TRUST_BUNDLE_V1_PATH.parent
    trust_dir = tmp_path / "tsa_trust"
    shutil.copytree(source, trust_dir)
    manifest = json.loads((trust_dir / "tsa_trust_bundle_v1.json").read_text())
    template = next(e for e in manifest["files"] if e["kind"] == "crl")
    issuer = next(
        x509.load_pem_x509_certificate((trust_dir / e["path"]).read_bytes())
        for e in manifest["files"]
        if e["kind"] != "crl" and e["subject"] == template["issuer"]
    )
    forger = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    forged = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.subject)  # right name, wrong key
        .last_update(now - timedelta(days=1))
        .next_update(now + timedelta(days=20))
        .sign(private_key=forger, algorithm=hashes.SHA256())
    )
    pem = forged.public_bytes(serialization.Encoding.PEM)
    (trust_dir / "forged.crl.pem").write_bytes(pem)
    manifest["files"].append({
        **template,
        "path": "forged.crl.pem",
        "sha256": "sha256:" + hashlib.sha256(pem).hexdigest(),
    })
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    (trust_dir / "tsa_trust_bundle_v1.json").write_bytes(manifest_bytes)
    monkeypatch.setattr(
        verifier, "TSA_TRUST_BUNDLE_V1_PATH", trust_dir / "tsa_trust_bundle_v1.json"
    )
    monkeypatch.setattr(
        verifier,
        "TSA_TRUST_BUNDLE_V1_HASH",
        "sha256:" + hashlib.sha256(manifest_bytes).hexdigest(),
    )

    bundle = verifier._load_tsa_trust_bundle()
    assert bundle["ok"] is False
    assert "not signed by a vendored issuer" in bundle["verification_error"]


def test_checkpoint_tsa_trust_malformed_receipt_uses_imprint_failure_path(
    tmp_path: Path,
    run_cli,
):
    receipt = {
        "provider": "bad_local_tsa",
        "url": "https://tsa.local/bad",
        "requested_at": "2026-05-17T00:00:00Z",
        "receipt_b64": "not a valid timestamp token",
    }
    checkpoint_path = _checkpoint_with_receipt(tmp_path, receipt)

    result = run_cli(
        "checkpoint",
        "--json",
        str(checkpoint_path),
        "--self-attested",
        "--tsa-ca-bundle",
        str(tmp_path / "missing-ca.pem"),
    )
    payload = _json_result(result)

    assert result.returncode == 1
    assert payload["ok"] is False
    trust_receipt = payload["tsa_trust"]["receipts"][0]
    assert trust_receipt["tsa_trust_status"] == "invalid"
    assert trust_receipt["imprint_match"] is False
    assert trust_receipt["cms_signature_valid"] is False
    assert trust_receipt["certificate_chain_valid"] is False
    assert trust_receipt["eku_checked"] is False
    assert "TSA parse/verify failed" in trust_receipt["verification_error"]


_HUMAN_CHECKPOINT_COMMANDS = {
    "checkpoint": lambda path: ("checkpoint", path, "--self-attested"),
    "report": lambda path: ("checkpoint", path, "--self-attested", "--report"),
    "bare": lambda path: (path, "--self-attested"),
}


@pytest.mark.parametrize("command", _HUMAN_CHECKPOINT_COMMANDS)
@pytest.mark.parametrize("provider", ["digicert", "someone-else"])
def test_foreign_timestamp_is_never_shown_as_verified(
    tmp_path: Path, cli_main, command: str, provider: str
) -> None:
    """A token from an authority nobody pinned names the right hash; its time proves nothing."""

    _require_openssl_3_for_tsa()
    digest = bytes.fromhex(_sample_checkpoint()["composite_hash"].removeprefix("sha256:"))
    receipt, *_rest = _manual_rfc3161_receipt(tmp_path, digest, provider=provider)
    path = _checkpoint_with_receipt(tmp_path, receipt)

    result = cli_main(*_HUMAN_CHECKPOINT_COMMANDS[command](path))

    # A token that names a pinned authority and is not from it is a forgery.
    assert result.returncode == (1 if provider == "digicert" else 0), result.stderr
    shown = result.stdout + result.stderr
    if provider != "digicert":
        assert "time not verified" in shown
    assert "OK (" not in shown and "TSA:           verified" not in shown
    assert "tamped at" not in shown
    assert "Cryptographically-validated" not in shown and "Trusted timestamp" not in shown
    assert "VERIFIED: " not in shown

    payload = json.loads(cli_main("checkpoint", path, "--self-attested", "--json").stdout)
    assert payload["tsa"]["imprint_verified"] is True
    assert payload["tsa"]["time_verified"] is False
    assert payload["tsa_receipts"][0]["time_verified"] is False
    assert payload["tsa"]["verified"] is payload["tsa_receipts"][0]["verified"] is False


@pytest.mark.parametrize("command", _HUMAN_CHECKPOINT_COMMANDS)
def test_validated_timestamp_shows_the_time_in_the_token(
    tmp_path: Path, cli_main, monkeypatch, command: str
) -> None:
    _require_openssl_3_for_tsa()
    digest = bytes.fromhex(_sample_checkpoint()["composite_hash"].removeprefix("sha256:"))
    receipt, _ca, _wrong, materials = _manual_rfc3161_receipt(
        tmp_path, digest, provider="digicert"
    )
    # The unsigned field beside the token must not be the time that is shown.
    receipt["requested_at"] = "2019-01-01T00:00:00Z"
    crl = _manual_tsa_crl(materials)
    monkeypatch.setattr(
        verifier, "_load_tsa_trust_bundle", lambda: _manual_release_pinned_bundle(materials, crl)
    )
    path = _checkpoint_with_receipt(tmp_path, receipt)

    result = cli_main(*_HUMAN_CHECKPOINT_COMMANDS[command](path))
    payload = json.loads(cli_main("checkpoint", path, "--self-attested", "--json").stdout)

    assert result.returncode == 0, result.stderr
    assert "time not verified" not in result.stdout.lower()
    assert "2019" not in result.stdout.replace("2019-01-01T00:00:00Z (not signed)", "")
    assert payload["tsa"]["time_verified"] is payload["tsa"]["verified"] is True
    if command != "report":
        assert payload["tsa_receipts"][0]["gen_time"] in result.stdout
