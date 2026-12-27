"""``verifier.py`` still behaves as one module, although its code lives in ``checks/``."""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib
import json
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
from test_tsa_trust import _checkpoint_with_receipt, _openssl_tsa_receipt, _sample_checkpoint

from keel_verifier import checks, cli, verifier
from keel_verifier.checks import artifact_ref

MODULES = {name: importlib.import_module(f"keel_verifier.checks.{name}") for name in checks.LOAD_ORDER}


def _tampered(receipt: dict) -> dict:
    """The same receipt with one bit of the timestamp service's signature changed."""
    token = bytearray(base64.b64decode(receipt["receipt_b64"]))
    token[-1] ^= 1
    return {
        **receipt,
        "receipt_b64": base64.b64encode(token).decode("ascii"),
        "receipt_hash": f"sha256:{hashlib.sha256(token).hexdigest()}",
    }


@pytest.mark.parametrize(("tamper", "exit_code"), [(False, 0), (True, 1)])
def test_a_timestamp_check_supplied_by_a_program_still_decides(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tamper: bool,
    exit_code: int,
) -> None:
    """keel-api's ``scripts/keel_verify.py`` does this where OpenSSL 3 is missing.

    If its check is skipped, a tampered timestamp exits 0.
    """
    composite_hash = _sample_checkpoint()["composite_hash"].removeprefix("sha256:")
    receipt, ca_bundle, _wrong_ca = _openssl_tsa_receipt(tmp_path, bytes.fromhex(composite_hash))
    checkpoint = _checkpoint_with_receipt(tmp_path, _tampered(receipt) if tamper else receipt)

    working_openssl = verifier._openssl_tsa_runtime_status()
    unsupported = tmp_path / "libressl"
    unsupported.write_text("#!/bin/sh\necho 'LibreSSL 3.3.6'\n", encoding="utf-8")
    unsupported.chmod(0o755)
    monkeypatch.setenv("KEEL_OPENSSL_BIN", str(unsupported))

    original = verifier._verify_tsa_receipt_authenticity_openssl
    calls = []

    def supplied_check(*args, **kwargs):
        calls.append(args)
        return original(*args, **{**kwargs, "openssl_runtime": working_openssl})

    monkeypatch.setattr(verifier, "_verify_tsa_receipt_authenticity_openssl", supplied_check)
    result = cli.main(
        [
            "checkpoint",
            "--json",
            str(checkpoint),
            "--self-attested",
            "--tsa-ca-bundle",
            str(ca_bundle),
        ]
    )

    assert calls
    assert result == exit_code
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is not tamper
    assert report["tsa_trust"]["receipts"][0]["cms_signature_valid"] is not tamper


def test_setting_a_name_reaches_every_file_that_holds_it() -> None:
    names = {
        node.name
        for name in checks.LOAD_ORDER
        for node in ast.parse(Path(MODULES[name].__file__).read_text(encoding="utf-8")).body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef))
    }
    for name in sorted(names):
        holders = [module for module in MODULES.values() if name in vars(module)]
        replacement = object()
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(verifier, name, replacement)
            for holder in [verifier, *holders]:
                assert getattr(holder, name) is replacement, f"{holder.__name__}.{name}"
        for holder in [verifier, *holders]:
            assert getattr(holder, name) is not replacement, f"{holder.__name__}.{name}"


def test_flags_are_read_live(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    flag = "_LEGACY_SPLIT_EXPORT_WARNING_EMITTED"
    monkeypatch.setattr(verifier, flag, False)
    verifier._warn_legacy_split_export()
    assert capsys.readouterr().err
    assert getattr(verifier, flag) is True

    verifier._warn_legacy_split_export()
    assert not capsys.readouterr().err

    setattr(verifier, flag, False)
    assert getattr(artifact_ref, flag) is False
    verifier._warn_legacy_split_export()
    assert capsys.readouterr().err


@pytest.mark.parametrize("flag", sorted(verifier._LIVE_FLAGS))
def test_a_replaced_flag_is_put_back(flag: str) -> None:
    before = getattr(verifier, flag)
    replacement = object()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(verifier, flag, replacement)
        assert getattr(MODULES[verifier._LIVE_FLAGS[flag]], flag) is replacement
    assert getattr(verifier, flag) is before
    with mock.patch.object(verifier, flag, replacement):
        assert getattr(MODULES[verifier._LIVE_FLAGS[flag]], flag) is replacement
    assert getattr(verifier, flag) is before


def test_every_flag_is_read_live() -> None:
    """A flag set with ``global`` must be listed, or ``verifier`` would hold an old copy."""
    flags = {
        name: owner
        for owner, module in MODULES.items()
        for node in ast.walk(ast.parse(Path(module.__file__).read_text(encoding="utf-8")))
        if isinstance(node, ast.Global)
        for name in node.names
    }
    assert verifier._LIVE_FLAGS == flags
    assert not flags.keys() & vars(verifier).keys()


def test_an_unknown_name_is_still_an_error() -> None:
    with pytest.raises(AttributeError, match="no attribute 'no_such_name'"):
        verifier.no_such_name  # noqa: B018


def test_deleting_a_name_removes_it_from_the_code_that_uses_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(verifier, "_canonical_json")
    with pytest.raises(NameError):
        verifier._canonical_json_bytes({"a": 1})
    monkeypatch.undo()
    assert verifier._canonical_json_bytes({"a": 1}) == b'{"a":1}'


def test_a_name_no_file_holds_yet_reaches_the_code(monkeypatch: pytest.MonkeyPatch) -> None:
    """Such as a built-in function."""
    monkeypatch.setattr(verifier, "isinstance", lambda *_args: False, raising=False)
    assert all(vars(module)["isinstance"](1, int) is False for module in MODULES.values())
    monkeypatch.undo()
    assert not any("isinstance" in vars(module) for module in [verifier, *MODULES.values()])


def test_a_replaced_import_can_be_put_back() -> None:
    original = verifier.sys
    verifier.sys = SimpleNamespace(stderr=None)
    verifier.sys = original
    assert verifier.sys is sys
    assert MODULES["artifact_ref"].sys is sys


def test_two_threads_replacing_a_name_leave_every_file_agreeing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(verifier, "_verify_ed25519", verifier._verify_ed25519)
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        for _ in range(500):
            start = threading.Barrier(2)

            def replace(value: object, start: threading.Barrier = start) -> None:
                start.wait()
                verifier._verify_ed25519 = value

            threads = [threading.Thread(target=replace, args=(object(),)) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            assert {id(vars(module)["_verify_ed25519"]) for module in MODULES.values()} == {
                id(verifier._verify_ed25519)
            }
    finally:
        sys.setswitchinterval(interval)


def test_reloading_removes_a_replacement(tmp_path: Path) -> None:
    """Run in its own process, because a reload makes new classes."""
    checkpoint = _sample_checkpoint()
    key = checkpoint["public_key"]
    checkpoint["signature"] = "ed25519:" + base64.b64encode(bytes(64)).decode("ascii")
    path = tmp_path / "bad-signature.json"
    path.write_text(json.dumps(checkpoint), encoding="utf-8")
    code = """
import importlib, sys
from keel_verifier import verifier as v
def accepted():
    return v.verify_checkpoint(sys.argv[1], expected_public_key=sys.argv[2], check_tsa=False).ok
flag = "_LEGACY_SPLIT_EXPORT_WARNING_EMITTED"
seen = [accepted()]
v._verify_ed25519 = lambda *_args, **_kwargs: True
setattr(v, flag, True)
seen.append(accepted())
importlib.reload(v)
seen += [accepted(), getattr(v, flag)]
print(seen)
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(path), key], capture_output=True, text=True, check=False
    )
    assert result.stdout.strip() == "[False, True, False, False]", result.stderr
