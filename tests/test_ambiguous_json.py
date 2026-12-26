"""Evidence that repeats a JSON name is refused.

JSON readers disagree about which value counts, so such a file could verify
here and show other values in another tool.
"""

from __future__ import annotations

import base64
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from conftest import content_hash, keypair, write_json
from keel_verifier import strict_json, verifier

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PRODUCTION = FIXTURES / "production_bundles"
PERMIT = PRODUCTION / "ai-ptrm-a66f7f81.json"
NATIVE = FIXTURES / "native_action" / "candidate" / "review_run"
ROOT = Path(verifier.__file__).parent / "data" / "trust_root.json"


@pytest.mark.parametrize(
    "text", ['{"a":1,"a":2}', '[{"b":{"a":1,"\\u0061":1}}]', '{"a":[{"x":0,"y":0,"x":0}]}']
)
def test_repeated_names_are_refused_at_any_depth(text):
    with pytest.raises(strict_json.RepeatedNameError):
        strict_json.loads(text)


def test_ordinary_json_reads_the_same():
    text = '{"a":{"a":[1,{"a":null}]},"b":1.5}'
    assert strict_json.loads(text) == strict_json.loads(text.encode()) == json.loads(text)


@pytest.mark.parametrize("mode", [(), ("--json",), ("--raw",)])
@pytest.mark.parametrize("path", sorted(PRODUCTION.glob("*.json")), ids=lambda p: p.stem)
def test_production_bundle_verifies_and_its_ambiguous_copy_does_not(
    tmp_path, cli_main, path, mode
):
    assert cli_main("export", path, "--key-manifest", ROOT, *mode).returncode == 0
    text = json.dumps(json.loads(path.read_text("utf-8")), ensure_ascii=False)
    copy = tmp_path / "copy.json"
    fake = '"body": {"permit_id": "00000000-dead-4ead-beef-000000000000", "project_id": "other", '
    copy.write_text(text.replace('"body": {', fake, 1), encoding="utf-8")

    for command in (("export", copy), (copy,)):
        result = cli_main(*command, "--key-manifest", ROOT, *mode)
        assert result.returncode == 1, result.stdout
        assert "repeats the name" in result.stdout + result.stderr


@pytest.mark.parametrize("member", ["export.json", "manifest.json", "key_manifest.json"])
def test_native_pack_member_with_a_repeated_name_fails(tmp_path, cli_main, member):
    pack = tmp_path / "pack"
    shutil.copytree(NATIVE / "reviewed_permit", pack)
    text = (pack / member).read_text("utf-8")
    name = next(iter(json.loads(text)))
    (pack / member).write_text(text.replace("{", '{"%s": 1,' % name, 1), encoding="utf-8")
    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w") as target:
        for item in pack.iterdir():
            target.write(item, item.name)

    result = cli_main("native-action-pack", archive, "--trust-root", NATIVE / "instance-root.json")

    if member == "key_manifest.json":
        # The pack's own list is left out; the pinned root does not hold every key.
        assert "repeats the name" in result.stdout + result.stderr
    assert result.returncode == 1


def _signed(tmp_path, data: bytes, *, junk: str = ""):
    private, public, key_id = keypair()
    (tmp_path / "export.json").write_bytes(data)
    digest = content_hash(data)
    signature = base64.b64encode(private.sign(digest.encode())).decode()
    manifest = write_json(
        tmp_path / "manifest.json",
        {
            "content_hash": digest,
            "signature": "ed25519:" + signature[:10] + junk + signature[10:],
            "key_id": key_id,
            "signed_at": "2026-05-01T00:00:00Z",
        },
    )
    return ("export", tmp_path / "export.json", manifest, "--public-key", public)


@pytest.mark.parametrize("mode", [(), ("--json",), ("--raw",)])
@pytest.mark.parametrize(
    "data",
    [
        b'{"records":[],"records":[]}',
        b'{"event_id":"1"}\n{"event_id":"2","event_id":"3"}\n',
        b"[" * 200_000 + b"]" * 200_000,
    ],
    ids=["json", "jsonl", "nested"],
)
def test_signed_export_that_is_ambiguous_fails_without_a_traceback(
    tmp_path, cli_main, data, mode
):
    result = cli_main(*_signed(tmp_path, data), *mode)
    assert result.returncode == 1, result.stdout


def test_junk_in_a_signature_is_refused(tmp_path, cli_main):
    assert cli_main(*_signed(tmp_path, b'{"records":[]}')).returncode == 0
    for junk in ("!", "\n", " "):
        assert cli_main(*_signed(tmp_path, b'{"records":[]}', junk=junk)).returncode == 1


def test_checkpoint_with_a_repeated_name_fails(tmp_path, cli_main):
    sample = (Path(__file__).resolve().parents[1] / "sample" / "export.json").read_text("utf-8")
    path = tmp_path / "checkpoint.json"
    path.write_text(sample.replace("{", '{"computed_at": "2019-01-01T00:00:00Z",', 1), "utf-8")
    for command in (("checkpoint", path), (path,)):
        result = cli_main(*command, "--self-attested")
        assert result.returncode == 1
        assert "repeats the name" in result.stderr


@pytest.mark.parametrize(
    "value,reason",
    [('"\\ud800"', "no canonical JSON form"), ("NaN", "NaN is not a JSON number")],
    ids=["surrogate", "NaN"],
)
def test_bundle_without_a_canonical_form_fails_without_a_traceback(
    tmp_path, cli_main, value, reason
):
    text = json.dumps(json.loads(PERMIT.read_text("utf-8")))
    path = tmp_path / "bundle.json"
    path.write_text(text.replace('"body": {', '"body": {"x": %s, ' % value, 1), encoding="utf-8")
    result = cli_main("export", path, "--key-manifest", ROOT, "--json")
    assert result.returncode == 1
    assert reason in json.loads(result.stdout)["error"]
