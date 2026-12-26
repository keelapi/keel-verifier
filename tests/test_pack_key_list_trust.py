"""A key list carried inside evidence is trusted only when it authenticates.

Whoever builds a pack also chooses its ``key_manifest.json``. These tests hold
every command that reads one to the same rule: the list counts when its own
signature verifies under the bundled root or ``--trust-root``, and an unsigned
list counts only when the caller vouches for it with ``--trust-root``, which the
output then says.
"""

from __future__ import annotations

import base64
import json
import shutil
import zipfile
from pathlib import Path

import pytest
import rfc8785

from conftest import content_hash, keypair, reseal, write_json, write_signed_export

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REVIEW_RUN = FIXTURES / "native_action" / "candidate" / "review_run"
SLOTS = FIXTURES / "permit_v2_signature_envelope"
BUNDLED_ROOT = Path(__file__).resolve().parents[1] / "keel_verifier" / "data" / "trust_root.json"
NOTE = "trust root you supplied"
CLAIMS = {
    "permit.operator_approval.v1": "operator_approval_positive_01",
    "operator_approval": "operator_approval_positive_01",
    "operator_approved": "operator_approval_positive_01",
    "permit.counter_signature.v1": "counter_signature_positive_01",
    "counter_signature": "counter_signature_positive_01",
    "counter_signed": "counter_signature_positive_01",
    "permit.audit_attestation.v1": "audit_attestation_positive_01",
    "audit_attestation": "audit_attestation_positive_01",
    "audit_attested": "audit_attestation_positive_01",
}


def _sign_list(keys, private, key_id):
    body = {
        "manifest_version": "keel.public_key_manifest.v1",
        "canonicalization_profile": "keel.canonical_json.payload.v1",
        "keys": keys,
    }
    digest = content_hash(rfc8785.dumps(body))
    return {
        **body,
        "manifest_signature": {
            "signature_type": "ed25519.content_hash.v1",
            "purpose": "export_signing",
            "key_id": key_id,
            "content_hash": digest,
            "signature": "ed25519:"
            + base64.b64encode(private.sign(digest.encode())).decode("ascii"),
        },
    }


def _export_key(public, key_id):
    return {
        "key_id": key_id,
        "algorithm": "ed25519",
        "public_key": public,
        "purpose": "export_signing",
        "status": "active",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_to": None,
    }


@pytest.fixture
def foreign_pack(tmp_path):
    """A native action pack re-signed with a fresh key its own list names."""

    pack = tmp_path / "pack"
    pack.mkdir()
    source = REVIEW_RUN / "reviewed_permit"
    private, public, key_id = keypair()
    write_signed_export(
        pack,
        json.loads((source / "export.json").read_text("utf-8")),
        export_private_key=private,
        export_public_key=public,
        export_key_id=key_id,
    )
    manifest = json.loads((pack / "manifest.json").read_text("utf-8"))
    reseal(pack / "manifest.json", {**manifest, "export_type": "native_action"})
    binding = [
        key
        for key in json.loads((source / "key_manifest.json").read_text("utf-8"))["keys"]
        if key["purpose"] == "permit_binding_signing"
    ]
    keys = [_export_key(public, key_id), *binding]
    write_json(pack / "key_manifest.json", {"keys": keys})
    return pack, private, public, key_id, keys


def _zip(pack):
    path = pack.parent / "pack.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for member in ("export.json", "manifest.json", "key_manifest.json"):
            archive.write(pack / member, member)
    return path


@pytest.mark.parametrize("form", ["directory", "zip", "bare", "bundled-root", "self-signed"])
def test_native_pack_cannot_name_its_own_signer(foreign_pack, cli_main, form):
    pack, private, _public, key_id, keys = foreign_pack
    args = ["native-action-pack", str(pack)]
    if form == "zip":
        args[1] = str(_zip(pack))
    elif form == "bare":
        args = [str(_zip(pack))]
    elif form == "bundled-root":
        args += ["--trust-root", str(BUNDLED_ROOT)]
    elif form == "self-signed":
        write_json(pack / "key_manifest.json", _sign_list(keys, private, key_id))

    human = cli_main(*args)
    report = cli_main(*args, "--json")

    assert human.returncode == 1, human.stdout
    assert human.stdout == "" and "FAILED\n" in human.stderr
    assert "key_manifest.json was not used" in human.stderr
    assert report.returncode == 1
    payload = json.loads(report.stdout)
    assert payload["ok"] is False
    assert any("key_manifest.json was not used" in line for line in payload["diagnostics"])


def test_native_pack_list_signed_under_the_pinned_root_is_used(foreign_pack, tmp_path, cli_main):
    pack, private, public, key_id, keys = foreign_pack
    write_json(pack / "key_manifest.json", _sign_list(keys, private, key_id))
    root = write_json(tmp_path / "root.json", {"keys": [_export_key(public, key_id)]})

    result = cli_main("native-action-pack", str(pack), "--trust-root", str(root))

    assert result.returncode == 0, result.stderr
    assert NOTE in result.stdout


def test_trust_root_supplies_the_keys_when_the_pack_list_is_unsigned(
    foreign_pack, tmp_path, cli_main
):
    pack, _private, _public, _key_id, keys = foreign_pack
    root = write_json(tmp_path / "root.json", {"note": "obtained separately", "keys": keys})

    result = cli_main("native-action-pack", str(pack), "--trust-root", str(root))

    assert result.returncode == 0, result.stderr
    assert "key_manifest.json was not used: it is not signed" in result.stdout


@pytest.mark.parametrize("claim", CLAIMS)
def test_claim_command_cannot_take_signers_from_the_pack(claim, cli_main):
    pack = SLOTS / CLAIMS[claim]

    for extra in ((), ("--trust-root", str(BUNDLED_ROOT))):
        result = cli_main("claim", claim, str(pack), *extra)
        payload = json.loads(result.stdout)
        assert result.returncode == 1, result.stdout
        assert payload["ok"] is False
        assert payload["reason_code"].endswith("KEY_NOT_TRUSTED")
        assert "not signed" in payload["key_list_ignored"]


def test_claim_command_accepts_a_list_the_caller_vouches_for_and_says_so(tmp_path, cli_main):
    pack = SLOTS / "operator_approval_positive_01"
    mine = tmp_path / "my-keys.json"
    keys = json.loads((pack / "key_manifest.json").read_text("utf-8"))
    write_json(mine, {"note": "obtained separately", **keys})

    result = cli_main("claim", "permit.operator_approval.v1", str(pack), "--trust-root", str(mine))

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["key_list"] == str(mine)

    unsigned = cli_main(
        "claim", "permit.operator_approval.v1", str(pack), "--key-manifest", str(mine)
    )
    assert unsigned.returncode == 1


@pytest.mark.parametrize("mode", [(), ("--raw",), ("--json",)])
def test_export_output_names_an_unsigned_list(foreign_pack, tmp_path, cli_main, mode):
    pack, *_rest, keys = foreign_pack
    mine = write_json(tmp_path / "my-keys.json", {"note": "obtained separately", "keys": keys})

    result = cli_main(
        "export",
        str(pack / "export.json"),
        str(pack / "manifest.json"),
        "--trust-root",
        str(mine),
        *mode,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert NOTE in result.stdout.lower()


def test_genuine_candidate_pack_still_verifies_without_a_note_about_its_list(tmp_path, cli_main):
    pack = tmp_path / "pack"
    shutil.copytree(REVIEW_RUN / "reviewed_permit", pack)

    result = cli_main(
        "native-action-pack", str(pack), "--trust-root", str(REVIEW_RUN / "instance-root.json")
    )

    assert result.returncode == 0, result.stderr
    assert "was not used" not in result.stdout


@pytest.mark.parametrize("copied", [False, True])
@pytest.mark.parametrize("flag", ["--key-manifest", "--trust-root"])
def test_naming_the_packs_own_list_does_not_make_it_independent(
    foreign_pack, tmp_path, cli_main, flag, copied
):
    pack, *_rest = foreign_pack
    own = pack / "key_manifest.json"
    if copied:
        own = Path(shutil.copy(own, tmp_path / "trusted.json"))
    commands = [
        ("export", str(pack / "export.json"), str(pack / "manifest.json")),
        ("native-action-pack", str(pack)),
        (str(_zip(pack)),),
    ]
    for command in commands:
        refused = cli_main(*command, flag, str(own))
        assert refused.returncode == 1, refused.stdout
        reason = "is not signed" if flag == "--key-manifest" else "cannot vouch for itself: it is not signed"
        assert reason in refused.stdout + refused.stderr
        as_json = cli_main(*command, flag, str(own), "--json")
        assert as_json.returncode == 1
        assert json.loads(as_json.stdout)["ok"] is False

    debugging = cli_main(*commands[1], "--unauthenticated-key-list", str(own))
    assert debugging.returncode == 2, debugging.stderr
    assert "VERIFIED" not in debugging.stdout


def test_a_self_signed_list_cannot_be_its_own_root(foreign_pack, cli_main):
    pack, private, _public, key_id, keys = foreign_pack
    own = write_json(pack / "key_manifest.json", _sign_list(keys, private, key_id))

    result = cli_main("native-action-pack", str(pack), "--trust-root", str(own))

    assert result.returncode == 1
    assert "cannot vouch for itself" in result.stderr


def test_readme_command_accepts_the_packs_signed_list(cli_main):
    pack = REVIEW_RUN / "reviewed_permit"
    result = cli_main(
        "export",
        str(pack / "export.json"),
        str(pack / "manifest.json"),
        "--key-manifest",
        str(pack / "key_manifest.json"),
        "--trust-root",
        str(REVIEW_RUN / "instance-root.json"),
    )
    assert result.returncode == 0, result.stdout + result.stderr
