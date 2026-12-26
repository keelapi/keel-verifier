"""One key signs exports, checkpoints and key lists as a bare hash string.

Nothing in the signed message says which document it is, so each reader must
refuse a genuine signature that was made for another kind of document.
"""

from __future__ import annotations

import base64
import json

import pytest
import rfc8785

from conftest import content_hash, keypair, write_json


class Signer:
    def __init__(self, tmp_path):
        self.root = tmp_path
        self.private, self.public, self.key_id = keypair()
        entry = {
            "key_id": self.key_id,
            "public_key": self.public,
            "status": "active",
            "valid_from": "2026-01-01T00:00:00Z",
        }
        self.keys = write_json(
            tmp_path / "keys.json",
            {
                "keys": [
                    {**entry, "purpose": "export_signing"},
                    {**entry, "purpose": "integrity_checkpoint"},
                ]
            },
        )

    def sign(self, data: bytes) -> dict:
        digest = content_hash(data)
        return {
            "signature": "ed25519:"
            + base64.b64encode(self.private.sign(digest.encode())).decode(),
            "public_key": self.public,
            "key_id": self.key_id,
        }

    def export(self, cli_main, data: bytes, *mode):
        (self.root / "export.json").write_bytes(data)
        manifest = write_json(
            self.root / "manifest.json",
            {
                "content_hash": content_hash(data),
                "signed_at": "2026-05-01T00:00:00Z",
                **self.sign(data),
            },
        )
        return cli_main(
            "export", self.root / "export.json", manifest, "--trust-root", self.keys, *mode
        )

    def checkpoint(self, cli_main, heads: dict, preimage: bytes):
        path = write_json(
            self.root / "checkpoint.json",
            {
                "checkpoint_id": "c1",
                "computed_at": "2026-05-01T00:00:00Z",
                "chain_heads": heads,
                "composite_hash": content_hash(preimage),
                **self.sign(preimage),
            },
        )
        return cli_main("checkpoint", path, "--trust-root", self.keys)


HEADS = {
    "admin:global": {"sequence_number": 7, "last_record_hash": "a" * 64},
    "project:p1": {"sequence_number": 9, "last_record_hash": "b" * 64},
}
HEADS_PREIMAGE = f"admin:global:7:{'a' * 64}\nproject:p1:9:{'b' * 64}".encode()

OTHER_TYPES = {
    "public key list": rfc8785.dumps(
        {
            "manifest_version": "keel.public_key_manifest.v1",
            "canonicalization_profile": "keel.canonical_json.payload.v1",
            "keys": [],
        }
    ),
    "integrity checkpoint": HEADS_PREIMAGE,
    "export envelope": b'{"manifest":{},"version":"keel.compliance_export.envelope.v1"}',
    "an export envelope": (
        b'{"manifest":{},"version":"keel.export_manifest.envelope.v2"}'
    ),
    "single-file": b'{"permit_id":"x","profile":"keel.permit_exact/v4"}',
}


@pytest.mark.parametrize("mode", [(), ("--json",), ("--raw",)])
@pytest.mark.parametrize("kind", OTHER_TYPES)
def test_signature_over_another_document_is_not_an_export(tmp_path, cli_main, kind, mode):
    result = Signer(tmp_path).export(cli_main, OTHER_TYPES[kind], *mode)

    assert result.returncode == 1, result.stdout
    if mode == ("--json",):
        assert kind in json.loads(result.stdout)["error"]


@pytest.mark.parametrize(
    "data",
    [
        b'{"records":[]}\n',
        b"id,decision\n1,allow\n",
        b'{"event_id":"1"}\n{"event_id":"2"}\n',
    ],
    ids=["json", "csv", "jsonl"],
)
def test_real_export_formats_are_accepted(tmp_path, cli_main, data):
    result = Signer(tmp_path).export(cli_main, data, "--json")
    assert result.returncode == 0, result.stdout


def test_real_checkpoint_is_accepted(tmp_path, cli_main):
    result = Signer(tmp_path).checkpoint(cli_main, HEADS, HEADS_PREIMAGE)
    assert result.returncode == 0, result.stderr


def test_export_signature_is_not_a_checkpoint(tmp_path, cli_main):
    export = b'{"record_count":45,"records":[]}'
    left, right = export.split(b":45")
    heads = {left.decode(): {"sequence_number": 45, "last_record_hash": right.decode()}}
    preimage = f"{left.decode()}:45:{right.decode()}".encode()
    export_like = Signer(tmp_path).checkpoint(cli_main, heads, preimage)
    assert export_like.returncode == 1
    assert "can be read as other chain heads" in export_like.stderr


def test_two_heads_cannot_be_folded_into_one_scope_name(tmp_path, cli_main):
    folded = {
        f"admin:global:7:{'a' * 64}\nproject:p1": HEADS["project:p1"],
    }
    result = Signer(tmp_path).checkpoint(cli_main, folded, HEADS_PREIMAGE)
    assert result.returncode == 1
    assert "can be read as other chain heads" in result.stderr
