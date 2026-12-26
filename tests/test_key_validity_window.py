"""A key verifies only what was signed while it was valid.

Covers keys an artifact names by ``key_id``. A retired key must keep verifying
genuine evidence from its own time, and must not verify later evidence.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from conftest import content_hash, keypair, write_json
from keel_verifier import verifier

RETIRED = {
    "status": "retired",
    "valid_from": "2026-01-01T00:00:00Z",
    "valid_to": "2026-06-01T00:00:00Z",
}
ACTIVE = {"status": "active", "valid_from": "2026-01-01T00:00:00Z", "valid_to": None}
FUTURE = {"status": "active", "valid_from": "2030-01-01T00:00:00Z", "valid_to": None}
REVOKED = {**RETIRED, "status": "revoked", "revoked_at": "2026-06-01T00:00:00Z"}


@pytest.fixture
def artifact(tmp_path, cli_main):
    private, public, key_id = keypair()

    def signed(data: bytes, time_field: str, time: str | None) -> dict:
        digest = content_hash(data)
        return {
            "signature": "ed25519:"
            + base64.b64encode(private.sign(digest.encode())).decode(),
            "public_key": public,
            "key_id": key_id,
            **({time_field: time} if time else {}),
        }

    def run(kind: str, windows: list[dict], time: str | None):
        keys = write_json(
            tmp_path / "keys.json",
            {
                "keys": [
                    {"key_id": key_id, "public_key": public, "purpose": purpose, **window}
                    for purpose in ("export_signing", "integrity_checkpoint")
                    for window in windows
                ]
            },
        )
        if kind == "export":
            data = b'{"records":[]}'
            (tmp_path / "export.json").write_bytes(data)
            manifest = write_json(
                tmp_path / "manifest.json",
                {"content_hash": content_hash(data), **signed(data, "signed_at", time)},
            )
            return cli_main(
                "export", tmp_path / "export.json", manifest, "--trust-root", keys, "--json"
            )
        heads = {"admin:global": {"sequence_number": 1, "last_record_hash": "a" * 64}}
        preimage = f"admin:global:1:{'a' * 64}".encode()
        path = write_json(
            tmp_path / "checkpoint.json",
            {
                "checkpoint_id": "c1",
                "chain_heads": heads,
                "composite_hash": content_hash(preimage),
                **signed(preimage, "computed_at", time),
            },
        )
        return cli_main("checkpoint", path, "--trust-root", keys, "--json")

    return run


@pytest.mark.parametrize("kind", ["export", "checkpoint"])
@pytest.mark.parametrize(
    "windows,time,expected",
    [
        ([RETIRED], "2026-05-31T23:59:59Z", 0),
        ([RETIRED], "2026-06-01T00:00:00Z", 0),
        ([RETIRED], "2026-06-01T00:00:01Z", 1),
        ([RETIRED], None, 1),
        ([ACTIVE], "2026-12-01T00:00:00Z", 0),
        ([ACTIVE], None, 0),
        ([FUTURE], "2026-05-01T00:00:00Z", 1),
        ([RETIRED, {**ACTIVE, "valid_from": "2026-07-01T00:00:00Z"}], "2026-08-01T00:00:00Z", 0),
        ([ACTIVE, REVOKED], "2026-05-01T00:00:00Z", 1),
        ([REVOKED, ACTIVE], "2026-05-01T00:00:00Z", 1),
    ],
    ids=[
        "retired-old-evidence",
        "retired-last-instant",
        "retired-later-evidence",
        "retired-no-time",
        "active",
        "active-no-time",
        "not-yet-valid",
        "second-window",
        "revoked-duplicate-last",
        "revoked-duplicate-first",
    ],
)
def test_key_window(artifact, kind, windows, time, expected):
    result = artifact(kind, windows, time)
    assert result.returncode == expected, result.stdout + result.stderr


def test_production_evidence_from_before_the_recorded_start_is_covered():
    root = json.loads(
        (Path(verifier.__file__).parent / "data" / "trust_root.json").read_text("utf-8")
    )
    entry = next(k for k in root["keys"] if k["purpose"] == "export_signing")

    def covered(time: str) -> bool:
        return bool(
            verifier._filter_by_active_window([entry], verifier._parse_iso_or_none(time))
        )

    assert covered("2026-04-13T21:00:00Z")
    assert not covered("2026-04-12T00:00:00Z")
