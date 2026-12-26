"""--verify-closure on an export that states its claims but no closure claim.

The recipes used to come only from the stated claims, so a genuine closure was
refused as an unknown format because its export did not promise the check.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from test_verdict_honesty import CHECKS, MODES, World, accepted, refused, world  # noqa: F401

from keel_verifier import semantics

CHAIN = "governance_chain.local_continuity.v1"
BASE = ("export.integrity.v1", CHAIN)


def _pin(artifact_id: str) -> dict[str, str]:
    return {
        "id": artifact_id,
        "hash": semantics.RELEASED_ARTIFACT_HASHES[artifact_id],
        "path": semantics.RELEASED_ARTIFACT_PATHS[artifact_id],
    }


def _stated(*claims: str) -> dict[str, Any]:
    ids = dict.fromkeys(i for claim in claims for i in semantics.CLAIM_SEMANTICS[claim])
    return {
        "claim_set": {
            "version": "verifier-claims.v0",
            "registry": _pin(semantics.CLAIM_REGISTRY_ID),
            "claims": [{"name": claim, "required": True} for claim in claims],
        },
        "semantics_pins": {
            "version": "keel-semantics-pins.v0",
            "mode": "pinned",
            "artifacts": [_pin(i) for i in ids],
        },
    }


def _split(world: World, closure: dict[str, Any], *claims: str):  # noqa: F811
    document = world.audit(world.events(closure))
    return world.split(document, signed_metadata=True, **_stated(*claims))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("version", ["closure_v2", "closure_v3"])
def test_a_genuine_closure_is_accepted(world: World, mode: str, version: str) -> None:  # noqa: F811
    files = _split(world, world.closure(binding_version=version), *BASE)
    result = world.run("export", *files, *CHECKS, *MODES[mode])
    accepted(result)
    if mode == "json":
        verdicts = {c["name"]: c["verdict"] for c in json.loads(result[1])["claims"]}
        assert verdicts["closure.signature.v1"] == "supported"


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("forgery", ["signature", "field", "unknown_version"])
def test_a_forged_closure_is_refused(world: World, mode: str, forgery: str) -> None:  # noqa: F811
    closure = world.closure(binding_version="closure_v3")
    if forgery == "signature":
        closure["closure_signature_b64"] = base64.b64encode(b"x" * 64).decode()
    elif forgery == "field":
        closure["status_code"] = 500
    else:
        closure = world.closure(binding_version="closure_v99")
    result = world.run("export", *_split(world, closure, *BASE), *CHECKS, *MODES[mode])
    refused(result)
    expected = {
        "signature": "WALK_CLOSURE_SIGNATURE_INVALID",
        "field": "WALK_CLOSURE_SIGNATURE_INVALID",
        "unknown_version": "WALK_UNKNOWN_CLOSURE_FORMAT",
    }[forgery]
    if mode in ("json", "raw"):  # the readable views say what failed, not the code
        assert expected in result[1] + result[2]


def test_a_stated_closure_claim_keeps_its_own_recipes(world: World) -> None:  # noqa: F811
    """closure.dispatch_binding.v1 names only the v2 recipe, so v1 stays refused."""
    files = _split(
        world,
        world.closure(binding_version="closure_v1"),
        "export.integrity.v1",
        "closure.dispatch_binding.v1",
    )
    result = world.run("export", *files, "--verify-closure", "--json")
    refused(result)
    assert "WALK_UNKNOWN_CLOSURE_FORMAT" in result[1]
