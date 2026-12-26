from __future__ import annotations

import hashlib
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlsplit

import pytest
from conftest import write_json

from keel_verifier import monitor
from keel_verifier.cli import main
from keel_verifier.monitor import (
    merkle_root_from_leaf_hashes,
    verify_consistency_surface,
)


def _leaf(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _witness() -> dict:
    return {
        "witness_type": "rekor",
        "status": "included",
        "artifact_hash": "sha256:" + "a" * 64,
        "rekor_uuid": "rekor_uuid",
        "log_index": 7,
    }


def _surface(*, with_rekor: bool = True) -> dict:
    leaves = [_leaf("one"), _leaf("two")]
    from_root = merkle_root_from_leaf_hashes(leaves[:1])
    to_root = merkle_root_from_leaf_hashes(leaves)
    entries = [
        {
            "checkpoint_id": "ckpt_1",
            "leaf_hash": leaves[0],
            "transparency": _witness() if with_rekor else None,
        },
        {
            "checkpoint_id": "ckpt_2",
            "leaf_hash": leaves[1],
            "transparency": _witness() if with_rekor else None,
        },
    ]
    return {
        "surface_version": "keel.checkpoint_consistency_surface.v1",
        "tree_head": {
            "version": "keel.checkpoint_log.v1",
            "tree_size": 2,
            "root_hash": to_root,
        },
        "requested_tree_head": {
            "version": "keel.checkpoint_log.v1",
            "tree_size": 2,
            "root_hash": to_root,
        },
        "proof": {
            "proof_type": "keel.checkpoint_log.full_prefix_merkle.v1",
            "from_size": 1,
            "to_size": 2,
            "from_root_hash": from_root,
            "to_root_hash": to_root,
            "leaf_hashes": leaves,
        },
        "entries": entries,
    }


def test_consistency_surface_verifies_full_prefix_merkle_proof() -> None:
    result = verify_consistency_surface(_surface(), require_rekor=True)

    assert result["ok"] is True
    assert result["errors"] == []


def test_consistency_surface_rejects_forked_root() -> None:
    surface = _surface()
    surface["proof"]["to_root_hash"] = "sha256:" + "0" * 64

    result = verify_consistency_surface(surface)

    assert result["ok"] is False
    assert "to_root_hash mismatch" in result["errors"]


def test_consistency_surface_requires_rekor_when_requested() -> None:
    result = verify_consistency_surface(_surface(with_rekor=False), require_rekor=True)

    assert result["ok"] is False
    assert any("missing Rekor witness" in error for error in result["errors"])


def test_customer_pin_rejects_downgraded_or_forked_view() -> None:
    surface = _surface()
    pin = {
        "schema": "keel.customer_checkpoint_pin.v1",
        "checkpoint_log_tree_size": 1,
        "checkpoint_log_root_hash": "sha256:" + "f" * 64,
    }

    result = verify_consistency_surface(surface, customer_pin=pin)

    assert result["ok"] is False
    assert "customer-pinned checkpoint root mismatch" in result["errors"]


def test_monitor_cli_fetches_surface_and_writes_customer_pin_state(
    tmp_path,
    run_cli,
) -> None:
    surface_path = write_json(tmp_path / "surface.json", _surface())
    state_path = tmp_path / "state.json"

    result = run_cli(
        "monitor",
        "--consistency-url",
        surface_path.as_uri(),
        "--state-file",
        str(state_path),
        "--cycles",
        "1",
        "--interval",
        "0",
        "--require-rekor",
        "--json",
    )

    assert result.returncode == 0, result.stderr
    assert state_path.exists()
    assert "checkpoint_log_root_hash" in state_path.read_text(encoding="utf-8")


class _Log:
    """A checkpoint log served in pages of ``page`` leaves, as the public endpoint does."""

    def __init__(self, count: int, *, page: int = 100, limit: int = 10_000) -> None:
        self.leaves = [_leaf(str(index)) for index in range(count)]
        self.page, self.limit = page, limit
        self.requests: list[dict[str, str]] = []

    def __call__(self, url: str, *, timeout: float = 10.0) -> dict:
        query = dict(parse_qsl(urlsplit(url).query))
        self.requests.append(query)
        size = int(query.get("to_size", len(self.leaves)))
        start = int(query.get("page_start", 0))
        width = min(int(query.get("page_size", self.page)), 250)
        root = merkle_root_from_leaf_hashes(self.leaves[:size])
        end = min(start + width, size)
        return {
            "tree_head": {
                "tree_size": len(self.leaves),
                "root_hash": merkle_root_from_leaf_hashes(self.leaves),
            },
            "proof": {
                "proof_type": "keel.checkpoint_log.full_prefix_merkle.v1",
                "from_size": 0,
                "to_size": size,
                "from_root_hash": merkle_root_from_leaf_hashes([]),
                "to_root_hash": root,
                "leaf_hashes": self.leaves[start:end],
            },
            "entries": [{"leaf_hash": leaf} for leaf in self.leaves[start:end]],
            "page": {"complete": end == size, "next_start": None if end == size else end},
        }


def _monitor(monkeypatch, capsys, tmp_path, log, *extra: str) -> tuple[int, str, str]:
    monkeypatch.setattr(monitor, "fetch_json", log)
    code = main(["monitor", "--state-file", str(tmp_path / "state.json"), *extra])
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.mark.parametrize("count", [1, 100, 101, 620])
def test_monitor_reads_a_long_log_to_its_end(monkeypatch, capsys, tmp_path, count) -> None:
    log = _Log(count)
    code, out, err = _monitor(monkeypatch, capsys, tmp_path, log)
    assert (code, out.strip()) == (0, "checkpoint monitor ok"), err
    assert {query.get("to_size") for query in log.requests[1:]} <= {str(count)}
    # The next run is held to this one.
    log.leaves[0] = _leaf("rewritten")
    code, _, err = _monitor(monkeypatch, capsys, tmp_path, log)
    assert code == 1
    assert "ALERT" in err


def test_monitor_does_not_call_an_empty_log_ok(monkeypatch, capsys, tmp_path) -> None:
    code, out, err = _monitor(monkeypatch, capsys, tmp_path, _Log(0))
    assert code == 1
    assert "ok" not in out
    assert "nothing was checked" in err
    assert not (tmp_path / "state.json").exists()


@pytest.mark.parametrize(
    "failure",
    [TimeoutError("timed out"), HTTPError("u", 422, "too long", None, None), ValueError("no")],
    ids=["timeout", "refused", "not-json"],
)
def test_monitor_that_cannot_read_the_log_does_not_call_it_tampering(
    monkeypatch, capsys, tmp_path, failure
) -> None:
    def fail(url: str, *, timeout: float = 10.0) -> dict:
        raise failure

    code, out, err = _monitor(monkeypatch, capsys, tmp_path, fail)
    assert code == 2
    assert "NOT CHECKED" in err and "ALERT" not in err and "ok" not in out


def test_monitor_refuses_pages_from_two_trees(monkeypatch, capsys, tmp_path) -> None:
    log = _Log(300)

    def mixed(url: str, *, timeout: float = 10.0) -> dict:
        part = log(url, timeout=timeout)
        if len(log.requests) > 1:
            part["proof"]["to_root_hash"] = _leaf("another tree")
        return part

    code, _, err = _monitor(monkeypatch, capsys, tmp_path, mixed)
    assert code == 2
    assert "different trees" in err


def test_monitor_does_not_save_a_tree_head_it_did_not_check(monkeypatch, capsys, tmp_path) -> None:
    log = _Log(5)

    def forked(url: str, *, timeout: float = 10.0) -> dict:
        surface = log(url, timeout=timeout)
        surface["tree_head"]["root_hash"] = _leaf("another tree")
        return surface

    code, _, err = _monitor(monkeypatch, capsys, tmp_path, forked)
    assert code == 1
    assert "tree_head root_hash mismatch" in err
    assert not (tmp_path / "state.json").exists()
