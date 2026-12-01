#!/usr/bin/env python3
"""CI guard for release-pinned TSA CRL snapshot freshness and history.

The bundle keeps every CRL snapshot it has shipped, grouped into one series per
CRL-publishing issuer. Freshness is judged on each series' NEWEST snapshot;
older snapshots are expected to be expired and stay to validate receipts minted
in their windows. ``--baseline`` proves a refresh only appended: every CRL
snapshot in the baseline bundle must still be present with the same hash.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUNDLE = REPO_ROOT / "keel_verifier" / "data" / "tsa_trust" / "tsa_trust_bundle_v1.json"


def _parse_z(value: Any, *, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty RFC3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid RFC3339 timestamp: {value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _to_z(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _crl_series(files: list[Any]) -> dict[str, list[dict[str, Any]]]:
    series: dict[str, list[dict[str, Any]]] = {}
    seen_paths: set[str] = set()
    seen_hashes: set[str] = set()
    for entry in files:
        if not isinstance(entry, dict) or entry.get("kind") != "crl":
            continue
        path = entry.get("path")
        name = entry.get("series")
        if not isinstance(name, str) or not name:
            raise ValueError(f"CRL snapshot {path} does not declare its series")
        if path in seen_paths or entry.get("sha256") in seen_hashes:
            raise ValueError(f"CRL snapshot {path} is bundled twice")
        seen_paths.add(path)
        seen_hashes.add(entry.get("sha256"))
        last_update = _parse_z(entry.get("last_update"), field=f"{path}.last_update")
        next_update = _parse_z(entry.get("next_update"), field=f"{path}.next_update")
        if next_update <= last_update:
            raise ValueError(f"CRL snapshot {path} has next_update before last_update")
        series.setdefault(name, []).append(entry)
    if not series:
        raise ValueError("TSA trust bundle does not declare any CRL snapshots")
    return series


def _newest(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return max(entries, key=lambda entry: _parse_z(entry["last_update"], field="last_update"))


def check_append_only(current: dict[str, Any], baseline: dict[str, Any]) -> None:
    """Fail when any CRL snapshot in ``baseline`` is missing or rewritten."""
    present = {
        entry.get("path"): entry.get("sha256")
        for entry in current.get("files") or []
        if isinstance(entry, dict) and entry.get("kind") == "crl"
    }
    present_hashes = set(present.values())
    dropped = []
    for entry in baseline.get("files") or []:
        if not isinstance(entry, dict) or entry.get("kind") != "crl":
            continue
        # Baselines from before the history layout keep a single file per
        # issuer at a legacy path; their bytes must survive under any path.
        if present.get(entry.get("path")) == entry.get("sha256"):
            continue
        if entry.get("path") not in present and entry.get("sha256") in present_hashes:
            continue
        dropped.append(str(entry.get("path")))
    if dropped:
        raise ValueError(
            "CRL snapshot history is append-only; missing or rewritten: " + ", ".join(dropped)
        )


def check_bundle(
    path: Path,
    *,
    min_valid_days: int,
    now: datetime | None = None,
    baseline: Path | None = None,
) -> None:
    body = json.loads(path.read_text(encoding="utf-8"))
    files = body.get("files")
    if not isinstance(files, list):
        raise ValueError("TSA trust bundle files must be a list")

    series = _crl_series(files)
    newest_next_updates = {
        name: _parse_z(_newest(entries)["next_update"], field=f"{name}.next_update")
        for name, entries in series.items()
    }
    earliest = min(newest_next_updates.values())
    validation = body.get("validation")
    if not isinstance(validation, dict):
        raise ValueError("TSA trust bundle validation block is missing")
    declared_refresh = _parse_z(
        validation.get("crl_refresh_required_before"),
        field="validation.crl_refresh_required_before",
    )
    if declared_refresh != earliest:
        raise ValueError(
            "validation.crl_refresh_required_before must equal the earliest next_update "
            "of each series' newest CRL snapshot: "
            f"declared {_to_z(declared_refresh)}, expected {_to_z(earliest)}"
        )

    if baseline is not None:
        check_append_only(body, json.loads(baseline.read_text(encoding="utf-8")))

    current = now or datetime.now(timezone.utc)
    guard_boundary = current + timedelta(days=min_valid_days)
    if earliest <= guard_boundary:
        stale = sorted(name for name, value in newest_next_updates.items() if value == earliest)
        raise ValueError(
            "release-pinned TSA CRL snapshots need refresh before release: "
            f"newest {', '.join(stale)} snapshot next_update {_to_z(earliest)} is within "
            f"{min_valid_days} days of {_to_z(current)}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fail when bundled TSA CRL snapshots are inside the refresh guard window."
    )
    parser.add_argument("--bundle", type=Path, default=DEFAULT_BUNDLE)
    parser.add_argument("--min-valid-days", type=int, default=7)
    parser.add_argument(
        "--baseline",
        type=Path,
        help="bundle manifest from before a refresh; every CRL snapshot in it must remain",
    )
    args = parser.parse_args()

    try:
        check_bundle(args.bundle, min_valid_days=args.min_valid_days, baseline=args.baseline)
    except Exception as exc:
        print(f"FAILED: TSA trust bundle freshness: {exc}", file=sys.stderr)
        return 1

    print(
        "PASS: TSA trust bundle CRL freshness guard "
        f"(min_valid_days={args.min_valid_days})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
