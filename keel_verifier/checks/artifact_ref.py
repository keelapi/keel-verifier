"""References from a result back to the artifact that was checked."""

from __future__ import annotations

import contextlib
import io
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from keel_verifier.schemas.artifact_ref import ArtifactRef, parse_artifact_ref
from keel_verifier.checks.documents import _load_export_json_document


LEGACY_ARTIFACT_REF_WARNING = (
    "Bundle uses legacy schema without artifact_ref. New bundles include stable URN "
    "identity; legacy bundles remain verifiable but lose the URN identity layer."
)
LEGACY_VANTA_SCHEMA_WARNING = (
    "Bundle uses legacy Vanta-prefixed evidence schema names. "
    "Use keel.evidence/v1 and keel.workflow_evidence/v1; legacy names remain "
    "verifiable during the 3.x transition and will be removed in keel-verifier 4.0."
)
_legacy_artifact_ref_warning_printed = False
_legacy_vanta_schema_warning_printed = False
_LEGACY_SPLIT_EXPORT_WARNING_EMITTED = False


def _artifact_ref_to_dict(artifact_ref: ArtifactRef) -> dict[str, Any]:
    return artifact_ref.model_dump()


def _emit_legacy_artifact_ref_warning_once() -> None:
    global _legacy_artifact_ref_warning_printed
    if _legacy_artifact_ref_warning_printed:
        return
    print(f"WARNING: {LEGACY_ARTIFACT_REF_WARNING}", file=sys.stderr)
    _legacy_artifact_ref_warning_printed = True


def _emit_legacy_vanta_schema_warning_once() -> None:
    global _legacy_vanta_schema_warning_printed
    if _legacy_vanta_schema_warning_printed:
        return
    print(f"WARNING: {LEGACY_VANTA_SCHEMA_WARNING}", file=sys.stderr)
    _legacy_vanta_schema_warning_printed = True


def _artifact_ref_from_bundle(bundle: Mapping[str, Any]) -> ArtifactRef | None:
    return parse_artifact_ref(bundle)


def _artifact_ref_from_export_data(export_data: bytes) -> ArtifactRef | None:
    try:
        bundle = _load_export_json_document(export_data)
    except Exception:
        return None
    if not isinstance(bundle, Mapping):
        return None
    return _artifact_ref_from_bundle(bundle)


def _emit_legacy_artifact_ref_warning_for_path(path: str | Path) -> None:
    try:
        data = Path(path).read_bytes()
        artifact_ref = _artifact_ref_from_export_data(data)
    except Exception:
        return
    if artifact_ref is None:
        _emit_legacy_artifact_ref_warning_once()


def _captured_check(callable_, *args, **kwargs) -> tuple[int | None, str, str]:
    global _legacy_vanta_schema_warning_printed
    stdout = io.StringIO()
    stderr = io.StringIO()
    shown = _legacy_vanta_schema_warning_printed
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        result = callable_(*args, **kwargs)
    # A once-only warning that went into the buffer has not been shown yet.
    _legacy_vanta_schema_warning_printed = shown
    return result, stdout.getvalue(), stderr.getvalue()


def _warn_legacy_split_export() -> None:
    global _LEGACY_SPLIT_EXPORT_WARNING_EMITTED
    if _LEGACY_SPLIT_EXPORT_WARNING_EMITTED:
        return
    _LEGACY_SPLIT_EXPORT_WARNING_EMITTED = True
    print(
        "WARNING: legacy split-file export input is deprecated; "
        "use a single keel.evidence_bundle/v1 file when available.",
        file=sys.stderr,
    )
