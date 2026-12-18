"""Online and offline decision-mode wording, read from keel-permit's presentation registry v29.

v29's ``human_artifact_contract.decision_mode_presentation`` holds the words the verifier shows for a
decision's mode: the Mode labels, who signed the decision, the revocation and decision-context statements,
the offline results and the offline observation's Boundary lines. The renderer keeps the line layout.

v29 is loaded only for this block. Which registry renders a Permit's title and profile is unchanged.
The file is checked against its pinned digest, so this wording never drifts from keel-permit's.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from importlib import resources
from typing import Any, Mapping

REGISTRY = "presentation_registry/v29.json"
REGISTRY_VERSION = "keel.presentation_registry.v29"
REGISTRY_SHA256 = "e807ab5df6888f818767dcd113920b08fc8230af6d23303cbc9c377db79533a8"
# Filled into the offline provenance when no verified evidence names the enforcer.
ENFORCER_ID_NOT_VERIFIED = "(ID not verified)"


@lru_cache(maxsize=1)
def presentation() -> Mapping[str, Any]:
    raw = resources.files("keel_verifier").joinpath(f"data/permit_to_x/{REGISTRY}").read_bytes()
    if hashlib.sha256(raw).hexdigest() != REGISTRY_SHA256:
        raise RuntimeError(f"{REGISTRY} does not match its pinned digest")
    registry = json.loads(raw.decode("utf-8"))
    if registry.get("version") != REGISTRY_VERSION:
        raise RuntimeError(f"{REGISTRY} is not {REGISTRY_VERSION}")
    return registry["human_artifact_contract"]["decision_mode_presentation"]


def mode_label(mode: str) -> str:
    return presentation()["mode_labels"][mode]


def decision_provenance(mode: str, *, enforcer_id: str | None = None) -> str:
    """Who signed the decision. The offline template names the site enforcer; pass only an ID taken from
    evidence whose signature verified. Without one it reads "(ID not verified)"."""

    block = presentation()
    placeholders = block["decision_provenance_placeholders"][mode]
    if set(placeholders) - {"enforcer_id"}:
        raise RuntimeError(f"unknown provenance placeholders {placeholders}")
    values = {"enforcer_id": enforcer_id if enforcer_id else ENFORCER_ID_NOT_VERIFIED}
    return block["decision_provenance"][mode].format(**{name: values[name] for name in placeholders})


def revocation_unknown() -> str:
    return presentation()["revocation_unknown"]


def context_statement(name: str) -> str:
    return presentation()["context_statements"][name]


def offline_result(decision: str) -> str:
    return presentation()["offline_result_text"][decision]


def offline_boundary(name: str) -> str:
    return presentation()["offline_observation_boundary"][name]


def offline_boundary_without_acceptance() -> str:
    """The Boundary line's warning alone, for a record that did not verify: the registry's boundary is the
    acceptance sentence followed by the no-online-authority sentence."""

    acceptance, separator, warning = offline_boundary("boundary").partition(". ")
    if not (separator and acceptance.startswith("Keel's signed record") and warning):
        raise RuntimeError("presentation registry boundary wording changed; update the offline renderer")
    return warning
