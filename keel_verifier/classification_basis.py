"""Managed MCP tool classification basis (``keel.mcp_classification_basis.v1``).

A managed MCP Permit signs, inside its Permit constraints (covered by every
binding version), who classified the tool it authorizes and on what basis:

* Keel's own catalog, Keel with gateway facts, a customer admin's
  description, a customer rule naming the tool, or nobody (unclassified);
* the tool definition used, as last listed at a stated time;
* what Keel checked and what it took on someone's word;
* how the project's unknown-tool setting applied;
* that spend rules are not evaluated for tool calls.

Interpretation is strict and per artifact. A block under the signed key whose
``version`` this verifier does not know is refused (``unverifiable_scope``),
never read as another version; a known version that fails its schema is
``disproved``. The verifier never states that Keel verified what a tool does:
a customer description is reported as the customer's word, and an
unclassified tool as unclassified.

This module adjudicates the signed object only. Whether the Permit signature
itself verified is the permit-decision claim's job; callers pass the block
only after that signature verified.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources
from typing import Any, Mapping

import jsonschema

CONSTRAINT_KEY = "mcp_classification_basis_v1"
VERSION = "keel.mcp_classification_basis.v1"
SUPPORTED_VERSIONS = frozenset({VERSION})
CLAIM_NAME = "permit.mcp_classification_basis.v1"
_SCHEMA_RESOURCE = "data/permit_to_x/schemas/mcp-classification-basis-v1.schema.json"
SCHEMA_PATH = str(resources.files("keel_verifier").joinpath(_SCHEMA_RESOURCE))

REASON_VERSION_UNSUPPORTED = "MCP_CLASSIFICATION_BASIS_VERSION_UNSUPPORTED"
REASON_INVALID = "MCP_CLASSIFICATION_BASIS_INVALID"
REASON_NOT_AN_OBJECT = "MCP_CLASSIFICATION_BASIS_NOT_AN_OBJECT"

#: Words a rendered line must never use as a claim about the tool.
BANNED_PHRASES = (
    "verified tool",
    "tool is verified",
    "certified",
    "covered",
    "keel verified what",
    "safe",
)

DOES_NOT_ESTABLISH = (
    "what the tool does",
    "that a customer description is accurate",
    "that the tool behaves as it did when last listed",
    "the cost of the tool call",
)


class ClassificationBasisError(ValueError):
    def __init__(self, verdict: str, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.reason_code = reason_code
        self.message = message


@dataclass(frozen=True)
class ClassificationBasisView:
    source: str
    assurance: str
    access_level: str
    risk_tags: tuple[str, ...]
    declared_by: Mapping[str, Any] | None
    keel_checked: tuple[str, ...]
    taken_on_word: tuple[str, ...]
    handling: str
    setting_revision: int | None
    definition_last_listed_at: str | None
    category_rules: str
    rules_applied_by_standing: tuple[Mapping[str, Any], ...]
    tool_name: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": VERSION,
            "source": self.source,
            "assurance": self.assurance,
            "access_level": self.access_level,
            "risk_tags": list(self.risk_tags),
            "declared_by": dict(self.declared_by) if self.declared_by else None,
            "keel_checked": list(self.keel_checked),
            "taken_on_word": list(self.taken_on_word),
            "unknown_tool_handling": self.handling,
            "unknown_tool_setting_revision": self.setting_revision,
            "definition_last_listed_at": self.definition_last_listed_at,
            "category_rules": self.category_rules,
            "rules_applied_by_standing": [dict(r) for r in self.rules_applied_by_standing],
            "spend_rules": "not_evaluated_for_tool_calls",
            "tool_name": self.tool_name,
            "statements": statements(self),
            "does_not_establish": list(DOES_NOT_ESTABLISH),
        }


def _schema() -> dict[str, Any]:
    return json.loads(
        resources.files("keel_verifier").joinpath(_SCHEMA_RESOURCE).read_text("utf-8")
    )


_VALIDATOR = jsonschema.Draft202012Validator(_schema())


def block_from_constraints(constraints: Any) -> Any:
    """The raw signed block, or ``None`` when the Permit carries none."""

    if not isinstance(constraints, Mapping):
        return None
    return constraints.get(CONSTRAINT_KEY)


def adjudicate(block: Any) -> ClassificationBasisView:
    """Strictly interpret one signed block. Raises on anything not supported."""

    if not isinstance(block, Mapping):
        raise ClassificationBasisError(
            "disproved", REASON_NOT_AN_OBJECT, "the signed classification basis is not an object"
        )
    version = block.get("version")
    if version not in SUPPORTED_VERSIONS:
        raise ClassificationBasisError(
            "unverifiable_scope",
            REASON_VERSION_UNSUPPORTED,
            f"classification basis version {version!r} is not supported by this verifier; "
            "it is refused, not read as another version",
        )
    errors = sorted(_VALIDATOR.iter_errors(dict(block)), key=lambda e: list(e.path))
    if errors:
        raise ClassificationBasisError(
            "disproved",
            REASON_INVALID,
            f"classification basis invalid at {list(errors[0].path)}: {errors[0].message}",
        )
    classification = block["classification"]
    handling = block["unknown_tool_handling"]
    return ClassificationBasisView(
        source=classification["source"],
        assurance=classification["assurance"],
        access_level=classification["access_level"],
        risk_tags=tuple(classification["risk_tags"]),
        declared_by=classification["declared_by"],
        keel_checked=tuple(classification["keel_checked"]),
        taken_on_word=tuple(classification["taken_on_word"]),
        handling=handling["handling"],
        setting_revision=handling["setting_revision"],
        definition_last_listed_at=block["tool"]["definition_last_listed_at"],
        category_rules=block["precedence"]["category_rules"],
        rules_applied_by_standing=tuple(block["precedence"]["rules_applied_by_standing"]),
        tool_name=block["tool"]["tool_name"],
    )


_SOURCE_STATEMENTS = {
    "keel_curated": "Tool classification: by Keel's connector catalog.",
    "keel_verified_facts": (
        "Tool classification: by Keel's connector catalog, with facts from a Keel gateway."
    ),
    "customer_described": (
        "Tool classification: described by customer admin {principal} at {at}; "
        "taken on their word, Keel did not check what the tool does."
    ),
    "customer_named_tool": (
        "Tool classification: unclassified; a customer rule names this tool. "
        "Keel did not check what the tool does."
    ),
    "unclassified": (
        "Tool classification: unclassified; nobody has said what this tool does."
    ),
}

_HANDLING_STATEMENTS = {
    "review": "Unknown-tool setting: review (setting revision {revision}); a person approved this call.",
    "deny": "Unknown-tool setting: deny.",
}

_CATEGORY_STATEMENTS = {
    "applied_where_they_might_apply": (
        "Category rules: every access-level and risk rule that might apply to this tool was applied."
    ),
    "money_and_personal_data_applied_where_they_might_apply": (
        "Money and personal-data rules: applied as if they might apply; a description cannot satisfy them."
    ),
}

_ASSURANCE_STATEMENTS = {
    "customer_policy": "Assurance: customer policy decided on the admin's description.",
    "human_mapped_review_only": "Assurance: description in review-only mode; every call needs a person.",
}


def statements(view: ClassificationBasisView) -> list[str]:
    declared = view.declared_by or {}
    out = [
        _SOURCE_STATEMENTS[view.source].format(
            principal=declared.get("principal_id", "?"), at=declared.get("declared_at", "?")
        )
    ]
    if view.assurance in _ASSURANCE_STATEMENTS:
        out.append(_ASSURANCE_STATEMENTS[view.assurance])
    if view.source == "unclassified" and view.handling in _HANDLING_STATEMENTS:
        out.append(_HANDLING_STATEMENTS[view.handling].format(revision=view.setting_revision))
    if view.category_rules in _CATEGORY_STATEMENTS:
        out.append(_CATEGORY_STATEMENTS[view.category_rules])
    for rule in view.rules_applied_by_standing:
        suffix = (
            "; a description was present and not used"
            if rule.get("description_present_not_used")
            else ""
        )
        out.append(
            f"Rule applied because of the tool's standing: policy {rule['policy_id']} "
            f"rule {rule['rule_index']} ({rule['outcome']}){suffix}."
        )
    listed = view.definition_last_listed_at
    out.append(
        f"Tool definition: as last listed at {listed}; Keel does not re-list tools at dispatch."
        if listed
        else "Tool definition: no listing time recorded."
    )
    if view.taken_on_word:
        out.append("Taken on someone's word: " + ", ".join(w.replace("_", " ") for w in view.taken_on_word) + ".")
    out.append("Spend rules: not evaluated for tool calls (they cover model calls only).")
    assert_bounded(out)
    return out


def assert_bounded(lines: list[str]) -> None:
    for line in lines:
        lowered = line.lower()
        for phrase in BANNED_PHRASES:
            if phrase in lowered:
                raise AssertionError(f"classification basis line uses banned phrase {phrase!r}: {line}")


__all__ = [
    "CLAIM_NAME",
    "CONSTRAINT_KEY",
    "ClassificationBasisError",
    "ClassificationBasisView",
    "DOES_NOT_ESTABLISH",
    "REASON_INVALID",
    "REASON_VERSION_UNSUPPORTED",
    "SCHEMA_PATH",
    "VERSION",
    "adjudicate",
    "block_from_constraints",
    "statements",
]
