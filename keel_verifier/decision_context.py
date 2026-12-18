"""Validation and presentation of the additive signed Permit context."""

from datetime import datetime, timezone
from functools import lru_cache
import json
from pathlib import Path

from jsonschema import Draft202012Validator


_DATA = Path(__file__).with_name("data")


@lru_cache(maxsize=1)
def _validator():
    return Draft202012Validator(json.loads((_DATA / "permit-decision-context-v1.schema.json").read_text()))


@lru_cache(maxsize=1)
def _registry():
    return json.loads((_DATA / "decision-context.v1.json").read_text())


def valid_context(value, *, mode):
    return isinstance(value, dict) and value.get("mode") == mode and _validator().is_valid(value)


def present_context(context):
    registry = _registry()
    values = dict(context)
    values["approval"] = registry["approval"][context["approval"]]
    if context["mode"] == "offline":
        for field in ("lease_signed_at", "link_down_since"):
            values[field] = datetime.fromtimestamp(values[field] / 1000, timezone.utc).isoformat()
    return registry[context["mode"]].format_map(values)


# --- permit-decision-context-v2 (keel-permit 7c9b4b4) ------------------------
#
# v2 is versioned apart from the Permit binding and from the offline file. A v1 block keeps its v1
# decoder and its fields are never read as v2 evidence. A valid binding with no block is legacy: its
# context is "not recorded", never inferred and never added after the fact.

CONTEXT_V2 = "keel.permit_decision_context.v2"
# Wording from keel-permit's presentation registry v29 (decision_mode_presentation.context_statements).
from .decision_mode import context_statement as _context_statement  # noqa: E402

NOT_RECORDED = _context_statement("legacy_binding_not_recorded")
UNKNOWN = _context_statement("unknown")


@lru_cache(maxsize=1)
def _validator_v2():
    return Draft202012Validator(json.loads((_DATA / "permit-decision-context-v2.schema.json").read_text()))


def context_version(value):
    """``"v2"``, ``"v1"`` or None, from the block's own shape. v2 names itself; v1 has no version field."""

    if not isinstance(value, dict):
        return None
    if "context_version" in value:
        return "v2" if value["context_version"] == CONTEXT_V2 else None
    return "v1" if _validator().is_valid(value) else None


def valid_context_v2(value, *, mode=None):
    """A strictly valid v2 block, for ``mode`` (online or offline) when given."""

    return (isinstance(value, dict) and value.get("context_version") == CONTEXT_V2
            and (mode is None or value.get("mode") == mode) and _validator_v2().is_valid(value))


_APPROVAL_V2 = {
    "within_policy": "Within policy.",
    "awaiting_keel_review": "Held for review in Keel.",
    "keel_review": "Approved through Keel review.",
    "keel_review_sheet": "Approved through a Keel review sheet.",
    "keel_dashboard": "Approved in the Keel dashboard.",
    "within_lease": "Within the lease limits.",
    "refused": "Refused.",
}

_RESULT_V2 = {
    "allowed": "Allowed",
    "refused": "Refused",
    "pending_review": "Pending review",
    "allowed_by_site_under_lease": "Allowed by site under lease. Execution unchecked",
    "refused_by_site": "Refused by site",
    "refused_offline": "Refused offline. Human approval requires a new online request",
}


def _decision_time(decision):
    if decision["kind"] == "decision_time":
        return f"decided at {decision['decided_at']}"
    if decision["kind"] == "site_reported_bounds":
        bounds = " to ".join(filter(None, (decision.get("not_before"), decision.get("not_after"))))
        return f"site-reported time {bounds} ({decision['clock_source'].replace('_', ' ')})"
    return "decision time unknown"


def present_context_v2(context):
    """Plain lines for a valid v2 block. Environment and software are what the issuer or site reported."""

    evaluated = context["evaluated_by"]
    status = context["status"]
    reporter = "issuer" if context["mode"] == "online" else "site"
    if context["mode"] == "online":
        who = f"Decided online by Keel's hosted service ({evaluated['deployment']})"
    else:
        reference = context["authority"]["reference"]
        who = (f"Decided by site enforcer {evaluated['enforcer_id']} at {evaluated['site']} under lease "
               f"{reference['lease_id']}, {context['anchor']['kind']} anchor")
    lines = [
        f"{who}; {_decision_time(context['time']['decision'])}; recorded {context['time']['recorded_at']}.",
        f"{_RESULT_V2[status['effective_result']]} ({status['disposition']}"
        + (f", {status['reason']}" if status.get("reason") else "") + "). "
        + _APPROVAL_V2[context["approval"]["source"]],
        "Environment reported by " + reporter + ": " + ", ".join(
            f"{name.replace('_', ' ')} {context['environment'][name]['value'].replace('_', ' ')}"
            for name in ("deployment_class", "project_mode", "credential_class")) + ".",
        f"Software reported by {reporter}: {context['software']['component'].replace('_', ' ')} "
        f"{context['software']['version']}.",
    ]
    if "accounting" in status:
        lines.append("Accounting at recording, as asserted: " + status["accounting"].replace("_", " ") + ".")
    contact = context["connection"].get("last_contact")
    if contact is not None:
        lines.append("Last contact with Keel: " + (f"{contact['at']} ({contact['clock_source'].replace('_', ' ')})."
                                                   if contact["status"] == "known" else "unknown."))
    return lines
