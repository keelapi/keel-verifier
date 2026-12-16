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
