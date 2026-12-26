"""Replay a signed offline policy without contacting the issuer.

``profile="rehearsal"`` (the default) is the released replay for the synthetic
inspection fixture and is unchanged. ``profile="product"`` is the replay for
``inspection.lease.v2``: it follows the Go enforcer where the rehearsal replay
differs (empty ``all`` lists, null facts, required fields that are null, unknown
schema keywords, zero rate windows, and facts the Go code leaves out). Patterns and
integers are read as ``offline_schema.py`` defines them, for both languages.
"""

import json
import re

from .offline_schema import MAX_INT64, MIN_INT64, keywords_refusal, pattern_matches

REHEARSAL = "rehearsal"
PRODUCT = "product"
PROFILES = (REHEARSAL, PRODUCT)
MAX_ARGUMENT_BYTES = 128 << 10


def equal(left, right):
    return type(left) is type(right) and left == right


def valid_schema(value, schema, *, profile=REHEARSAL):
    # Outside the subset both sides read the same way (offline_schema.py) nothing conforms, as at the site.
    if profile == PRODUCT and (type(schema) is not dict or keywords_refusal(schema) is not None):
        return False
    options = schema.get("enum")
    if options is not None and not any(equal(value, item) for item in options):
        return False

    def within(number, low, high):
        return schema.get(low, number) <= number <= schema.get(high, number)

    kind = schema["type"]
    if kind == "object":
        properties = schema["properties"]
        required = set(schema.get("required", ()))
        return (type(value) is dict and schema["additionalProperties"] is False
                and required <= value.keys() <= properties.keys()
                and (profile != PRODUCT or all(value[name] is not None for name in required))
                and all(valid_schema(item, properties[name], profile=profile) for name, item in value.items()))
    if kind == "array":
        return (type(value) is list and within(len(value), "minItems", "maxItems")
                and all(valid_schema(item, schema["items"], profile=profile) for item in value)
                and (not schema.get("uniqueItems") or len(value) == len({json.dumps(item, sort_keys=True) for item in value})))
    if kind == "integer":
        return (type(value) is int and within(value, "minimum", "maximum")
                and (profile != PRODUCT or MIN_INT64 <= value <= MAX_INT64))
    if kind == "string":
        return (type(value) is str and within(len(value), "minLength", "maxLength")
                and ("pattern" not in schema or (
                    pattern_matches(schema["pattern"], value) if profile == PRODUCT
                    else re.search(schema["pattern"], value) is not None)))
    return False


def _matches(node, context, profile=REHEARSAL):
    if node is None:
        return True
    if "all" in node:
        if profile == PRODUCT and not node["all"]:
            return False
        return all(_matches(child, context, profile) for child in node["all"])
    if "any" in node:
        return any(_matches(child, context, profile) for child in node["any"])
    if "not" in node:
        return not _matches(node["not"], context, profile)
    value = context
    for key in node["field"].split("."):
        if not isinstance(value, dict) or key not in value:
            return False
        value = value[key]
        if profile == PRODUCT and value is None:
            return False
    op, target = node["op"], node["value"]
    if op == "eq":
        return equal(value, target)
    if op == "in":
        return any(equal(value, item) for item in target)
    if type(value) is not int or type(target) is not int:
        return False
    return (op == "gt" and value > target or op == "gte" and value >= target
            or op == "lte" and value <= target)


def _product_facts(tool, args, schema):
    facts = {"tool_name": tool, "table": args.get("table")}
    if tool == "database.rows.insert" and type(args.get("rows")) is list:
        facts["row_count"] = len(args["rows"])
    limit = args.get("row_limit")
    if type(limit) is int and 1 <= limit <= 10_000:
        facts["row_limit"] = limit
    if isinstance(args.get("predicate"), dict) and args["predicate"]:
        facts["predicate_present"] = True
    if tool == "database.dataset.export":
        classifier = schema.get("x-keel-field-classifier")
        restricted = classifier.get("restricted_fields") if isinstance(classifier, dict) else None
        fields = args.get("fields")
        if type(restricted) is list and type(fields) is list and fields:
            count = sum(field in restricted for field in fields)
            facts["restricted_field_classification"] = (
                "none" if count == 0 else "restricted" if count == len(fields) else "mixed"
            )
    return facts


def outcome(policy, request, args, rate_count, *, profile=REHEARSAL):
    if profile not in PROFILES:
        raise ValueError("unknown offline policy profile")
    tool = request["record"]
    schema = policy["schemas"].get(tool)
    if profile == PRODUCT:
        if (type(args) is not dict or schema is None or not valid_schema(args, schema, profile=profile)
                or (tool == "ai.generate" and args.get("model") != policy["model"])):
            return "deny", None
        return _evaluate(policy, _product_facts(tool, args, schema), rate_count, profile)
    if schema is None or not valid_schema(args, schema) or (tool == "ai.generate" and args["model"] != policy["model"]):
        return "deny", None

    facts = {"tool_name": tool, "table": args.get("table")}
    if tool == "database.rows.insert":
        facts["row_count"] = len(args["rows"])
    if "row_limit" in args:
        facts["row_limit"] = args["row_limit"]
    if args.get("predicate"):
        facts["predicate_present"] = True
    if tool == "database.dataset.export":
        selected = set(args["fields"])
        restricted = selected.intersection(schema["x-keel-field-classifier"]["restricted_fields"])
        facts["restricted_field_classification"] = (
            "none" if not restricted else "restricted" if selected == restricted else "mixed"
        )
    return _evaluate(policy, facts, rate_count, profile)


def _evaluate(policy, facts, rate_count, profile):
    tool = facts["tool_name"]
    context = {"model": policy["model"], "provider": policy["provider"],
               "action": {"name": tool, "attributes": {"trusted_facts": facts}}}
    grant = review = None
    for rule in policy["rules"]:
        if not _matches(rule["condition"], context, profile):
            continue
        match rule["action"]:
            case "allow":
                if grant is None:
                    grant = rule
            case "review":
                if review is not None:
                    return "deny", review
                review = rule
            case "throttle":
                if profile == PRODUCT:
                    limit, window = rule.get("limit", 0), rule.get("window_ms", 0)
                    if limit <= 0 or window <= 0 or rate_count(window) >= limit:
                        return "throttle", rule
                elif rule["limit"] <= 0 or rate_count(rule["window_ms"]) >= rule["limit"]:
                    return "throttle", rule
            case _:
                return "deny", rule
    if grant is None:
        return "deny", None
    if review is not None:
        return "review", review
    return "allow", grant
