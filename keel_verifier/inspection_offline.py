"""Replay the signed synthetic offline policy without contacting the issuer."""

import json
import re


def equal(left, right):
    return type(left) is type(right) and left == right


def valid_schema(value, schema):
    options = schema.get("enum")
    if options is not None and not any(equal(value, item) for item in options):
        return False

    def within(number, low, high):
        return schema.get(low, number) <= number <= schema.get(high, number)

    kind = schema["type"]
    if kind == "object":
        properties = schema["properties"]
        return (type(value) is dict and schema["additionalProperties"] is False
                and set(schema.get("required", ())) <= value.keys() <= properties.keys()
                and all(valid_schema(item, properties[name]) for name, item in value.items()))
    if kind == "array":
        return (type(value) is list and within(len(value), "minItems", "maxItems")
                and all(valid_schema(item, schema["items"]) for item in value)
                and (not schema.get("uniqueItems") or len(value) == len({json.dumps(item, sort_keys=True) for item in value})))
    if kind == "integer":
        return type(value) is int and within(value, "minimum", "maximum")
    if kind == "string":
        return (type(value) is str and within(len(value), "minLength", "maxLength")
                and ("pattern" not in schema or re.search(schema["pattern"], value) is not None))
    return False


def _matches(node, context):
    if node is None:
        return True
    if "all" in node:
        return all(_matches(child, context) for child in node["all"])
    if "any" in node:
        return any(_matches(child, context) for child in node["any"])
    if "not" in node:
        return not _matches(node["not"], context)
    value = context
    for key in node["field"].split("."):
        if not isinstance(value, dict) or key not in value:
            return False
        value = value[key]
    op, target = node["op"], node["value"]
    if op == "eq":
        return equal(value, target)
    if op == "in":
        return any(equal(value, item) for item in target)
    if type(value) is not int or type(target) is not int:
        return False
    return (op == "gt" and value > target or op == "gte" and value >= target
            or op == "lte" and value <= target)


def outcome(policy, request, args, rate_count):
    tool = request["record"]
    schema = policy["schemas"].get(tool)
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

    context = {"model": policy["model"], "provider": policy["provider"],
               "action": {"name": tool, "attributes": {"trusted_facts": facts}}}
    grant = review = None
    for rule in policy["rules"]:
        if not _matches(rule["condition"], context):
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
                if rule["limit"] <= 0 or rate_count(rule["window_ms"]) >= rule["limit"]:
                    return "throttle", rule
            case _:
                return "deny", rule
    if grant is None:
        return "deny", None
    if review is not None:
        return "review", review
    return "allow", grant
