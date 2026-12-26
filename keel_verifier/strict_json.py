"""Read JSON evidence that every reader sees the same way.

JSON does not say which value counts when an object repeats a name. Python
keeps the last, other readers keep the first or show both, so a file could
verify here and read differently elsewhere. Evidence that does this is refused,
and so is JSON nested deeper than this process can read.
"""

from __future__ import annotations

import json
from typing import Any


class AmbiguousJSONError(ValueError):
    """Valid JSON that is not safe to read. Not a ``JSONDecodeError``, which means "not JSON"."""


class RepeatedNameError(AmbiguousJSONError):
    """An object names a member twice."""


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        seen: set[str] = set()
        for name, _member in pairs:
            if name in seen:
                raise RepeatedNameError(f"JSON object repeats the name {name[:80]!r}")
            seen.add(name)
    return value


def _not_a_number(name: str) -> Any:
    raise AmbiguousJSONError(f"{name} is not a JSON number")


def loads(data: str | bytes, *, allow_nan: bool = True) -> Any:
    """``json.loads`` for UTF-8 evidence, refusing repeated names at any depth.

    ``allow_nan=False`` also refuses ``NaN`` and ``Infinity``, which Python
    reads although JSON has no such numbers.
    """

    text = data.decode("utf-8") if isinstance(data, bytes) else data
    try:
        return json.loads(
            text,
            object_pairs_hook=_object,
            parse_constant=None if allow_nan else _not_a_number,
        )
    except RecursionError as exc:
        raise AmbiguousJSONError("JSON is nested too deeply to check") from exc
