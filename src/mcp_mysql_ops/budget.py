"""Response size budget: trim the largest lists of a tool result so it fits MCP_MAX_RESPONSE_KB.

Pure functions only. The longest list anywhere in the result is halved (keeping its head, so
rank-ordered lists such as findings keep their most severe entries) until the JSON fits or every
list has at most one item.
"""

from __future__ import annotations

import copy
import json
import os
from collections.abc import Mapping, Sequence
from typing import Any

from .db import to_jsonable

DEFAULT_MAX_RESPONSE_KB = 256
RAISE_HINT = "raise MCP_MAX_RESPONSE_KB"


def response_budget_kb(env: Mapping[str, str] | None = None) -> int:
    """MCP_MAX_RESPONSE_KB as an int (0 disables). Raises ValueError on a bad value."""
    e = os.environ if env is None else env
    raw = (e.get("MCP_MAX_RESPONSE_KB") or "").strip()
    if not raw:
        return DEFAULT_MAX_RESPONSE_KB
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"MCP_MAX_RESPONSE_KB must be an integer (got {raw!r})") from None
    if value < 0:
        raise ValueError("MCP_MAX_RESPONSE_KB must be 0 (disabled) or positive")
    return value


def _default(obj: Any) -> Any:
    value = to_jsonable(obj)
    return str(obj) if value is obj else value


def json_size(value: Any) -> int:
    """Bytes of the compact JSON encoding of ``value``."""
    text = json.dumps(value, default=_default, ensure_ascii=False, separators=(",", ":"))
    return len(text.encode("utf-8"))


def _longest_list(node: Any, path: str = "") -> tuple[int, str, list[Any], Any] | None:
    """(length, path, list, parent) of the longest list with more than one item, or None."""
    best: tuple[int, str, list[Any], Any] | None = None

    def walk(value: Any, where: str, parent: Any) -> None:
        nonlocal best
        if isinstance(value, list):
            if len(value) > 1 and (best is None or len(value) > best[0]):
                best = (len(value), where, value, parent)
            for i, item in enumerate(value):
                walk(item, f"{where}[{i}]", value)
        elif isinstance(value, dict):
            for key, item in value.items():
                walk(item, f"{where}.{key}" if where else str(key), value)

    walk(node, path, None)
    return best


def _generic_path(path: str) -> str:
    out: list[str] = []
    skip = False
    for ch in path:
        if ch == "[":
            skip = True
        elif ch == "]":
            skip = False
        elif not skip:
            out.append(ch)
    return "".join(out)


def _hint(narrow: Sequence[str] | None) -> str:
    """``narrow`` names the parameters the tool accepts; None when the caller does not know."""
    if narrow is None:
        return f"narrow the call, or {RAISE_HINT}"
    if not narrow:
        return RAISE_HINT
    return f"narrow with {'/'.join(narrow)}, or {RAISE_HINT}"


def trim_to_budget(
    result: dict[str, Any], limit_kb: int, narrow: Sequence[str] | None = None
) -> dict[str, Any]:
    """Return ``result`` itself when it fits (or ``limit_kb`` is 0), else a trimmed copy.

    The copy carries ``response_truncated`` {limit_kb, trimmed_paths, items_kept, hint} and
    ``truncated: true`` on every dict that holds a trimmed list.
    """
    if limit_kb <= 0:
        return result
    limit = limit_kb * 1024
    if json_size(result) <= limit:
        return result
    work = copy.deepcopy(result)
    kept: dict[str, list[int]] = {}

    def mark() -> None:
        # The marker counts toward the budget: it is in the result the client receives.
        work["response_truncated"] = {
            "limit_kb": limit_kb,
            "trimmed_paths": list(kept),
            "items_kept": {k: {"kept": v[0], "of": v[1]} for k, v in kept.items()},
            "hint": _hint(narrow),
        }

    mark()
    while json_size(work) > limit:
        # The marker is left out of the search: its own lists are rebuilt on every pass.
        data = {k: v for k, v in work.items() if k != "response_truncated"}
        found = _longest_list(data)
        if found is None:
            break
        length, path, items, parent = found
        if parent is data:
            parent = work
        del items[max(1, length // 2) :]
        if isinstance(parent, dict):
            parent["truncated"] = True
        key = _generic_path(path) or "(root)"
        before = kept[key][1] if key in kept else length
        kept[key] = [len(items), before]
        mark()
    return work
