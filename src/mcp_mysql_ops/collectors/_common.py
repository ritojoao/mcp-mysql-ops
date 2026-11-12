"""Helpers shared by tools.py and the collectors modules."""

from __future__ import annotations

from typing import Any


def fmt_bytes(n: Any) -> str | None:
    if n is None:
        return None
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(size) < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return None  # pragma: no cover


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _unavailable(reason: str) -> dict[str, Any]:
    return {"available": False, "reason": reason}


_ACCESS_DENIED = {1044, 1142, 1227}


def _record(result: dict[str, Any], errors: dict[str, str], key: str, exc: Exception) -> None:
    """Missing privilege means 'not visible to this account', not a failure."""
    msg = str(exc.args[-1]) if exc.args else str(exc)
    if exc.args and exc.args[0] in _ACCESS_DENIED:
        result[key] = _unavailable(msg)
    else:
        errors[key] = msg
