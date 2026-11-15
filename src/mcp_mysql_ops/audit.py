"""Optional audit trail: one JSON line per tool call.

Enabled with ``MCP_AUDIT_LOG`` (``stderr`` or a file path). A line records when, which collector,
which target, how long, and the outcome. It never records argument values or result data, so no SQL
text, filter or secret can reach the log.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from typing import Any

_lock = threading.Lock()


def destination() -> str:
    return os.environ.get("MCP_AUDIT_LOG", "").strip()


def record(
    tool: str,
    target: str | None,
    started: float,
    outcome: str,
    error_code: int | None = None,
) -> None:
    """Write one audit line; never raises (an audit failure must not break a tool call)."""
    dest = destination()
    if not dest:
        return
    entry: dict[str, Any] = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": tool,
        "target": target or "default",
        "duration_ms": round((time.monotonic() - started) * 1000),
        "outcome": outcome,
    }
    if error_code is not None:
        entry["error_code"] = error_code
    line = json.dumps(entry, separators=(",", ":"))
    try:
        with _lock:
            if dest.lower() == "stderr":
                print(line, file=sys.stderr, flush=True)
            else:
                with open(dest, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
    except OSError:
        pass
