"""Optional audit trail: one JSON line per tool call.

Enabled with ``MCP_AUDIT_LOG`` (``stderr`` or a file path). A line records when, which collector,
which target, how long, and the outcome. It never records argument values or result data, so no SQL
text, filter or secret can reach the log.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from typing import Any

log = logging.getLogger("mcp_mysql_ops")

_lock = threading.Lock()
_write_failed = False  # warn once, not on every call


def destination() -> str:
    return os.environ.get("MCP_AUDIT_LOG", "").strip()


def check_destination() -> str | None:
    """Why the MCP_AUDIT_LOG file cannot be appended to, or None. Creates and writes nothing."""
    dest = destination()
    if not dest or dest.lower() == "stderr":
        return None
    if os.path.isdir(dest):
        problem = "is a directory"
    elif os.path.exists(dest):
        problem = "" if os.access(dest, os.W_OK) else "is not writable"
    else:
        parent = os.path.dirname(os.path.abspath(dest))
        usable = os.path.isdir(parent) and os.access(parent, os.W_OK | os.X_OK)
        problem = "" if usable else "is in a missing or read-only directory"
    return f"MCP_AUDIT_LOG {dest!r} {problem}; audit lines will be lost" if problem else None


def record(
    tool: str,
    target: str | None,
    started: float,
    outcome: str,
    error_code: int | None = None,
) -> None:
    """Write one audit line; never raises (an audit failure must not break a tool call)."""
    global _write_failed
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
    except OSError as exc:
        if not _write_failed:
            _write_failed = True
            log.warning("cannot write the audit log (MCP_AUDIT_LOG): %s", exc.strerror)
