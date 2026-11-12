"""FastMCP wiring: one tool per function in tools.py, stdio or HTTP transport.

The package splits the former single module by area. Importing it registers every tool, prompt
and resource on the shared ``mcp`` instance; names that tests and callers reach as
``mcp_mysql_ops.server.<name>`` are re-exported here. ``open_session``, ``get_settings`` and
``_settings`` live in ``core`` and are forwarded on assignment, so patching them on this package
(``monkeypatch.setattr(server, "open_session", ...)``) still takes effect.
"""

from __future__ import annotations

import sys
import types
from typing import Any

from ..db import Session, Settings
from . import cli, core, diagnostics, fleet, prompts, queries, replication, resources, schema
from .cli import main

mcp = core.mcp
set_settings = core.set_settings

# Re-export every name of the area modules (tools, helpers, shared state) under the old path.
for _module in (core, diagnostics, fleet, queries, replication, schema, resources, prompts, cli):
    for _name, _value in vars(_module).items():
        if _name.startswith("__") or _name in ("_settings", "annotations"):
            continue
        globals().setdefault(_name, _value)
globals()["fleet"] = fleet  # the area module, not collectors.fleet imported by cli

__all__ = ["Session", "Settings", "main", "mcp", "set_settings"]

# Names assigned on the package that must reach the module that reads them.
_FORWARD = frozenset({"open_session", "get_settings", "_settings"})


class _ServerModule(types.ModuleType):
    def __setattr__(self, name: str, value: Any) -> None:
        if name in _FORWARD:
            setattr(core, name, value)
            if name == "_settings":
                return
        super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        # monkeypatch undo of a name that was not in the package dict: reset the real holder
        if name == "_settings":
            core._settings = None
            return
        super().__delattr__(name)

    def __getattr__(self, name: str) -> Any:
        if name == "_settings":
            return core._settings
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


sys.modules[__name__].__class__ = _ServerModule
