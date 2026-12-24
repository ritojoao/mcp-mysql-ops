"""Finding catalog tool and the mysqlops:// resources."""

from __future__ import annotations

from typing import Any

from ..rules import catalog
from .core import (
    _tool,
    mcp,
)
from .fleet import _audited


@_tool
def explain_finding(code: str) -> dict[str, Any]:
    """Explain one finding code (the id of a health_check finding): title, default severity,
    category, what it means, how to verify it and a text-only remediation. Takes no target and
    never touches a database. An unknown code returns found false with the closest codes. The
    full list is the resource mysqlops://findings."""
    with _audited("explain_finding"):
        return catalog.explain(code)


@mcp.resource("mysqlops://findings", mime_type="application/json")
def findings_resource() -> list[dict[str, str]]:
    """Every finding code this server can emit, with its explanation."""
    return catalog.all_entries()


@mcp.resource("mysqlops://finding/{code}", mime_type="application/json")
def finding_resource(code: str) -> dict[str, Any]:
    """One finding code explained (the same payload as the explain_finding tool; flavor-neutral,
    no database access). An unknown code is an error that lists the closest codes."""
    entry = catalog.explain(code)
    if not entry.get("found"):
        close = ", ".join(entry.get("closest") or []) or "none"
        raise ValueError(
            f"unknown finding code {code!r}. Closest codes: {close}. "
            "The full list is the resource mysqlops://findings."
        )
    return entry


def _summary(description: str | None, limit: int = 200) -> str:
    """First sentence of a tool description on one line."""
    text = " ".join((description or "").split())
    cut = text.find(". ")
    if 0 < cut < limit:
        return text[: cut + 1]
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


@mcp.resource("mysqlops://tools", mime_type="application/json")
def tools_resource() -> list[dict[str, str]]:
    """The tools enabled on this server (after MCP_ENABLED_TOOLS / MCP_DISABLED_TOOLS) with a
    one-line summary each."""
    out = []
    for key, component in sorted(mcp.local_provider._components.items()):
        if key.startswith("tool:"):
            name = str(getattr(component, "name", key[5:].split("@")[0]))
            out.append({"name": name, "summary": _summary(getattr(component, "description", ""))})
    return sorted(out, key=lambda e: e["name"])
