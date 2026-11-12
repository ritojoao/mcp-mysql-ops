"""The finding catalog must list exactly the codes the rules and collectors can emit."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from fastmcp import Client

from mcp_mysql_ops.rules import catalog
from mcp_mysql_ops.rules._core import SEVERITIES
from mcp_mysql_ops.server import mcp

SRC = Path(__file__).resolve().parent.parent / "src" / "mcp_mysql_ops"
# constructor -> (positional index of the code argument, prefix added to it)
CONSTRUCTORS = {
    "make_finding": (0, ""),
    "upgrade_finding": (0, ""),
    "_digest_finding": (1, "query_"),
}


def _call_name(node: ast.Call) -> str | None:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return None


def _emitted() -> tuple[set[str], list[re.Pattern[str]]]:
    """Literal codes and regexes for f-string codes, found by reading the source."""
    literals: set[str] = set()
    patterns: list[re.Pattern[str]] = []
    for path in sorted([*(SRC / "rules").glob("*.py"), *(SRC / "collectors").glob("*.py")]):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            if name not in CONSTRUCTORS:
                continue
            index, prefix = CONSTRUCTORS[name]
            if len(node.args) <= index:
                continue
            arg = node.args[index]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                literals.add(prefix + arg.value)
            elif isinstance(arg, ast.JoinedStr):
                parts = [
                    re.escape(v.value) if isinstance(v, ast.Constant) else ".+" for v in arg.values
                ]
                patterns.append(re.compile("^" + re.escape(prefix) + "".join(parts) + "$"))
    return literals, patterns


def _matches(code: str, literals: set[str], patterns: list[re.Pattern[str]]) -> bool:
    probe = re.sub(r"<[a-z_]+>", "x", code)
    return code in literals or any(p.match(probe) for p in patterns)


def test_scanner_finds_codes():
    literals, patterns = _emitted()
    assert len(literals) > 80, "scanner found too few finding codes; did the constructors move?"
    assert patterns, "expected f-string codes (config_drift_*, replication_*_error)"


def test_every_emitted_code_is_in_the_catalog():
    literals, patterns = _emitted()
    missing = sorted(c for c in literals if c not in catalog.CATALOG)
    assert not missing, f"codes missing from rules/catalog.py: {missing}"
    for p in patterns:
        if p.pattern.startswith("^.+"):  # fully dynamic (digest findings re-keyed by health_check)
            continue
        assert any(p.match(re.sub(r"<[a-z_]+>", "x", c)) for c in catalog.CATALOG), (
            f"no catalog entry for dynamic codes like {p.pattern}"
        )


def test_catalog_has_no_never_emitted_code():
    literals, patterns = _emitted()
    stale = sorted(c for c in catalog.CATALOG if not _matches(c, literals, patterns))
    assert not stale, f"catalog entries no rule emits: {stale}"


def test_entries_are_complete():
    for code, entry in catalog.CATALOG.items():
        assert entry["code"] == code
        assert entry["default_severity"] in SEVERITIES, code
        for key in ("title", "category", "meaning", "verify", "remediation"):
            assert entry[key].strip(), (code, key)


def test_explain_known_dynamic_and_unknown():
    assert catalog.explain("replication_lag")["found"] is True
    drift = catalog.explain("config_drift_binlog_format")
    assert drift["found"] is True and drift["code"] == "config_drift_<variable>"
    assert catalog.explain("query_no_index_used:0123456789abcdef")["code"] == "query_no_index_used"
    miss = catalog.explain("replication_lagg")
    assert miss["found"] is False and "replication_lag" in miss["closest"]


async def test_explain_finding_tool_and_resource():
    async with Client(mcp) as client:
        res = await client.call_tool("explain_finding", {"code": "sync_binlog_not_durable"})
        assert res.data["found"] is True and res.data["default_severity"] == "warning"
        res = await client.call_tool("explain_finding", {"code": "nope"})
        assert res.data["found"] is False
        blocks = await client.read_resource("mysqlops://findings")
        entries = json.loads(blocks[0].text)
    assert {e["code"] for e in entries} == set(catalog.CATALOG)
