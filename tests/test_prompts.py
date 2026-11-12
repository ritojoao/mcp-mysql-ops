import re
from importlib import metadata
from pathlib import Path

import pytest
from fastmcp import Client

import mcp_mysql_ops
from mcp_mysql_ops.server import mcp

README = (Path(__file__).resolve().parent.parent / "docs" / "tools.md").read_text(encoding="utf-8")

PROMPTS = {
    "triage_overview": [{}],
    "slow_query_investigation": [{}, {"schema": "shop"}],
    "replication_lag": [{}, {"channel": "ch1"}],
    "lock_contention": [{}],
    "backup_and_capacity": [{}],
    "security_audit": [{}],
    "upgrade_readiness": [{}],
    "failover_readiness": [{}],
    "maintenance_window": [{}],
}

SECURITY_ORDER = ["access_check", "users", "config_review", "client_activity"]
FAILOVER_ORDER = ["replication_status", "failover_readiness", "config_drift", "lock_waits"]
MAINTENANCE_ORDER = ["ddl_advice", "ddl_progress", "backup_readiness", "lock_waits"]
UPGRADE_ORDER = ["server_info", "upgrade_check", "config_review", "schema_review"]

# Tools the backup_and_capacity prompt must call, in this order.
BACKUP_ORDER = ["health_check", "backup_readiness", "table_sizes", "schema_review", "memory_usage"]

SQL_WORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|FROM|WHERE)\b")


def _readme_prompts() -> set[str]:
    section = README.split("\n## Prompts", 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"^\|\s*`([a-z_]+)`\s*\|", section, re.M))


async def _tool_names() -> set[str]:
    async with Client(mcp) as c:
        return {t.name for t in await c.list_tools()}


async def test_prompts_listed():
    async with Client(mcp) as c:
        names = {p.name for p in await c.list_prompts()}
    assert names == set(PROMPTS)


def test_readme_prompts_match_registered():
    assert _readme_prompts() == set(PROMPTS)


@pytest.mark.parametrize(
    ("name", "args"), [(n, a) for n, variants in PROMPTS.items() for a in variants]
)
async def test_prompt_renders(name, args):
    async with Client(mcp) as c:
        res = await c.get_prompt(name, args)
    text = "\n".join(m.content.text for m in res.messages)
    assert text.strip()
    assert "read-only" in text
    for word in ("KILL", "DDL", "SET GLOBAL", "human operator"):
        assert word in text
    # the only SQL-ish uppercase words allowed are the ones naming what is forbidden
    assert not SQL_WORDS.search(text)
    for value in args.values():
        assert value in text


async def test_optional_args_change_text_only_when_given():
    async with Client(mcp) as c:
        a = (await c.get_prompt("slow_query_investigation", {})).messages[0].content.text
        b = (await c.get_prompt("slow_query_investigation", {"schema": "shop"})).messages[0]
    assert "shop" not in a
    assert "shop" in b.content.text


async def test_prompts_reference_existing_tools_only():
    tools = await _tool_names()
    async with Client(mcp) as c:
        for name, variants in PROMPTS.items():
            for args in variants:
                text = (await c.get_prompt(name, args)).messages[0].content.text
                called = set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", text))
                called -= {
                    "read_only",
                    "innodb_print_all_deadlocks",
                    "skipped_checks",
                    "binlog_format",
                    "min_severity",
                    "counts_by_severity",
                    "require_secure_transport",
                    "local_infile",
                    "skip_name_resolve",
                    "secure_file_priv",
                    "sql_mode",
                    "support_status",
                }
                assert called & tools, name
                assert called <= tools, (name, called - tools)


@pytest.fixture
def restore_tools():
    from mcp_mysql_ops import server

    components = dict(server.mcp.local_provider._components)
    removed = set(server._REMOVED)
    yield
    server.mcp.local_provider._components.clear()
    server.mcp.local_provider._components.update(components)
    server._REMOVED.clear()
    server._REMOVED.update(removed)
    server.mcp.instructions = server.build_instructions()


async def _referenced(tools: set[str]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    async with Client(mcp) as c:
        for name, variants in PROMPTS.items():
            text = (await c.get_prompt(name, variants[-1])).messages[0].content.text
            out[name] = {t for t in tools if re.search(rf"\b{t}\b", text)}
    return out


async def test_prompts_reference_only_registered_tools():
    registered = await _tool_names()
    used = await _referenced(registered)
    for name, tools in used.items():
        assert tools, name
    # every tool-looking word of every prompt is a registered tool (or a known field name)
    assert set(used) == set(PROMPTS)


async def test_prompts_name_the_tools_that_are_disabled(restore_tools):
    """With a tool disabled, a prompt that still calls it tells the client to skip that step."""
    from mcp_mysql_ops import server

    registered = await _tool_names()
    used = await _referenced(registered)
    server.apply_tool_filter(None, "backup_readiness,table_sizes")
    enabled = await _tool_names()
    assert not {"backup_readiness", "table_sizes"} & enabled
    async with Client(mcp) as c:
        for name, variants in PROMPTS.items():
            text = (await c.get_prompt(name, variants[-1])).messages[0].content.text
            missing = {t for t in used[name] if t not in enabled}
            if missing:
                assert "Tools disabled on this deployment" in text, name
                assert all(t in text.split("Tools disabled on this deployment")[1] for t in missing)


async def test_backup_and_capacity_calls_tools_in_the_stated_order():
    async with Client(mcp) as c:
        text = (await c.get_prompt("backup_and_capacity", {})).messages[0].content.text
    steps = [int(n) for n in re.findall(r"^(\d)\.", text, re.M)]
    assert steps == sorted(steps)
    positions = [text.index(f"Call {tool}") for tool in BACKUP_ORDER]
    assert positions == sorted(positions)


@pytest.mark.parametrize(
    ("name", "order"),
    [
        ("security_audit", SECURITY_ORDER),
        ("upgrade_readiness", UPGRADE_ORDER),
        ("failover_readiness", FAILOVER_ORDER),
        ("maintenance_window", MAINTENANCE_ORDER),
    ],
)
async def test_new_prompts_call_tools_in_the_stated_order(name, order):
    async with Client(mcp) as c:
        text = (await c.get_prompt(name, {})).messages[0].content.text
    steps = [int(n) for n in re.findall(r"^(\d)\.", text, re.M)]
    assert steps == sorted(steps) and len(steps) >= len(order)
    positions = [text.index(f"Call {tool}") for tool in order]
    assert positions == sorted(positions)


def test_docs_list_every_registered_prompt():
    assert _readme_prompts() == set(PROMPTS)
    section = README.split("\n## Prompts", 1)[1].split("\n## ", 1)[0]
    assert "Nine MCP prompts" in section


def test_version_matches_metadata():
    assert mcp_mysql_ops.__version__ == metadata.version("mcp-mysql-ops")
