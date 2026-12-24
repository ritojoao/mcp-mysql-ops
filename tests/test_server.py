import re
from pathlib import Path

import pymysql
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from mcp_mysql_ops import server
from mcp_mysql_ops.db import ReadOnlyViolation, Settings
from mcp_mysql_ops.server import mcp

EXPECTED = {
    "explain_finding",
    "server_info",
    "server_status",
    "processlist",
    "connection_summary",
    "long_transactions",
    "lock_waits",
    "top_queries",
    "replication_status",
    "innodb_status",
    "table_sizes",
    "index_sizes",
    "unused_indexes",
    "variables",
    "users",
    "config_review",
    "health_check",
    "schema_review",
    "explain_digest",
    "innodb_metrics",
    "io_hotspots",
    "error_log",
    "binlog_events",
    "memory_usage",
    "query_review",
    "status_sample",
    "workload_sample",
    "ddl_progress",
    "ddl_advice",
    "cluster_status",
    "access_check",
    "deadlock_analysis",
    "index_advice",
    "session_detail",
    "table_detail",
    "list_targets",
    "fleet_overview",
    "config_drift",
    "schema_diff",
    "upgrade_check",
    "client_activity",
    "account_workload",
    "perf_schema_readiness",
    "digest_detail",
    "slow_log",
    "backup_readiness",
    "failover_readiness",
}


async def test_tools_registered_read_only():
    async with Client(mcp) as client:
        listed = await client.list_tools()
    names = {t.name for t in listed}
    assert names == EXPECTED
    assert len(listed) == len(EXPECTED) == 47
    for t in listed:
        assert (
            t.annotations is not None and getattr(t.annotations, "read_only_hint", None) is True
        ), t.name
        assert t.description


README = Path(__file__).resolve().parent.parent / "README.md"


DOCS_TOOLS = README.parent / "docs" / "tools.md"


def _readme_tool_names(path: Path = README) -> set[str]:
    text = path.read_text(encoding="utf-8")
    section = text.split("## Tools", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
    names = re.findall(r"^\|\s*`([a-z_]+)`\s*\|", section, flags=re.M)
    assert len(names) == len(set(names)), "duplicate tool rows in README"
    return set(names)


async def test_readme_tools_table_matches_registered_tools():
    async with Client(mcp) as client:
        listed = await client.list_tools()
    registered = {t.name for t in listed}
    documented = _readme_tool_names()
    assert registered - documented == set(), "tools missing from README"
    assert documented - registered == set(), "README lists tools that do not exist"


async def test_docs_tools_table_matches_registered_tools():
    async with Client(mcp) as client:
        listed = await client.list_tools()
    registered = {t.name for t in listed}
    documented = _readme_tool_names(DOCS_TOOLS)
    assert registered - documented == set(), "tools missing from docs/tools.md"
    assert documented - registered == set(), "docs/tools.md lists tools that do not exist"


async def test_every_tool_is_read_only_and_described():
    async with Client(mcp) as client:
        listed = await client.list_tools()
    for t in listed:
        ann = t.annotations
        assert ann is not None, t.name
        assert ann.read_only_hint is True, t.name
        assert ann.destructive_hint is False, t.name
        assert t.description and t.description.strip(), t.name


async def test_top_queries_rejects_unknown_order():
    async with Client(mcp) as client:
        result = await client.call_tool(
            "top_queries", {"order_by": "drop_table"}, raise_on_error=False
        )
    assert result.is_error


# --- HTTP authentication ------------------------------------------------------------------

import httpx2 as httpx  # noqa: E402

TOKEN = "s3cret-test-token"


@pytest.fixture
def run_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(server.mcp, "run", lambda **kw: calls.append(kw))
    monkeypatch.setattr(server.mcp, "auth", None)
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    return calls


def test_http_non_loopback_without_token_exits(run_calls, capsys):
    with pytest.raises(SystemExit) as exc:
        server.main(["--transport", "http", "--host", "0.0.0.0"])
    assert exc.value.code == 2
    assert "MCP_AUTH_TOKEN" in capsys.readouterr().err
    assert run_calls == []


def test_http_non_loopback_with_token_runs_with_auth(run_calls, monkeypatch, caplog):
    monkeypatch.setenv("MCP_AUTH_TOKEN", TOKEN)
    server.main(["--transport", "http", "--host", "0.0.0.0"])
    assert len(run_calls) == 1 and run_calls[0]["host"] == "0.0.0.0"
    assert server.mcp.auth is not None
    assert TOKEN not in caplog.text


def test_http_non_loopback_with_flag_runs_without_auth(run_calls):
    server.main(["--transport", "http", "--host", "0.0.0.0", "--allow-unauthenticated"])
    assert len(run_calls) == 1
    assert server.mcp.auth is None


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_http_loopback_without_token_runs(run_calls, host):
    server.main(["--transport", "http", "--host", host])
    assert len(run_calls) == 1 and server.mcp.auth is None


def test_stdio_ignores_auth_rules(run_calls):
    server.main(["--transport", "stdio"])
    assert run_calls[0]["transport"] == "stdio"


async def test_http_app_requires_bearer_token(monkeypatch):
    monkeypatch.setattr(server.mcp, "auth", server.build_auth(TOKEN))
    app = server.mcp.http_app()
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "0"},
        },
    }
    headers = {"Accept": "application/json, text/event-stream"}
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as http:
            missing = await http.post("/mcp", json=init, headers=headers)
            wrong = await http.post(
                "/mcp", json=init, headers={**headers, "Authorization": "Bearer nope"}
            )
            ok = await http.post(
                "/mcp", json=init, headers={**headers, "Authorization": f"Bearer {TOKEN}"}
            )
    assert missing.status_code == 401
    assert wrong.status_code == 401
    assert ok.status_code == 200


# --- MCP_ENABLED_TOOLS / MCP_DISABLED_TOOLS --------------------------------------------------


@pytest.fixture
def restore_tools():
    components = dict(server.mcp.local_provider._components)
    removed = set(server._REMOVED)
    yield
    server.mcp.local_provider._components.clear()
    server.mcp.local_provider._components.update(components)
    server._REMOVED.clear()
    server._REMOVED.update(removed)
    server.mcp.instructions = server.build_instructions()


async def _names() -> set[str]:
    async with Client(mcp) as client:
        return {t.name for t in await client.list_tools()}


async def test_default_exposes_every_tool():
    assert server.apply_tool_filter("", "") == []
    assert await _names() == EXPECTED


async def test_disable_list_and_group_shortcut(restore_tools):
    dropped = server.apply_tool_filter(None, "sensitive,table_detail")
    assert set(dropped) == set(server.TOOL_GROUPS["sensitive"]) | {"table_detail"}
    assert await _names() == EXPECTED - set(dropped)


async def test_enable_list_keeps_only_named_tools(restore_tools):
    server.apply_tool_filter("health_check, server_info", None)
    assert await _names() == {"health_check", "server_info"}


async def test_prompts_stay_and_mention_removed_tools(restore_tools):
    server.apply_tool_filter(None, "error_log")
    assert "Tools disabled on this deployment: error_log" in server.replication_lag()


def test_unknown_name_raises_with_valid_names(restore_tools):
    with pytest.raises(ValueError, match="unknown tool.*nope.*Valid tools:.*health_check"):
        server.apply_tool_filter(None, "nope")
    assert server._REMOVED == set()


def test_setting_both_is_an_error(restore_tools):
    with pytest.raises(ValueError, match="only one"):
        server.apply_tool_filter("health_check", "users")


def test_main_exits_2_on_unknown_tool(monkeypatch, restore_tools):
    monkeypatch.setattr(server, "get_settings", lambda: None)
    with pytest.raises(SystemExit) as exc:
        server.main(["--disable-tools", "nope"])
    assert exc.value.code == 2


def test_instruction_blurbs_cover_exactly_the_registered_tools():
    registered = set(server.tool_names())
    assert set(server.TOOL_BLURBS) == registered
    grouped = [n for _, names in server.INSTRUCTION_GROUPS for n in names]
    assert len(grouped) == len(set(grouped)), "tool listed in two instruction groups"
    assert set(grouped) == registered


def test_default_instructions_name_every_tool_health_check_first():
    text = server.mcp.instructions
    assert text == server.build_instructions()
    for name in server.tool_names():
        assert name in text, name
    assert text.index("health_check") < min(
        text.index(n) for n in server.tool_names() if n != "health_check"
    )


def test_disabled_tools_are_not_advertised(restore_tools):
    server.apply_tool_filter(None, "processlist")
    assert "processlist" not in server.mcp.instructions
    assert "health_check" in server.mcp.instructions
    assert server.mcp.instructions.index("health_check") < server.mcp.instructions.index(
        "server_info"
    )


def test_enable_list_instructions_only_name_kept_tools(restore_tools):
    server.apply_tool_filter("health_check, lock_waits", None)
    text = server.mcp.instructions
    assert "lock_waits" in text and "top_queries" not in text and "Storage:" not in text


# span targets themselves, or never touch a database
MULTI_TARGET_TOOLS = {
    "list_targets",
    "fleet_overview",
    "config_drift",
    "schema_diff",
    "explain_finding",
}


async def test_every_tool_but_multi_target_ones_takes_target():
    async with Client(mcp) as client:
        listed = await client.list_tools()
    for t in listed:
        props = t.input_schema.get("properties", {})
        if t.name in MULTI_TARGET_TOOLS:
            assert "target" not in props
        else:
            assert "target" in props, t.name
            assert "target" not in t.input_schema.get("required", []), t.name


# --- error mapping in run() ---------------------------------------------------


def _raising(exc):
    def fake_open(_settings):
        raise exc

    return fake_open


def _err(code, msg):
    return pymysql.err.OperationalError(code, msg)


@pytest.mark.parametrize(
    ("exc", "needle"),
    [
        (
            _err(1045, "Access denied for user 'u'@'h' (using password: YES)"),
            "authentication failed",
        ),
        (_err(1040, "Too many connections"), "too many connections"),
        (_err(1203, "max_user_connections"), "too many connections"),
        (_err(2003, "Can't connect"), "host unreachable"),
        (_err(2002, "Can't connect via socket"), "host unreachable"),
        (_err(3024, "Query execution was interrupted"), "statement timeout"),
        (_err(1969, "Query execution was interrupted"), "statement timeout"),
        (ConnectionRefusedError("refused"), "host unreachable"),
        (_err(2006, "MySQL server has gone away"), "lost after"),
        (_err(2013, "Lost connection"), "lost after"),
    ],
)
def test_run_maps_errors(monkeypatch, exc, needle):
    monkeypatch.setattr(server, "open_session", _raising(exc))
    server.set_settings(Settings(password="hunter2"))
    try:
        with pytest.raises(ToolError, match=needle) as got:
            server.run(lambda s: {})
    finally:
        server.set_settings(None)
    assert "hunter2" not in str(got.value)


@pytest.mark.parametrize("code", [2006, 2013])
def test_map_error_connection_lost_names_code_host_and_attempts(code):
    exc = _err(code, "gone")
    exc.mcp_attempts = 2  # type: ignore[attr-defined]
    text = server.map_error(exc, Settings(host="db1", port=3307))
    assert text.startswith(f"MySQL error {code}: connection to db1:3307 lost after 2 attempt(s)")
    assert "Retry the call." in text


def test_map_error_without_code_returns_plain_text():
    assert server.map_error(ValueError("x"), None) == "x"


def test_map_error_without_settings_names_the_server():
    text = server.map_error(_err(2006, "gone"), None)
    assert "connection to the server lost after 1 attempt(s)" in text


def test_run_reports_attempts(monkeypatch):
    exc = _err(2003, "refused")
    exc.mcp_attempts = 3  # type: ignore[attr-defined]
    monkeypatch.setattr(server, "open_session", _raising(exc))
    server.set_settings(Settings())
    try:
        with pytest.raises(ToolError, match="after 3 attempt"):
            server.run(lambda s: {})
    finally:
        server.set_settings(None)


def test_run_passes_read_only_violation_through(monkeypatch):
    monkeypatch.setattr(server, "open_session", _raising(ReadOnlyViolation("blocked: DROP")))
    server.set_settings(Settings())
    try:
        with pytest.raises(ReadOnlyViolation):
            server.run(lambda s: {})
    finally:
        server.set_settings(None)
