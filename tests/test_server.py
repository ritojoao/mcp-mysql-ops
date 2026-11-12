from fastmcp import Client

from mcp_mysql_ops.server import mcp

EXPECTED = {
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
    "memory_usage",
    "query_review",
}


async def test_tools_registered_read_only():
    async with Client(mcp) as client:
        listed = await client.list_tools()
    names = {t.name for t in listed}
    assert names == EXPECTED
    assert len(listed) == len(EXPECTED) == 23
    for t in listed:
        assert (
            t.annotations is not None and getattr(t.annotations, "read_only_hint", None) is True
        ), t.name
        assert t.description


async def test_top_queries_rejects_unknown_order():
    async with Client(mcp) as client:
        result = await client.call_tool(
            "top_queries", {"order_by": "drop_table"}, raise_on_error=False
        )
    assert result.is_error


# --- HTTP authentication ------------------------------------------------------------------

import httpx2 as httpx  # noqa: E402
import pytest  # noqa: E402

from mcp_mysql_ops import server  # noqa: E402

TOKEN = "s3cret-test-token"


@pytest.fixture
def run_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(server.mcp, "run", lambda **kw: calls.append(kw))
    monkeypatch.setattr(server.mcp, "auth", None)
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    return calls


def test_http_non_loopback_without_token_exits(run_calls):
    with pytest.raises(SystemExit) as exc:
        server.main(["--transport", "http", "--host", "0.0.0.0"])
    assert "MCP_AUTH_TOKEN" in str(exc.value)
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
