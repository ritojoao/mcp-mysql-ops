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
}


async def test_tools_registered_read_only():
    async with Client(mcp) as client:
        listed = await client.list_tools()
    names = {t.name for t in listed}
    assert names == EXPECTED
    for t in listed:
        assert t.annotations is not None and getattr(t.annotations, "read_only_hint", None) is True, t.name
        assert t.description


async def test_top_queries_rejects_unknown_order():
    async with Client(mcp) as client:
        result = await client.call_tool(
            "top_queries", {"order_by": "drop_table"}, raise_on_error=False
        )
    assert result.is_error
