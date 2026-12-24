"""Every registered tool must degrade, never raise, for accounts with almost no privileges.

The two accounts are created by this fixture as root on the throwaway container (never by the
server). One has only USAGE (no PROCESS, no SELECT anywhere); the other only SELECT on
performance_schema.
"""

from __future__ import annotations

import json

import pytest
from fastmcp import Client

from mcp_mysql_ops import server
from mcp_mysql_ops.db import Settings

from .conftest import HOST, PORT

pytestmark = pytest.mark.integration

PASSWORD = "lowpriv-secret-test-only"
USERS = {
    "lp_usage": None,  # USAGE only
    "lp_perfschema": "performance_schema.*",  # SELECT only on performance_schema
}


@pytest.fixture(scope="module")
def low_users(root):
    def drop():
        with root.cursor() as c:
            for u in USERS:
                c.execute(f"DROP USER IF EXISTS '{u}'@'%'")

    drop()
    try:
        with root.cursor() as c:
            for user, scope in USERS.items():
                c.execute(f"CREATE USER '{user}'@'%' IDENTIFIED BY '{PASSWORD}'")
                if scope:
                    c.execute(f"GRANT SELECT ON {scope} TO '{user}'@'%'")
                else:
                    c.execute(f"GRANT USAGE ON *.* TO '{user}'@'%'")
        yield {u: Settings(host=HOST, port=PORT, user=u, password=PASSWORD) for u in USERS}
    finally:
        drop()


def _args(props: dict) -> dict:
    args: dict = {}
    if "schema" in props:
        args["schema"] = "opsdb"
    if "digest" in props:
        args = {"digest": "0" * 64}
    if "pid" in props:
        args = {"pid": 1}
    if "table" in props:
        args = {"schema": "opsdb", "table": "orders"}
    if "interval_seconds" in props:
        args = {"interval_seconds": 1}
    if "target_a" in props:
        args = {"target_a": "default", "target_b": "default", "schema": "opsdb"}
    if "code" in props:
        args = {"code": "config_sync_binlog"}
    if "operation" in props:
        args = {**args, "operation": "add_index"}
    return args


def _degraded_or_data(name: str, data: object) -> None:
    assert isinstance(data, dict), (name, data)
    blob = json.dumps(data, default=str)
    assert PASSWORD not in blob, name


@pytest.mark.parametrize("user", list(USERS))
async def test_every_tool_degrades_instead_of_raising(low_users, user):
    server.set_settings(low_users[user])
    failures = []
    try:
        async with Client(server.mcp) as client:
            listed = await client.list_tools()
            assert listed
            for t in listed:
                props = t.input_schema.get("properties") or {}
                res = await client.call_tool(t.name, _args(props), raise_on_error=False)
                if t.name == "config_drift":  # one target only: nothing to compare
                    assert res.is_error
                    assert "needs at least two different targets" in res.content[0].text
                    continue
                if res.is_error:
                    text = " ".join(getattr(c, "text", str(c)) for c in res.content)
                    failures.append(f"{t.name}: {text[:160]}")
                    continue
                _degraded_or_data(t.name, res.structured_content)
                if t.name == "health_check":
                    assert "overall" in res.structured_content
                    assert "skipped_checks" in res.structured_content
    finally:
        server.set_settings(None)
    assert not failures, chr(10).join(failures)


@pytest.mark.parametrize("user", list(USERS))
async def test_health_check_reports_skipped_checks(low_users, user):
    server.set_settings(low_users[user])
    try:
        async with Client(server.mcp) as client:
            res = await client.call_tool("health_check", {}, raise_on_error=False)
    finally:
        server.set_settings(None)
    assert not res.is_error, res.content
    out = res.structured_content
    assert out["overall"] in ("ok", "warning", "critical", "unknown")
    assert isinstance(out["skipped_checks"], list)


async def test_1045_error_text_carries_no_password(root):
    bad = Settings(host=HOST, port=PORT, user="lp_nobody", password=PASSWORD)
    server.set_settings(bad)
    try:
        async with Client(server.mcp) as client:
            res = await client.call_tool("server_info", {}, raise_on_error=False)
    finally:
        server.set_settings(None)
    assert res.is_error
    text = " ".join(getattr(c, "text", str(c)) for c in res.content)
    assert "1045" in text and "lp_nobody" in text
    assert PASSWORD not in text
