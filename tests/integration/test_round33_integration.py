"""Round 33: failover_readiness against a live source and replica (WITH_REPLICA=1), plus the
round 32 prompts. Fail-soft: every key is present and nothing raises, on MySQL and MariaDB."""

from __future__ import annotations

import asyncio
from dataclasses import replace

import pytest
from fastmcp import Client

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session
from mcp_mysql_ops.server import mcp

pytestmark = pytest.mark.integration

TOP_KEYS = {"flavor", "version", "limits", "role", "candidates", "findings"}


@pytest.fixture
def monitor_with_replica_grants(root, monitor_settings):
    """The monitor account plus the privileges the source-side probes need, granted explicitly
    (SHOW REPLICAS needs REPLICATION SLAVE; MariaDB SHOW SLAVE HOSTS needs REPLICATION MASTER
    ADMIN) and revoked afterwards."""
    with root.cursor() as c:
        c.execute("SELECT VERSION()")
        row = c.fetchone()
        maria = (
            "mariadb" in str(next(iter(row.values())) if isinstance(row, dict) else row[0]).lower()
        )
        priv = "REPLICATION MASTER ADMIN" if maria else "REPLICATION SLAVE"
        c.execute(f"GRANT {priv} ON *.* TO 'mcp_monitor'@'%'")
    try:
        yield monitor_settings
    finally:
        with root.cursor() as c:
            c.execute(f"REVOKE {priv} ON *.* FROM 'mcp_monitor'@'%'")


def _need_replica(replica_settings):
    if replica_settings is None:
        pytest.skip("WITH_REPLICA=1 not set")


def _codes(out):
    return {f["id"] for f in out["findings"]}


def _check_findings(out):
    for f in out["findings"]:
        assert f["id"].startswith("failover_"), f
        assert f.get("severity") in {"critical", "warning", "info"}, f


def test_failover_readiness_on_source_discovers_and_ranks(
    monitor_with_replica_grants, replica_settings
):
    _need_replica(replica_settings)
    settings = replace(monitor_with_replica_grants, targets={"replica": replica_settings})
    with open_session(settings) as s:
        out = tools.failover_readiness(s, settings=settings)
    assert TOP_KEYS <= set(out), out
    assert out["role"] == "source"
    d = out["discovery"]
    assert d["reported_replicas"] + d["binlog_dump_hosts"] >= 1, out
    assert len(out["candidates"]) == 1, out
    cand = out["candidates"][0]
    assert cand["name"] == "replica" and cand["rank"] == 1
    assert "eligible" in cand and "blockers" in cand and "warnings" in cand
    # The harness replica binlogs its own bootstrap statements, so it may legitimately carry
    # errant transactions (MySQL 8.4 reports 5). Assert the finding matches the measured gap
    # instead of assuming a clean replica.
    errant = (cand.get("gap") or {}).get("errant")
    flagged = any("errant" in c for c in _codes(out))
    assert flagged == bool(errant), (errant, _codes(out))
    _check_findings(out)


def test_failover_readiness_on_source_without_targets_is_fail_soft(
    monitor_with_replica_grants, replica_settings
):
    _need_replica(replica_settings)
    with open_session(monitor_with_replica_grants) as s:
        out = tools.failover_readiness(s, settings=monitor_with_replica_grants)
    assert out["role"] == "source"
    assert out["candidates"] == []
    d = out["discovery"]
    assert d["reported_replicas"] + d["binlog_dump_hosts"] >= 1, out
    assert out.get("note")
    _check_findings(out)


def test_failover_readiness_on_replica_alone(replica_settings):
    _need_replica(replica_settings)
    with open_session(replica_settings) as s:
        out = tools.failover_readiness(s)
        maria = s.info.is_mariadb
    assert TOP_KEYS <= set(out), out
    assert out["role"] == "replica"
    assert out["candidates"][0]["rank"] == 1
    assert out["note"]
    _check_findings(out)
    assert out["flavor"] == ("mariadb" if maria else "mysql")


def test_failover_readiness_standalone_source(root_settings, replica_settings):
    # no replica attached to this server's own view is not testable here: on a plain server the
    # tool must still return the standalone shape. Covered only without WITH_REPLICA.
    if replica_settings is not None:
        pytest.skip("topology has a replica")
    with open_session(root_settings) as s:
        out = tools.failover_readiness(s, settings=root_settings)
    assert out["role"] == "standalone" and out["available"] is False


def test_round32_prompts_render():
    async def go():
        async with Client(mcp) as c:
            names = {p.name for p in await c.list_prompts()}
            assert {"failover_readiness", "maintenance_window"} <= names
            for n in ("failover_readiness", "maintenance_window"):
                res = await c.get_prompt(n, {})
                text = res.messages[0].content.text
                assert ("failover_readiness" if n == "failover_readiness" else "ddl_advice") in text

    asyncio.run(go())


def test_failover_readiness_low_privilege_monitor_degrades(monitor_settings, replica_settings):
    """Without REPLICATION SLAVE the source probes are reported unavailable, nothing raises."""
    _need_replica(replica_settings)
    with open_session(monitor_settings) as s:
        out = tools.failover_readiness(s, settings=monitor_settings)
    assert isinstance(out, dict) and TOP_KEYS <= set(out), out
    assert out["role"] in {"source", "standalone"}
    _check_findings(out)
