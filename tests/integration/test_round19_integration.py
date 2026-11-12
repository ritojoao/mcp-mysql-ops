"""Round 18/19 features against a live server: backup readiness, status counters, schema diff,
transaction health, optimizer rules, version lifecycle and relay space."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.collectors.schema import read_schema_snapshot
from mcp_mysql_ops.db import open_session
from mcp_mysql_ops.rules import catalog
from mcp_mysql_ops.rules.schema import diff_schema_snapshots

pytestmark = pytest.mark.integration

SCHEMA_A = "r19_diff_a"
SCHEMA_B = "r19_diff_b"


def test_backup_readiness_fields(monitor_settings):
    with open_session(monitor_settings) as s:
        rep = tools.backup_readiness(s)
    assert rep["log_bin"] in (True, False)
    assert set(rep["retention"]) >= {"days", "variable", "auto_purge"}
    assert isinstance(rep["retention"]["auto_purge"], bool)
    assert set(rep["durability"]) >= {"sync_binlog", "innodb_flush_log_at_trx_commit"}
    lock = rep["backup_lock"]
    assert set(lock) >= {"available", "mechanisms"} and isinstance(lock["mechanisms"], list)
    assert lock["available"] is bool(lock["mechanisms"])
    for f in rep["findings"]:
        assert f["id"] in catalog.CATALOG, f["id"]
    assert not [x for x in rep["skipped_checks"] if "variables" in x["check"]], rep[
        "skipped_checks"
    ]


def test_health_check_status_counter_pack_runs(monitor_settings):
    with open_session(monitor_settings) as s:
        report = tools.health_check(s, budget_seconds=0)
    ids = {f["id"] for f in report["findings"]}
    assert ids, "a live server always has at least one finding or info"
    unknown = {i for i in ids if i not in catalog.CATALOG and not i.startswith(("query_",))}
    dynamic = {i for i in unknown if i.startswith(("config_drift_", "replication_"))}
    assert not (unknown - dynamic), unknown - dynamic
    assert not [f for f in report["findings"] if f["id"].endswith("_error")], ids
    server = report["server"]
    assert server["version"]


def test_config_review_status_transaction_optimizer_and_lifecycle(monitor_settings):
    with open_session(monitor_settings) as s:
        rep = tools.config_review(s)
        info = tools.server_info(s)
        tx = tools.innodb_metrics(s)
    checked = set(rep["checked_rules"])
    assert "version_lifecycle" in checked, checked
    assert checked & {"optimizer_flag_disabled", "mariadb_optimizer_non_default"}, checked
    for f in rep["findings"]:
        assert f["id"] in catalog.CATALOG or f["id"].startswith("config_drift_"), f["id"]
    assert info["support_status"]["status"] in {"lts", "innovation", "eol", "unknown"}
    assert info["support_status"]["series"].count(".") == 1
    ids = {f["id"] for f in rep["findings"]}
    if info["support_status"]["series"] in {"5.7", "8.0"}:  # MySQL series past end of life
        assert info["support_status"]["status"] == "eol", info["support_status"]
        assert "version_eol" in ids
    else:  # the other images under test are supported LTS series
        assert info["support_status"]["status"] == "lts", info["support_status"]
        assert not ids & {"version_eol", "version_innovation"}
    section = tx.get("transactions")
    assert section is not None or "transactions" in tx.get("errors", {}), tx.keys()
    if section is not None:
        assert "commits" in section or "available" in section, section


def test_schema_diff_between_two_schemas(root, root_settings):
    ddl = {
        SCHEMA_A: [
            "CREATE TABLE {s}.same (id INT PRIMARY KEY, v VARCHAR(10), KEY idx_v (v))",
            "CREATE TABLE {s}.only_a (id INT PRIMARY KEY)",
            "CREATE TABLE {s}.changed (id INT PRIMARY KEY, c VARCHAR(10))",
        ],
        SCHEMA_B: [
            "CREATE TABLE {s}.same (id INT PRIMARY KEY, v VARCHAR(10), KEY idx_v (v))",
            "CREATE TABLE {s}.changed (id INT PRIMARY KEY, c VARCHAR(20), d INT)",
        ],
    }
    try:
        with root.cursor() as c:
            for schema, statements in ddl.items():
                c.execute(f"DROP DATABASE IF EXISTS {schema}")
                c.execute(f"CREATE DATABASE {schema}")
                for stmt in statements:
                    c.execute(stmt.format(s=schema))
        with open_session(root_settings) as s:
            snap_a = read_schema_snapshot(s, SCHEMA_A)
            snap_b = read_schema_snapshot(s, SCHEMA_B)

        def strip(snap, schema):
            out = {}
            for key, rows in snap.items():
                if isinstance(rows, list):
                    out[key] = [
                        {**r, "table": r["table"].replace(f"{schema}.", "", 1)}
                        if isinstance(r, dict) and "table" in r
                        else r
                        for r in rows
                    ]
                else:
                    out[key] = rows
            return out

        diff = diff_schema_snapshots(strip(snap_a, SCHEMA_A), strip(snap_b, SCHEMA_B))
        assert diff["identical"] is False
        assert diff["tables_compared"] == 2
        assert diff["counts"]["tables_only_in_a"] == 1 and diff["counts"]["tables_only_in_b"] == 0
        kinds = {(c["column"], c["kind"]) for c in diff["column_differences"]}
        assert ("d", "only_in_b") in kinds and ("c", "different") in kinds, diff[
            "column_differences"
        ]
        same_vs_same = diff_schema_snapshots(strip(snap_a, SCHEMA_A), strip(snap_a, SCHEMA_A))
        assert same_vs_same["identical"] is True
    finally:
        with root.cursor() as c:
            for schema in ddl:
                c.execute(f"DROP DATABASE IF EXISTS {schema}")


def test_replication_status_on_standalone_has_no_relay_block(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.replication_status(s)
    if not (out.get("replica") or {}).get("channels"):
        assert "relay" not in out


def test_replication_status_relay_block_on_replica(replica_settings):
    if replica_settings is None:
        pytest.skip("no replica container (WITH_REPLICA=1)")
    with open_session(replica_settings) as s:
        out = tools.replication_status(s)
    channels = (out.get("replica") or {}).get("channels") or []
    if not channels:
        pytest.skip("replica is not replicating yet")
    relay = out["relay"]
    assert relay["relay_log_purge"] in (True, False, None)
    assert len(relay["channels"]) == len(channels)
    assert relay["channels"][0]["relay_log_space"] is not None
