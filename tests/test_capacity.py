"""table_sizes capacity=true and the capacity rules: 5.7, 8.4 and MariaDB, bounded and honest."""

from __future__ import annotations

from datetime import datetime

import pymysql

from mcp_mysql_ops import tools
from mcp_mysql_ops.rules import catalog
from mcp_mysql_ops.rules.schema import capacity_findings

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

GIB = 1024**3
NOW = datetime(2026, 11, 12, 12, 0, 0)


def _size(name, data, free=0):
    return {
        "table_schema": "app",
        "table_name": name,
        "engine": "InnoDB",
        "row_format": "Dynamic",
        "rows_estimate": 1000,
        "data_bytes": data,
        "index_bytes": data // 10,
        "free_bytes": free,
        "total_bytes": data + data // 10,
        "update_time": None,
    }


TABLES = [_size("events", 9 * GIB, 3 * GIB), _size("users", 1 * GIB)]
DENIED = pymysql.err.OperationalError(1142, "SELECT command denied")


def _session(info, *, files=None, stats=None, disks=None, tables=TABLES, datadir="/var/lib/mysql/"):
    resp = [
        (r"SELECT NOW\(\)", [{"n": NOW}]),
        (
            r"SUM\(DATA_LENGTH\)",
            [{"data_bytes": 10 * GIB, "index_bytes": GIB, "free_bytes": 3 * GIB, "table_count": 2}],
        ),
        (
            r"LEFT JOIN information_schema\.COLUMNS",
            [
                {
                    "table_schema": "app",
                    "table_name": "events",
                    "next_value": 3_000_000_000,
                    "create_time": datetime(2026, 10, 12, 12, 0, 0),
                    "column_name": "id",
                    "column_type": "int unsigned",
                },
                {
                    "table_schema": "app",
                    "table_name": "users",
                    "next_value": 5,
                    "create_time": datetime(2026, 11, 2, 12, 0, 0),
                    "column_name": None,
                    "column_type": None,
                },
            ],
        ),
        (
            r"mysql\.innodb_table_stats",
            stats
            if stats is not None
            else [
                {
                    "database_name": "app",
                    "table_name": "events",
                    "last_update": datetime(2026, 11, 2, 12, 0, 0),
                }
            ],
        ),
        (
            r"information_schema\.FILES",
            files
            if files is not None
            else [
                {
                    "tablespace": "app/events",
                    "file_name": "./app/events.ibd",
                    "total_extents": 100,
                    "free_extents": 40,
                    "extent_size": 1048576,
                }
            ],
        ),
        (r"information_schema\.DISKS", disks if disks is not None else DENIED),
        (r"SHOW GLOBAL VARIABLES", [{"Variable_name": "datadir", "Value": datadir}]),
        (r"ENGINE AS engine", tables),
    ]
    return FakeSession(info, resp)


def test_mysql84_capacity_block():
    s = _session(MYSQL84)
    out = tools.table_sizes(s, capacity=True)["capacity"]
    events = out["tables"][0]
    assert events["share_of_data_pct"] == 90.0 and out["reclaimable_bytes"] == 3 * GIB
    assert events["auto_increment"]["headroom_pct"] == 30.2
    assert events["stats_age_days"] == 10.0
    assert out["tablespaces"][0]["free_bytes"] == 40 * 1048576
    assert out["days_to_full"] is None and "no SQL view" in out["days_to_full_note"]
    assert out["datadir_free_bytes"] is None


def test_default_table_sizes_has_no_capacity_block():
    out = tools.table_sizes(_session(MYSQL84))
    assert "capacity" not in out


def test_mysql57_skips_8_only_parts_without_failing():
    s = _session(MYSQL57)
    out = tools.table_sizes(s, capacity=True)["capacity"]
    assert out["available"] is True and out["tablespaces"]["available"] is False
    assert any(c["check"] == "stats_age" for c in out["skipped_checks"])
    assert "stats_age_days" not in out["tables"][0]
    assert not any("innodb_table_stats" in q or "FILES" in q for q, _ in s.queries)


def test_mariadb_days_to_full_from_disks():
    disks = [
        {"Path": "/", "Total": 100, "Used": 90, "Available": 10},
        {"Path": "/var/lib/mysql", "Total": 10**9, "Used": 0, "Available": 10**8},
    ]
    s = _session(MARIADB118, disks=disks)
    out = tools.table_sizes(s, capacity=True)["capacity"]
    assert out["datadir_free_bytes"] == 10**8 * 1024
    assert out["days_to_full"] is not None and out["days_to_full"] > 0


def test_days_to_full_ignores_mount_that_only_shares_a_string_prefix():
    disks = [
        {"Path": "/", "Total": 1000, "Used": 100, "Available": 900},
        {"Path": "/var", "Total": 10, "Used": 9, "Available": 1},
    ]
    s = _session(MARIADB118, disks=disks, datadir="/var2/lib/mysql/")
    out = tools.table_sizes(s, capacity=True)["capacity"]
    assert out["datadir_free_bytes"] == 900 * 1024


def test_days_to_full_matches_mount_on_path_boundary():
    disks = [
        {"Path": "/", "Total": 1000, "Used": 100, "Available": 900},
        {"Path": "/var/", "Total": 10, "Used": 9, "Available": 1},
        {"Path": "/var/lib", "Total": 10, "Used": 5, "Available": 5},
    ]
    s = _session(MARIADB118, disks=disks, datadir="/var/lib/mysql/")
    out = tools.table_sizes(s, capacity=True)["capacity"]
    assert out["datadir_free_bytes"] == 5 * 1024


def test_mariadb_without_disks_plugin_says_so():
    out = tools.table_sizes(_session(MARIADB118), capacity=True)["capacity"]
    assert out["days_to_full"] is None and "DISKS" in out["days_to_full_note"]


def test_capacity_queries_are_bounded_and_read_only():
    s = _session(MYSQL84)
    tools.table_sizes(s, capacity=True)
    sqls = [q for q, _ in s.queries]
    assert all(q.lstrip().upper().startswith(("SELECT", "SHOW")) for q in sqls)
    assert any("LIMIT 10" in q for q in sqls if "FILES" in q)


def test_findings_fire_and_are_cataloged():
    out = tools.table_sizes(_session(MYSQL84), capacity=True)["capacity"]
    findings = capacity_findings(out, [])
    ids = {f["id"] for f in findings}
    assert ids == {"capacity_top_table_dominates", "capacity_free_space_reclaimable"}
    for f in findings:
        assert f["id"] in catalog.CATALOG
        assert "PERSIST" not in f["recommendation"] and "INVISIBLE" not in f["recommendation"]


def test_small_or_balanced_data_is_quiet():
    tables = [_size("a", 10 * 1024**2), _size("b", 1024**2)]
    out = tools.table_sizes(_session(MYSQL84, tables=tables), capacity=True)["capacity"]
    out["total_data_bytes"] = 11 * 1024**2
    assert capacity_findings(out, []) == []
    skipped: list = []
    assert capacity_findings({"available": False, "reason": "timeout"}, skipped) == []
    assert skipped[0]["check"] == "capacity"


def test_health_check_capacity_is_opt_in():
    assert "capacity" in tools.HEALTH_SECTIONS and "capacity" in tools.OPT_IN_HEALTH_SECTIONS
