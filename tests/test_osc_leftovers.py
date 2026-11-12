"""gh-ost and pt-online-schema-change leftovers: shadow tables and pt_osc_* triggers."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors.schema import osc_leftovers_report
from mcp_mysql_ops.compat import ServerInfo
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

MARIADB106 = ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB")
FLAVORS = [MYSQL57, MYSQL84, MARIADB106, MARIADB118]
IDS = ["mysql57", "mysql84", "mariadb106", "mariadb118"]

SHADOWS = [
    {"TABLE_SCHEMA": "shop", "TABLE_NAME": "_orders_gho", "TABLE_ROWS": 10, "DATA_LENGTH": 4096},
    {"TABLE_SCHEMA": "shop", "TABLE_NAME": "_orders_ghc", "TABLE_ROWS": 0, "DATA_LENGTH": 16384},
    {"TABLE_SCHEMA": "shop", "TABLE_NAME": "_users_new", "TABLE_ROWS": 5, "DATA_LENGTH": 16384},
    {"TABLE_SCHEMA": "shop", "TABLE_NAME": "_not_a_shadow_x", "TABLE_ROWS": 1},
]
TRIGGERS = [
    {
        "TRIGGER_SCHEMA": "shop",
        "TRIGGER_NAME": "pt_osc_shop_users_ins",
        "EVENT_OBJECT_SCHEMA": "shop",
        "EVENT_OBJECT_TABLE": "users",
        "EVENT_MANIPULATION": "INSERT",
    },
    {
        "TRIGGER_SCHEMA": "shop",
        "TRIGGER_NAME": "my_own_trigger",
        "EVENT_OBJECT_SCHEMA": "shop",
        "EVENT_OBJECT_TABLE": "users",
    },
]


def _session(info, tables=(), triggers=()):
    return FakeSession(
        info,
        [
            (r"information_schema\.TRIGGERS", list(triggers)),
            (r"REGEXP '\^_\.\+_\(gho", list(tables)),
        ],
    )


@pytest.mark.parametrize("info", FLAVORS, ids=IDS)
def test_leftovers_become_findings_on_every_flavor(info):
    s = _session(info, SHADOWS, TRIGGERS)
    skipped: list[dict[str, str]] = []
    rep = osc_leftovers_report(s, None, 50, skipped)
    assert skipped == []
    assert rep["shadow_tables"]["count"] == 3  # the name that only looks similar is dropped
    tools_seen = {i["table_name"]: i["likely_tool"] for i in rep["shadow_tables"]["items"]}
    assert tools_seen["_orders_gho"] == "gh-ost" and tools_seen["_users_new"].startswith("pt-")
    assert rep["triggers"]["count"] == 1
    by_id = {f["id"]: f for f in rep["findings"]}
    assert by_id["osc_orphan_shadow_table"]["severity"] == "warning"
    assert by_id["osc_orphan_triggers"]["severity"] == "critical"
    for f in by_id.values():
        assert "ddl_progress" in f["recommendation"]
        assert "metadata lock" in f["recommendation"]
    # only the two catalog SELECTs, schema scoped to user schemas
    assert len(s.queries) == 2
    assert all("information_schema" in sql for sql, _ in s.queries)


@pytest.mark.parametrize("info", FLAVORS, ids=IDS)
def test_clean_server_has_no_findings(info):
    rep = osc_leftovers_report(_session(info), None, 50, [])
    assert rep["findings"] == []
    assert rep["shadow_tables"]["count"] == 0 and rep["triggers"]["count"] == 0


def test_schema_filter_is_a_bound_parameter():
    s = _session(MYSQL84)
    osc_leftovers_report(s, "shop", 50, [])
    assert all(args[-1] == "shop" for _, args in s.queries)
    assert all("shop" not in sql for sql, _ in s.queries)


def test_access_denied_fails_soft():
    denied = pymysql.err.OperationalError(1142, "SELECT command denied to user")
    s = FakeSession(MYSQL84, [(r"information_schema\.TABLES", denied)])
    skipped: list[dict[str, str]] = []
    rep = osc_leftovers_report(s, None, 50, skipped)
    assert rep["available"] is False and "denied" in rep["reason"]
    assert skipped and skipped[0]["check"] == "schema_review.osc_leftovers"


def test_scan_is_bounded_by_the_catalog_guard():
    s = _session(MYSQL84)
    s.schema_scan_limit = 100
    osc_leftovers_report(s, None, 50, [])
    assert all("LIMIT 100" in sql for sql, _ in s.queries)


def test_engine_review_carries_the_findings_for_health_check():
    s = FakeSession(
        MYSQL84,
        [
            (r"information_schema\.TRIGGERS", TRIGGERS),
            (r"REGEXP '\^_\.\+_\(gho", SHADOWS),
            (r"information_schema\.TABLES t", []),
            (r"SHOW GLOBAL VARIABLES", []),
        ],
    )
    ids = {f["id"] for f in tools.engine_review(s)["findings"]}
    assert {"osc_orphan_shadow_table", "osc_orphan_triggers"} <= ids


def test_pure_rule_is_exported_through_advisor():
    out = advisor.review_osc_leftovers(SHADOWS[:1], [])
    assert [f["id"] for f in out["findings"]] == ["osc_orphan_shadow_table"]
