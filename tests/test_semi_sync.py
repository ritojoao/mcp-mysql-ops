"""Semi-synchronous replication health: collector block, rules, health_check wiring."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors.replication import SEMI_SYNC_STATUS_SQL, build_semi_sync
from mcp_mysql_ops.db import check_read_only
from tests.fakes import MARIADB118, MYSQL57, MYSQL84

S84_VARS = {
    "rpl_semi_sync_source_enabled": "ON",
    "rpl_semi_sync_source_timeout": "5000",
    "rpl_semi_sync_source_wait_point": "AFTER_SYNC",
    "rpl_semi_sync_source_wait_for_replica_count": "1",
}
S84_STATUS = {
    "Rpl_semi_sync_source_status": "ON",
    "Rpl_semi_sync_source_clients": "1",
    "Rpl_semi_sync_source_yes_tx": "5000",
    "Rpl_semi_sync_source_no_tx": "0",
}
LEGACY_VARS = {
    "rpl_semi_sync_master_enabled": "ON",
    "rpl_semi_sync_master_timeout": "10000",
    "rpl_semi_sync_master_wait_point": "AFTER_COMMIT",
}
LEGACY_STATUS = {
    "Rpl_semi_sync_master_status": "ON",
    "Rpl_semi_sync_master_clients": "2",
    "Rpl_semi_sync_master_yes_tx": "100",
    "Rpl_semi_sync_master_no_tx": "1",
}


def _ids(findings):
    return {f["id"] for f in findings}


def _block(variables, status):
    return build_semi_sync(variables, status)


def test_mysql_84_names():
    b = _block(S84_VARS, S84_STATUS)
    assert b == {
        "plugin_loaded": True,
        "enabled": True,
        "replica_enabled": False,
        "status": "ON",
        "clients": 1,
        "yes_tx": 5000,
        "no_tx": 0,
        "timeout_ms": 5000,
        "wait_point": "AFTER_SYNC",
        "wait_for_count": 1,
    }
    assert advisor.semi_sync_findings(b) == []


def test_legacy_57_names_and_after_commit():
    b = _block(LEGACY_VARS, LEGACY_STATUS)
    assert b["enabled"] and b["clients"] == 2 and b["timeout_ms"] == 10000
    assert b["wait_point"] == "AFTER_COMMIT"
    assert _ids(advisor.semi_sync_findings(b)) == {"semi_sync_wait_point_after_commit"}


def test_mariadb_builtin_semi_sync_with_replica_side_flag():
    b = _block(
        {
            "rpl_semi_sync_master_enabled": "ON",
            "rpl_semi_sync_slave_enabled": "ON",
            "rpl_semi_sync_master_timeout": "10",
            "rpl_semi_sync_master_wait_point": "AFTER_SYNC",
        },
        {"Rpl_semi_sync_master_status": "ON", "Rpl_semi_sync_master_clients": "1"},
    )
    assert b["enabled"] and b["replica_enabled"] and b["wait_for_count"] is None
    assert advisor.semi_sync_findings(b) == []


def test_absent_plugin_is_disabled_without_findings():
    b = _block({}, {})
    assert b["plugin_loaded"] is False and b["enabled"] is False and b["status"] is None
    assert advisor.semi_sync_findings(b) == []


def test_enabled_variable_off_gives_no_findings_even_with_status_off():
    b = _block({"rpl_semi_sync_source_enabled": "OFF"}, {"Rpl_semi_sync_source_status": "OFF"})
    assert b["enabled"] is False
    assert advisor.semi_sync_findings(b) == []


def test_fell_back_async_is_critical_and_no_replicas_warns():
    b = _block(
        S84_VARS,
        {**S84_STATUS, "Rpl_semi_sync_source_status": "OFF", "Rpl_semi_sync_source_clients": "0"},
    )
    found = {f["id"]: f for f in advisor.semi_sync_findings(b)}
    assert found["semi_sync_fell_back_async"]["severity"] == "critical"
    assert found["semi_sync_no_replicas"]["severity"] == "warning"


def test_wait_for_count_greater_than_clients():
    v = {**S84_VARS, "rpl_semi_sync_source_wait_for_replica_count": "2"}
    b = _block(v, S84_STATUS)
    assert _ids(advisor.semi_sync_findings(b)) == {"semi_sync_no_replicas"}


@pytest.mark.parametrize(
    ("yes_tx", "no_tx", "expected"),
    [
        (990, 9, False),  # under 1000 transactions: ratio is noise
        (900, 100, True),  # 10%
        (99000, 1000, False),  # exactly 1%
        (98000, 2000, True),
    ],
)
def test_no_tx_ratio_threshold(yes_tx, no_tx, expected):
    st = {
        **S84_STATUS,
        "Rpl_semi_sync_source_yes_tx": str(yes_tx),
        "Rpl_semi_sync_source_no_tx": str(no_tx),
    }
    ids = _ids(advisor.semi_sync_findings(_block(S84_VARS, st)))
    assert ("semi_sync_no_tx_high" in ids) is expected


def test_timeout_high_is_info_only_above_10s():
    low = _block({**S84_VARS, "rpl_semi_sync_source_timeout": "10000"}, S84_STATUS)
    high = _block({**S84_VARS, "rpl_semi_sync_source_timeout": "30000"}, S84_STATUS)
    assert advisor.semi_sync_findings(low) == []
    (f,) = advisor.semi_sync_findings(high)
    assert f["id"] == "semi_sync_timeout_high" and f["severity"] == "info"


def _replication(profile_index_variables, status, info):
    from tests.fakes import FakeSession

    var_rows = [{"Variable_name": k, "Value": v} for k, v in profile_index_variables.items()]
    st_rows = [{"Variable_name": k, "Value": v} for k, v in status.items()]
    return FakeSession(
        info,
        [
            (r"SHOW GLOBAL STATUS LIKE 'Rpl_semi_sync%'", st_rows),
            (r"SHOW GLOBAL VARIABLES", var_rows),
            (r"SHOW (ALL )?(REPLICAS?|SLAVES?) STATUS", []),
            (r"SHOW (BINARY LOG|BINLOG|MASTER) STATUS", []),
            (r"SHOW (REPLICAS|REPLICA HOSTS|SLAVE HOSTS)", []),
            (r"SHOW BINARY LOGS", []),
            (r"replication_", []),
        ],
    )


@pytest.mark.parametrize(
    ("info", "variables", "status", "key"),
    [
        (MYSQL84, S84_VARS, S84_STATUS, "source"),
        (MYSQL57, LEGACY_VARS, LEGACY_STATUS, "master"),
        (MARIADB118, LEGACY_VARS, LEGACY_STATUS, "master"),
    ],
)
def test_replication_status_semi_sync_block_and_fixed_sql(info, variables, status, key):
    s = _replication(variables, status, info)
    out = tools.replication_status(s)
    block = out["semi_sync"]
    assert block["enabled"] is True and block["status"] == "ON"
    assert set(block) >= {
        "enabled",
        "status",
        "clients",
        "yes_tx",
        "no_tx",
        "timeout_ms",
        "wait_point",
    }
    assert s.sql_seen(r"SHOW GLOBAL STATUS LIKE 'Rpl_semi_sync%'") == [SEMI_SYNC_STATUS_SQL]
    for sql, _ in s.queries:
        check_read_only(sql)


def test_replication_status_absent_plugin():
    s = _replication({"server_id": "1"}, {}, MYSQL84)
    out = tools.replication_status(s)
    assert out["semi_sync"]["enabled"] is False
    assert advisor.semi_sync_findings(out["semi_sync"]) == []


def test_status_query_error_is_recorded_not_raised():
    import pymysql

    from tests.fakes import FakeSession

    s = FakeSession(
        MYSQL84,
        [
            (r"Rpl_semi_sync", pymysql.err.OperationalError(1227, "denied")),
            (r".", []),
        ],
    )
    out = tools.replication_status(s)
    assert out["semi_sync"]["available"] is False  # access denied: not visible, not a failure
    assert advisor.semi_sync_findings(out["semi_sync"]) == []
    s = FakeSession(
        MYSQL84,
        [(r"Rpl_semi_sync", pymysql.err.OperationalError(1064, "syntax")), (r".", [])],
    )
    assert "semi_sync" in tools.replication_status(s)["errors"]


def test_health_check_reports_fallback_from_replication_section():
    s = _replication(
        S84_VARS,
        {**S84_STATUS, "Rpl_semi_sync_source_status": "OFF", "Rpl_semi_sync_source_clients": "0"},
        MYSQL84,
    )
    report = advisor.evaluate_health(
        {
            "info": MYSQL84,
            "variables": {},
            "replication": tools.replication_status(s),
        }
    )
    ids = {f["id"]: f["severity"] for f in report["findings"]}
    assert ids["semi_sync_fell_back_async"] == "critical"
    assert report["overall"] == "critical"
