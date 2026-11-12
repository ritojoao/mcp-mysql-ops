"""Replication and binlog filter review: pure merge, rules and replication_status wiring."""

from __future__ import annotations

from mcp_mysql_ops import tools
from mcp_mysql_ops.collectors.replication import filter_values
from mcp_mysql_ops.rules.catalog import CATALOG

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

APPLIER_EMPTY = [
    ("replication_connection_status", []),
    ("replication_applier_status_by_coordinator", []),
    ("replication_applier_status_by_worker", []),
]


def _vars(**v):
    return ("SHOW GLOBAL VARIABLES", [{"Variable_name": k, "Value": val} for k, val in v.items()])


def _session(info, replica_rows, binlog_row=None, extra=(), **variables):
    return FakeSession(
        info,
        [
            ("SHOW (ALL )?(REPLICAS?|SLAVES?) STATUS", replica_rows),
            ("SHOW BINARY LOGS|SHOW BINLOG", []),
            ("SHOW BINARY LOG STATUS|SHOW MASTER STATUS", [binlog_row] if binlog_row else []),
            ("SHOW (REPLICAS|REPLICA HOSTS|SLAVE HOSTS)", []),
            *extra,
            *APPLIER_EMPTY,
            _vars(**variables),
        ],
    )


def _codes(res):
    return {f["id"] for f in res["filters"]["findings"]}


def test_filter_values_merge_channels_variables_and_binlog():
    vals = filter_values(
        [{"Replicate_Do_DB": "a,b"}, {"Replicate_Do_DB": "b,c", "Replicate_Wild_Do_Table": "x.%"}],
        {"replicate_ignore_db": "z"},
        {"Binlog_Do_DB": "shop", "Binlog_Ignore_DB": ""},
    )
    assert vals["replicate_do_db"] == "a,b,c"
    assert vals["replicate_wild_do_table"] == "x.%"
    assert vals["replicate_ignore_db"] == "z"
    assert vals["binlog_do_db"] == "shop" and vals["binlog_ignore_db"] == ""


def test_filter_values_empty():
    assert not any(filter_values([], {}, None).values())


def test_mysql57_statement_filter_flagged():
    s = _session(
        MYSQL57,
        [{"Slave_IO_Running": "Yes", "Slave_SQL_Running": "Yes", "Replicate_Do_DB": "shop"}],
        binlog_format="STATEMENT",
        log_bin="ON",
    )
    res = tools.replication_status(s)
    assert res["filters"]["configured"] is True
    assert "replication_filter_statement_based" in _codes(res)
    assert res["filters"]["applier_filters"]["available"] is False


def test_mysql84_row_format_not_flagged_and_applier_rows_listed():
    applier = (
        "replication_applier_filters",
        [{"CHANNEL_NAME": "", "FILTER_NAME": "REPLICATE_WILD_DO_TABLE", "FILTER_RULE": "shop.%"}],
    )
    s = _session(
        MYSQL84,
        [{"Replica_IO_Running": "Yes", "Replica_SQL_Running": "Yes", "Replicate_Do_DB": "shop"}],
        extra=[applier],
        binlog_format="ROW",
        log_bin="ON",
    )
    res = tools.replication_status(s)
    assert "replication_filter_statement_based" not in _codes(res)
    rows = res["filters"]["applier_filters"]["rows"]
    assert rows and rows[0]["filter"] == "REPLICATE_WILD_DO_TABLE"


def test_mysql84_binlog_ignore_db_pitr_gap():
    s = _session(
        MYSQL84,
        [],
        binlog_row={"File": "b.1", "Position": 4, "Binlog_Ignore_DB": "audit"},
        binlog_format="ROW",
        log_bin="ON",
    )
    res = tools.replication_status(s)
    assert "binlog_filter_pitr_gap" in _codes(res)
    assert res["filters"]["binlog"]["binlog_ignore_db"] == ["audit"]


def test_mariadb_variable_filters():
    s = _session(
        MARIADB118,
        [{"Slave_IO_Running": "Yes", "Slave_SQL_Running": "Yes", "Connection_name": ""}],
        binlog_format="MIXED",
        log_bin="ON",
        replicate_do_db="shop",
        binlog_ignore_db="tmp",
    )
    res = tools.replication_status(s)
    assert {"replication_filter_statement_based", "binlog_filter_pitr_gap"} <= _codes(res)
    assert res["filters"]["applier_filters"]["available"] is False


def test_no_filters_no_findings():
    s = _session(MYSQL84, [], binlog_format="ROW", log_bin="ON")
    res = tools.replication_status(s)
    assert res["filters"]["configured"] is False
    assert res["filters"]["findings"] == []


def test_catalog_has_filter_codes():
    assert "replication_filter_statement_based" in CATALOG
    assert "binlog_filter_pitr_gap" in CATALOG
