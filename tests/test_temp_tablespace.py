"""Temp tablespace and tmp disk review: config rules, innodb_metrics collector and findings."""

from __future__ import annotations

import pymysql

from mcp_mysql_ops import advisor
from mcp_mysql_ops.collectors.innodb import temp_tablespace
from mcp_mysql_ops.rules.catalog import CATALOG
from mcp_mysql_ops.rules.innodb import innodb_findings

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

GIB = 1024**3


def _ids(variables, status, info=MYSQL84):
    findings, _ = advisor.run_config_rules(variables, status, info)
    return {f["id"] for f in findings}


def test_ibtmp_unbounded_flagged_and_capped_quiet():
    assert "ibtmp1_unbounded_autoextend" in _ids(
        {"innodb_temp_data_file_path": "ibtmp1:12M:autoextend"}, {}
    )
    assert "ibtmp1_unbounded_autoextend" not in _ids(
        {"innodb_temp_data_file_path": "ibtmp1:12M:autoextend:max:20G"}, {}
    )


def test_ibtmp_skipped_without_variable_mariadb():
    _, checked = advisor.run_config_rules({}, {}, MARIADB118)
    assert "ibtmp1_unbounded_autoextend" not in checked


def test_tmp_table_size_vs_heap():
    v = {"tmp_table_size": str(64 * 1024**2), "max_heap_table_size": str(16 * 1024**2)}
    assert "tmp_table_size_exceeds_heap" in _ids(v, {"Created_tmp_disk_tables": "10"})
    assert "tmp_table_size_exceeds_heap" not in _ids(v, {"Created_tmp_disk_tables": "0"})
    equal = {"tmp_table_size": "16777216", "max_heap_table_size": "16777216"}
    assert "tmp_table_size_exceeds_heap" not in _ids(equal, {"Created_tmp_disk_tables": "10"})
    _, checked = advisor.run_config_rules(v, {}, MYSQL84)
    assert "tmp_table_size_exceeds_heap" not in checked  # no status counter: skipped


def test_tmp_table_size_vs_heap_runs_on_mariadb():
    v = {"tmp_table_size": str(64 * 1024**2), "max_heap_table_size": str(16 * 1024**2)}
    assert "tmp_table_size_exceeds_heap" in _ids(v, {"Created_tmp_disk_tables": "3"}, MARIADB118)


def test_collector_mysql84_sizes():
    s = FakeSession(
        MYSQL84,
        [
            (
                "TABLESPACE_NAME = 'innodb_temporary'",
                [{"FILE_NAME": "./ibtmp1", "size_bytes": 4 * GIB}],
            ),
            (
                "INNODB_SESSION_TEMP_TABLESPACES",
                [{"spaces": 3, "size_bytes": 2 * GIB}],
            ),
        ],
    )
    out = temp_tablespace(s, {"innodb_temp_data_file_path": "ibtmp1:12M:autoextend"})
    assert out["ibtmp_bytes"] == 4 * GIB
    assert out["session_pool"]["spaces"] == 3
    assert out["total_bytes"] == 6 * GIB
    findings = innodb_findings({"temp_tablespace": out}, [])
    assert [f["id"] for f in findings] == ["innodb_temp_tablespace_large"]


def test_collector_small_is_quiet():
    out = {"available": True, "ibtmp_bytes": 12 * 1024**2, "total_bytes": 12 * 1024**2}
    assert innodb_findings({"temp_tablespace": out}, []) == []


def test_collector_57_has_no_session_pool():
    s = FakeSession(
        MYSQL57,
        [("TABLESPACE_NAME = 'innodb_temporary'", [{"FILE_NAME": "./ibtmp1", "size_bytes": 1}])],
    )
    out = temp_tablespace(s, {})
    assert out["session_pool"]["available"] is False and out["session_pool"]["reason"]
    assert out["total_bytes"] == 1


def test_collector_mariadb_unavailable_with_reason():
    out = temp_tablespace(FakeSession(MARIADB118), {})
    assert out["available"] is False and out["reason"]
    assert innodb_findings({"temp_tablespace": out}, []) == []


def test_collector_fail_soft_on_error():
    s = FakeSession(
        MYSQL84,
        [("TABLESPACE_NAME = 'innodb_temporary'", pymysql.err.OperationalError(1142, "denied"))],
    )
    out = temp_tablespace(s, {})
    assert out["available"] is False and "denied" in out["reason"]


def test_catalog_has_codes():
    for code in (
        "ibtmp1_unbounded_autoextend",
        "tmp_table_size_exceeds_heap",
        "innodb_temp_tablespace_large",
    ):
        assert code in CATALOG
