"""Status-counter rule pack: fire, no-fire and counter-missing cases."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor, tools
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, VersionProfile, profile_session

DAY = 86400
CODES = ("status_innodb_log_waits", "status_binlog_cache_spill", "status_tmp_files_growth")

# code -> (counters that fire, counters that must not fire)
CASES = {
    "status_innodb_log_waits": ({"Innodb_log_waits": "42"}, {"Innodb_log_waits": "0"}),
    "status_binlog_cache_spill": (
        {"Binlog_cache_use": "1000", "Binlog_cache_disk_use": "300"},
        {"Binlog_cache_use": "100000", "Binlog_cache_disk_use": "150"},  # 0.15%
    ),
    "status_tmp_files_growth": (
        {"Created_tmp_files": str(DAY), "Uptime": str(DAY)},  # 1/s
        {"Created_tmp_files": "100", "Uptime": str(DAY)},
    ),
}


def ids(status, variables=None):
    return {f["id"]: f for f in advisor.status_counter_findings(status, variables or {})}


@pytest.mark.parametrize("code", CODES)
def test_fires(code):
    fire, _ = CASES[code]
    found = ids(fire)
    assert code in found
    assert found[code]["recommendation"]


@pytest.mark.parametrize("code", CODES)
def test_does_not_fire(code):
    _, quiet = CASES[code]
    assert code not in ids(quiet)


@pytest.mark.parametrize("code", CODES)
def test_counter_missing_is_silent(code):
    assert ids({}) == {}
    fire, _ = CASES[code]
    assert code not in ids({k: v for k, v in fire.items() if k == "Uptime"})
    assert code not in ids({"Uptime": str(DAY)})


def test_tmp_files_needs_uptime():
    assert "status_tmp_files_growth" not in ids({"Created_tmp_files": "99999", "Uptime": "60"})
    assert "status_tmp_files_growth" not in ids({"Created_tmp_files": "99999"})


def test_binlog_cache_spill_needs_minimum_spills_and_a_use_count():
    assert not ids({"Binlog_cache_use": "10", "Binlog_cache_disk_use": "9"})
    assert not ids({"Binlog_cache_disk_use": "500"})  # no use counter, no ratio
    assert not ids({"Binlog_cache_use": "0", "Binlog_cache_disk_use": "500"})


def test_binlog_cache_severity_and_statement_cache():
    mild = ids({"Binlog_cache_use": "10000", "Binlog_cache_disk_use": "800"})
    assert mild["status_binlog_cache_spill"]["severity"] == "info"
    both = ids(
        {
            "Binlog_cache_use": "1000",
            "Binlog_cache_disk_use": "500",
            "Binlog_stmt_cache_use": "1000",
            "Binlog_stmt_cache_disk_use": "200",
        },
        {"binlog_cache_size": "32768", "binlog_stmt_cache_size": "32768"},
    )["status_binlog_cache_spill"]
    assert both["severity"] == "warning"
    assert "Binlog_stmt_cache_disk_use" in both["detail"] and "binlog_cache_size" in both["detail"]


@pytest.mark.parametrize(
    ("variables", "named"),
    [
        ({"innodb_redo_log_capacity": "104857600"}, "innodb_redo_log_capacity"),  # MySQL 8.0.30+
        ({"innodb_log_file_size": "50331648"}, "innodb_log_file_size"),  # 5.7, MariaDB
    ],
)
def test_log_waits_names_the_redo_variable_the_server_has(variables, named):
    finding = ids({"Innodb_log_waits": "5"}, {**variables, "innodb_log_buffer_size": "16777216"})[
        "status_innodb_log_waits"
    ]
    assert named in finding["recommendation"]
    assert "innodb_log_buffer_size" in finding["recommendation"]
    assert "16777216" in finding["detail"]


def test_text_only_remediation():
    for fire, _ in CASES.values():
        for f in advisor.status_counter_findings({"Uptime": str(DAY), **fire}, {}):
            assert "SET GLOBAL" not in f["recommendation"].upper()


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB118], ids=["5.7", "8.4", "mariadb"])
def test_config_review_and_health_check_report_them(info):
    counters = {
        "Innodb_log_waits": "7",
        "Binlog_cache_use": "1000",
        "Binlog_cache_disk_use": "400",
        "Created_tmp_files": str(DAY),
        "Uptime": str(DAY),
    }
    variables = {"version": info.version, "max_connections": "151", "table_open_cache": "2000"}
    profile = VersionProfile("pack", info, variables, status=counters)
    review = tools.config_review(profile_session(profile))
    assert {f["id"] for f in review["findings"]} >= set(CODES)
    report = tools.health_check(profile_session(profile))
    assert {f["id"] for f in report["findings"]} >= set(CODES)


def test_config_review_quiet_when_counters_are_absent():
    profile = VersionProfile(
        "quiet", MYSQL84, {"version": "8.4.0", "max_connections": "151"}, status={}
    )
    review = tools.config_review(profile_session(profile))
    assert not {f["id"] for f in review["findings"]} & set(CODES)
