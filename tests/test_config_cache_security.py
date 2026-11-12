"""config_review cache sizing and security rules: fire, no-fire and missing-input."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor
from tests.fakes import MARIADB118, MYSQL57, MYSQL84

DAY = 86400

# id -> (variables+status that fire, variables+status that do not, which flavours)
BASE_STATUS = {"Uptime": str(DAY), "Connections": "5000"}


def run(variables, status=None, info=MYSQL84):
    findings, checked = advisor.run_config_rules(variables, status or {}, info)
    return {f["id"]: f for f in findings}, checked


CASES = {
    "table_open_cache_small": (
        {"table_open_cache": "2000"},
        {"Table_open_cache_overflows": "500", "Uptime": str(DAY)},
        {"Table_open_cache_overflows": "0", "Opened_tables": "10", "Uptime": str(DAY)},
    ),
    "table_definition_cache_small": (
        {"table_definition_cache": "400"},
        {"Opened_table_definitions": str(DAY), "Uptime": str(DAY)},
        {"Opened_table_definitions": "10", "Uptime": str(DAY)},
    ),
    "thread_cache_small": (
        {"thread_cache_size": "0"},
        {"Threads_created": "2500", "Connections": "5000", "Uptime": str(DAY)},
        {"Threads_created": "10", "Connections": "5000", "Uptime": str(DAY)},
    ),
    "open_files_limit_low": (
        {"open_files_limit": "1024", "table_open_cache": "4000", "max_connections": "151"},
        {},
        {},
    ),
    "local_infile_on": ({"local_infile": "ON"}, {}, {}),
    "skip_name_resolve_off": ({"skip_name_resolve": "OFF"}, {}, {}),
    "secure_file_priv_empty": ({"secure_file_priv": ""}, {}, {}),
    "innodb_file_per_table_off": ({"innodb_file_per_table": "OFF"}, {}, {}),
    "transaction_isolation_non_default": ({"transaction_isolation": "READ-COMMITTED"}, {}, {}),
    "query_cache_enabled": (
        {"query_cache_type": "ON", "query_cache_size": "16777216"},
        {},
        {},
    ),
}

NO_FIRE_VARS = {
    "table_open_cache_small": {"table_open_cache": "4000"},
    "table_definition_cache_small": {"table_definition_cache": "2000"},
    "thread_cache_small": {"thread_cache_size": "100"},
    "open_files_limit_low": {
        "open_files_limit": "65535",
        "table_open_cache": "4000",
        "max_connections": "151",
    },
    "local_infile_on": {"local_infile": "OFF"},
    "skip_name_resolve_off": {"skip_name_resolve": "ON"},
    "secure_file_priv_empty": {"secure_file_priv": "/var/lib/mysql-files/"},
    "innodb_file_per_table_off": {"innodb_file_per_table": "ON"},
    "transaction_isolation_non_default": {"transaction_isolation": "REPEATABLE-READ"},
    "query_cache_enabled": {"query_cache_type": "OFF", "query_cache_size": "0"},
}


@pytest.mark.parametrize("info", [MYSQL84, MARIADB118], ids=["mysql", "mariadb"])
@pytest.mark.parametrize("rule_id", list(CASES))
def test_fires(rule_id, info):
    variables, fire_status, _ = CASES[rule_id]
    found, checked = run(variables, fire_status, info)
    assert rule_id in found and rule_id in checked
    assert found[rule_id]["recommendation"]


@pytest.mark.parametrize("info", [MYSQL84, MARIADB118], ids=["mysql", "mariadb"])
@pytest.mark.parametrize("rule_id", list(CASES))
def test_does_not_fire(rule_id, info):
    _, _, quiet_status = CASES[rule_id]
    found, checked = run(NO_FIRE_VARS[rule_id], quiet_status or {"Uptime": str(DAY)}, info)
    assert rule_id not in found
    assert rule_id in checked


@pytest.mark.parametrize("info", [MYSQL84, MARIADB118], ids=["mysql", "mariadb"])
@pytest.mark.parametrize("rule_id", list(CASES))
def test_missing_input_is_skipped_not_fired(rule_id, info):
    found, checked = run({}, {}, info)
    assert rule_id not in found
    assert rule_id not in checked


def test_secure_file_priv_null_is_not_empty():
    found, checked = run({"secure_file_priv": None})
    assert "secure_file_priv_empty" not in found and "secure_file_priv_empty" not in checked


def test_short_uptime_does_not_judge_rates():
    found, checked = run({}, {"Opened_tables": "99999", "Uptime": "30"})
    assert "table_open_cache_small" not in found and "table_open_cache_small" not in checked


def test_thread_cache_needs_volume_and_ignores_thread_pool():
    found, _ = run({}, {"Threads_created": "50", "Connections": "100", "Uptime": str(DAY)})
    assert "thread_cache_small" not in found
    found, checked = run(
        {"thread_handling": "pool-of-threads"},
        {"Threads_created": "2500", "Connections": "5000", "Uptime": str(DAY)},
        MARIADB118,
    )
    assert "thread_cache_small" not in found and "thread_cache_small" not in checked


def test_query_cache_mysql80_has_no_variables():
    found, checked = run({"local_infile": "OFF"}, {}, MYSQL84)
    assert "query_cache_enabled" not in checked


def test_query_cache_type_zero_and_size_zero_are_off():
    assert "query_cache_enabled" not in run({"query_cache_type": "0", "query_cache_size": "1"})[0]
    assert "query_cache_enabled" not in run({"query_cache_type": "ON", "query_cache_size": "0"})[0]
    assert "query_cache_enabled" in run({"query_cache_type": "DEMAND", "query_cache_size": "1"})[0]


def test_isolation_reads_tx_isolation_on_old_servers():
    found, _ = run({"tx_isolation": "READ-COMMITTED"}, {}, MYSQL57)
    assert found["transaction_isolation_non_default"]["severity"] == "info"
    found, _ = run({"tx_isolation": "REPEATABLE-READ"}, {}, MYSQL57)
    assert "transaction_isolation_non_default" not in found


def test_severities():
    sev = {k: run(*CASES_ARGS(k))[0][k]["severity"] for k in CASES}
    assert sev["transaction_isolation_non_default"] == "info"
    assert sev["skip_name_resolve_off"] == "info"
    assert sev["local_infile_on"] == "warning"
    assert sev["secure_file_priv_empty"] == "warning"


def CASES_ARGS(rule_id):
    return CASES[rule_id][0], CASES[rule_id][1]


def test_new_variables_are_fetched_and_status_counters_requested():
    from mcp_mysql_ops import tools

    for name in (
        "table_open_cache",
        "table_definition_cache",
        "thread_cache_size",
        "open_files_limit",
        "query_cache_type",
        "query_cache_size",
        "local_infile",
        "skip_name_resolve",
        "secure_file_priv",
        "innodb_file_per_table",
        "transaction_isolation",
    ):
        assert name in advisor.CONFIG_VARIABLES
    for name in ("Opened_tables", "Table_open_cache_overflows", "Threads_created", "Connections"):
        assert name in tools._CONFIG_STATUS
