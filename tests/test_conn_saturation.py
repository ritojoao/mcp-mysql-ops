"""Connection saturation rules: fire, quiet and counter-missing cases on 5.7, 8.4 and MariaDB."""

from __future__ import annotations

from dataclasses import replace

import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.rules import catalog
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, PROFILES, profile_session

CODES = (
    "conn_headroom_low",
    "conn_max_used_ratio_high",
    "thread_cache_miss_high",
    "conn_errors_max_connections",
)
VARS = {"max_connections": "100", "thread_cache_size": "8", "innodb_thread_concurrency": "0"}


def codes(status, variables=None, info=None):
    found = advisor.conn_saturation_findings(status, variables or VARS, info)
    return {f["id"]: f for f in found}


def test_headroom_thresholds():
    assert "conn_headroom_low" not in codes({"Threads_connected": "79"})
    assert codes({"Threads_connected": "80"})["conn_headroom_low"]["severity"] == "warning"
    assert codes({"Threads_connected": "95"})["conn_headroom_low"]["severity"] == "critical"


def test_max_used_ratio_band_and_time():
    assert "conn_max_used_ratio_high" not in codes({"Max_used_connections": "69"})
    f = codes({"Max_used_connections": "75", "Max_used_connections_time": "2026-11-01 10:00:00"})
    assert "2026-11-01 10:00:00" in f["conn_max_used_ratio_high"]["detail"]
    # from 85% the existing status_connections_peak owns the finding
    assert "conn_max_used_ratio_high" not in codes({"Max_used_connections": "90"})


def test_thread_cache_miss():
    miss = {"Connections": "2000", "Threads_created": "400"}
    assert codes(miss)["thread_cache_miss_high"]["severity"] == "warning"
    assert "thread_cache_miss_high" not in codes({"Connections": "2000", "Threads_created": "100"})
    assert "thread_cache_miss_high" not in codes({"Connections": "500", "Threads_created": "400"})
    pooled = {**VARS, "thread_handling": "pool-of-threads"}
    assert "thread_cache_miss_high" not in codes(miss, pooled)


def test_connection_errors_severity():
    few = codes({"Connections": "10000", "Connection_errors_max_connections": "3"})
    many = codes({"Connections": "10000", "Connection_errors_max_connections": "150"})
    assert few["conn_errors_max_connections"]["severity"] == "warning"
    assert many["conn_errors_max_connections"]["severity"] == "critical"
    assert "conn_errors_max_connections" not in codes({"Connection_errors_max_connections": "0"})


def test_counters_missing_is_silent():
    assert codes({}) == {}
    assert advisor.conn_saturation_findings({}, {}) == []


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB118], ids=lambda i: i.raw)
def test_fix_hint_matches_flavor(info):
    hint = codes({"Threads_connected": "99"}, info=info)["conn_headroom_low"]["recommendation"]
    if info.is_mariadb:
        assert "pool-of-threads" in hint
    else:
        assert "Enterprise" in hint and "Percona" in hint
        assert "pool-of-threads" not in hint
    unknown = codes({"Threads_connected": "99"})["conn_headroom_low"]["recommendation"]
    assert "MariaDB" in unknown and "Enterprise" in unknown


def test_summary_ratios():
    sm = advisor.conn_saturation_summary(
        {
            "Connections": "1000",
            "Threads_created": "100",
            "Aborted_connects": "50",
            "Aborted_clients": "10",
            "Threads_running": "12",
        },
        {**VARS, "innodb_thread_concurrency": "8"},
    )
    assert sm["thread_cache_hit_pct"] == 90.0 and sm["aborted_connects_pct"] == 5.0
    assert sm["aborted_clients_pct"] == 1.0
    assert sm["threads_running_vs_concurrency"] == "12 running vs innodb_thread_concurrency 8"
    assert advisor.conn_saturation_summary({}, {})["thread_cache_hit_pct"] is None


def _profile(base_id: str, info):
    base = next(p for p in PROFILES if p.id == base_id)
    return replace(
        base,
        info=info,
        variables={**base.variables, "max_connections": "100", "thread_cache_size": "8"},
        status={
            "Threads_connected": "97",
            "Connections": "5000",
            "Threads_created": "2500",
            "Connection_errors_max_connections": "12",
        },
    )


FLAVORS = (
    ("mysql-5.7.44", MYSQL57),
    ("mysql-8.0.36", MYSQL84),
    ("mariadb-10.6.18", MARIADB118),
)


@pytest.mark.parametrize(("base_id", "info"), FLAVORS, ids=[f[0] for f in FLAVORS])
def test_health_check_and_server_status_surface_it(base_id, info):
    profile = _profile(base_id, info)
    report = tools.health_check(profile_session(profile), budget_seconds=0)
    found = {f["id"] for f in report["findings"]}
    assert {"conn_headroom_low", "thread_cache_miss_high", "conn_errors_max_connections"} <= found
    sat = tools.server_status(profile_session(profile))["connection_saturation"]
    assert sat["thread_cache_hit_pct"] == 50.0
    assert {f["id"] for f in sat["findings"]} >= {"conn_headroom_low", "thread_cache_miss_high"}


def test_min_severity_and_sections_filters_apply():
    profile = _profile("mysql-8.0.36", MYSQL84)
    crit = tools.health_check(profile_session(profile), budget_seconds=0, min_severity="critical")
    assert {f["severity"] for f in crit["findings"]} == {"critical"}
    assert "conn_headroom_low" in {f["id"] for f in crit["findings"]}
    only = tools.health_check(
        profile_session(profile), budget_seconds=0, sections=["status", "variables"]
    )
    assert "thread_cache_miss_high" in {f["id"] for f in only["findings"]}
    none = tools.health_check(profile_session(profile), budget_seconds=0, sections=["backup"])
    assert not {f["id"] for f in none["findings"]} & set(CODES)


def test_catalog_entries_and_explain():
    for code in CODES:
        assert catalog.explain(code)["found"] is True
