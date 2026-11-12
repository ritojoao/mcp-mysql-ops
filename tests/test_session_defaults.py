"""Session defaults review: time zone tables, sql_mode, character set defaults, sql_mode drift."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.rules import config as config_rules
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

PRIMARY = {"replica": False, "source": True}
REPLICA = {"replica": True, "source": False}
MYSQL_MODE = "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION"
CODES = ("tz_tables_not_loaded", "sql_mode_weak", "charset_server_non_default")


def _run(variables, info, role=PRIMARY, tz=None):
    findings, checked = advisor.run_config_rules(
        variables, {}, info, None, role, None, None, None, None, tz
    )
    return {f["id"]: f for f in findings if f["id"] in CODES}, checked


def _tz(count):
    return {"available": True, "count": count}


V84 = {
    "sql_mode": MYSQL_MODE,
    "character_set_server": "utf8mb4",
    "collation_server": "utf8mb4_0900_ai_ci",
    "time_zone": "SYSTEM",
}
V118 = {
    "sql_mode": "STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER",
    "character_set_server": "utf8mb4",
    "collation_server": "utf8mb4_uca1400_ai_ci",
    "time_zone": "SYSTEM",
}
V57 = {
    "sql_mode": MYSQL_MODE,
    "character_set_server": "latin1",
    "collation_server": "latin1_swedish_ci",
    "time_zone": "SYSTEM",
}


@pytest.mark.parametrize(
    "variables, info",
    [(V84, MYSQL84), (V118, MARIADB118), (V57, MYSQL57)],
    ids=["8.4", "11.8", "5.7"],
)
def test_flavor_defaults_are_quiet(variables, info):
    found, _ = _run(variables, info, tz=_tz(600))
    assert found == {}


def test_tz_tables_empty_with_named_zone():
    found, checked = _run({**V84, "time_zone": "Europe/Berlin"}, MYSQL84, tz=_tz(0))
    assert found["tz_tables_not_loaded"]["severity"] == "info"
    assert "Europe/Berlin" in found["tz_tables_not_loaded"]["detail"]
    assert "tz_tables_not_loaded" in checked


def test_tz_tables_empty_with_system_zone_is_generic_note():
    found, _ = _run(V84, MYSQL84, tz=_tz(0))
    assert "CONVERT_TZ" in found["tz_tables_not_loaded"]["detail"]
    found, _ = _run({**V84, "time_zone": "+01:00"}, MYSQL84, tz=_tz(0))
    assert "tz_tables_not_loaded" in found  # offsets work, but named lookups would still be NULL


def test_tz_tables_unreadable_or_not_collected_is_skipped():
    for tz in (None, {"available": False, "reason": "denied"}):
        found, checked = _run({**V84, "time_zone": "UTC"}, MYSQL84, tz=tz)
        assert found == {} and "tz_tables_not_loaded" not in checked


def test_sql_mode_weak_only_on_mysql_primary():
    weak = {**V84, "sql_mode": "STRICT_TRANS_TABLES"}
    assert _run(weak, MYSQL84)[0]["sql_mode_weak"]["severity"] == "warning"
    assert "sql_mode_weak" not in _run(weak, MYSQL84, role=REPLICA)[0]
    assert "sql_mode_weak" not in _run(weak, MYSQL84, role=None)[0]
    assert "sql_mode_weak" not in _run({**V118, "sql_mode": "STRICT_TRANS_TABLES"}, MARIADB118)[0]
    assert _run({**V57, "sql_mode": "STRICT_TRANS_TABLES"}, MYSQL57)[0]["sql_mode_weak"]  # 5.7.5+


def test_strict_mode_stays_with_the_existing_rule():
    findings, _ = advisor.run_config_rules(
        {**V84, "sql_mode": "ONLY_FULL_GROUP_BY"}, {}, MYSQL84, None, PRIMARY
    )
    ids = {f["id"] for f in findings}
    assert "sql_mode_not_strict" in ids and "sql_mode_weak" not in ids


def test_charset_compared_per_flavor():
    found, _ = _run({**V84, "character_set_server": "latin1"}, MYSQL84)
    assert found["charset_server_non_default"]["severity"] == "info"
    assert "utf8mb4_0900_ai_ci" in found["charset_server_non_default"]["recommendation"]
    # the MySQL default collation is a mismatch on MariaDB 11.8, whose default is uca1400
    found, _ = _run({**V118, "collation_server": "utf8mb4_0900_ai_ci"}, MARIADB118)
    assert "utf8mb4_uca1400_ai_ci" in found["charset_server_non_default"]["recommendation"]
    found, _ = _run({**V84, "collation_server": "utf8mb4_unicode_ci"}, MYSQL84)
    assert "charset_server_non_default" in found
    # 5.7 and MariaDB before 11.6 default to latin1: nothing to compare
    assert _run(V57, MYSQL57)[1].count("charset_server_non_default") == 0


def test_catalog_codes_and_text_only_hints():
    for f in _run(
        {**V84, "sql_mode": "", "character_set_server": "latin1", "time_zone": "UTC"},
        MYSQL84,
        tz=_tz(0),
    )[0].values():
        assert "SET " not in f["recommendation"] and "PERSIST" not in f["recommendation"].upper()


def test_thresholds_and_suppression_apply():
    from mcp_mysql_ops.rules._core import apply_suppressions

    found, _ = _run({**V84, "sql_mode": "STRICT_TRANS_TABLES"}, MYSQL84)
    result = {
        "findings": list(found.values()),
        "counts_by_severity": advisor.counts_by_severity(found.values()),
    }
    out = apply_suppressions(
        result, [{"code": "sql_mode_weak", "target": None, "reason": "legacy reports"}]
    )
    assert out["findings"] == [] and out["suppressed"][0]["suppressed_reason"] == "legacy reports"


# --- through config_review with a scripted session -------------------------------------------


def _session(info, variables, tz):
    def show(sql, args):
        wanted = {str(a).lower() for a in (args or ())}
        return [{"Variable_name": k, "Value": v} for k, v in variables.items() if k in wanted]

    return FakeSession(
        info,
        [
            (r"mysql\.time_zone_name", tz),
            (r"^\s*SHOW\s+GLOBAL\s+VARIABLES", show),
            (r"^\s*SHOW\s+GLOBAL\s+STATUS", [{"Variable_name": "Uptime", "Value": "9"}]),
            (r"^\s*SHOW\s+(ALL\s+)?(SLAVES?|REPLICAS?)\s+STATUS", []),
            (r".", []),
        ],
    )


@pytest.mark.parametrize(
    "info, variables",
    [(MYSQL57, V57), (MYSQL84, V84), (MARIADB118, V118)],
    ids=["5.7", "8.4", "11.8"],
)
def test_config_review_block_and_findings(info, variables):
    s = _session(info, {**variables, "time_zone": "UTC"}, [{"n": 0}])
    out = tools.config_review(s)
    block = out["session_defaults"]
    assert block["time_zone"] == "UTC" and block["time_zone_tables"] == {
        "available": True,
        "count": 0,
    }
    assert "tz_tables_not_loaded" in {f["id"] for f in out["findings"]}
    assert sum("time_zone_name" in q for q, _ in s.queries) == 1  # one bounded COUNT


def test_missing_select_privilege_degrades_to_a_note():
    denied = pymysql.err.OperationalError(1142, "SELECT command denied to user for table")
    out = tools.config_review(_session(MYSQL84, V84, denied))
    tz = out["session_defaults"]["time_zone_tables"]
    assert tz["available"] is False and "not readable" in tz["reason"] and tz["note"]
    assert "tz_tables_not_loaded" not in {f["id"] for f in out["findings"]}


# --- sql_mode drift between source and replica -------------------------------------------------


def test_sql_mode_divergent_is_highlighted_in_config_drift():
    values = {
        "src": {"sql_mode": MYSQL_MODE, "max_connections": "100"},
        "rep": {"sql_mode": "STRICT_TRANS_TABLES", "max_connections": "100"},
    }
    roles = {"src": PRIMARY, "rep": REPLICA}
    cmp = config_rules.compare_variables(values, roles)
    (item,) = cmp["differences"]
    assert item["variable"] == "sql_mode" and "highlight" in item
    ids = {f["id"] for f in config_rules.drift_findings(cmp["differences"], roles)}
    assert "sql_mode_divergent" in ids
    # two unrelated servers (no replica among them): ordinary drift, no highlight
    roles = {"src": PRIMARY, "rep": PRIMARY}
    cmp = config_rules.compare_variables(values, roles)
    assert "highlight" not in cmp["differences"][0]
    ids = {f["id"] for f in config_rules.drift_findings(cmp["differences"], roles)}
    assert "sql_mode_divergent" not in ids
