"""slow_log tool: mysql.slow_log reader, fail-soft paths, redaction, grouping and findings."""

from __future__ import annotations

from datetime import datetime, timedelta

import pymysql
import pytest

from mcp_mysql_ops import advisor, server, tools
from mcp_mysql_ops.budget import trim_to_budget
from mcp_mysql_ops.collectors import queries as cq
from tests.fakes import MARIADB118, MYSQL84, FakeSession

CFG = r"@@global\.log_output"
SLOW = r"FROM mysql\.slow_log"


def _cfg(log_output="TABLE", slow="ON", lqt="1.000000"):
    return [{"log_output": log_output, "slow_query_log": slow, "long_query_time": lqt}]


def _row(sql, qt=2.5, sent=1, examined=5000, db="shop", at=None, user="app[app] @ h [10.0.0.1]"):
    return {
        "start_time": at or datetime(2026, 11, 12, 10, 0, 0),
        "user_host": user,
        "query_time": timedelta(seconds=qt),
        "lock_time": timedelta(seconds=0.001),
        "rows_sent": sent,
        "rows_examined": examined,
        "db": db,
        "sql_text": sql.encode(),  # MySQL stores a BLOB
    }


def _session(rows, info=MYSQL84, cfg=None):
    return FakeSession(info, [(CFG, cfg or _cfg()), (SLOW, rows)])


def test_table_output_returns_entries_and_groups():
    rows = [
        _row("SELECT * FROM t WHERE id = 7 AND name = 'bob'", qt=2.0),
        _row(
            "SELECT * FROM t WHERE id = 9 AND name = 'amy'", qt=3.0, at=datetime(2026, 11, 12, 11)
        ),
        _row("UPDATE t SET a = 1 WHERE id = 3", qt=1.0, sent=0, examined=10),
    ]
    s = _session(rows)
    out = tools.slow_log(s, limit=10, since_minutes=30, min_seconds=0.5)
    assert out["available"] is True and out["returned"] == 3 and out["truncated"] is False
    assert out["log_output"] == "TABLE"
    first = out["statements"][0]
    assert first["count"] == 2 and first["total_query_time_s"] == 5.0
    assert first["max_query_time_s"] == 3.0 and first["rows_examined"] == 10000
    assert first["rows_sent"] == 2 and first["examined_per_sent"] == 5000.0
    assert "7" not in first["statement"] and "bob" not in first["statement"]
    assert first["last_seen"] == datetime(2026, 11, 12, 11)
    assert out["statements"][1]["examined_per_sent"] is None  # nothing sent
    assert out["entries"][0]["query_time_s"] == 2.0
    sql, args = s.queries[-1]
    assert "ORDER BY start_time DESC" in sql and "LIMIT %s" in sql and "%s MINUTE" in sql
    assert args == [30, 0.5, 10]  # bound parameters, never interpolated


def test_literals_are_redacted_in_entries_and_groups():
    s = _session([_row("SELECT * FROM users WHERE email = 'a@b.c' AND pin = 1234")])
    out = tools.slow_log(s)
    text = out["entries"][0]["sql_text"] + out["statements"][0]["statement"]
    assert "a@b.c" not in text and "1234" not in text and "?" in text


def test_redaction_switch_keeps_entry_text_but_groups_stay_redacted():
    s = _session([_row("SELECT 1 FROM t WHERE pin = 1234")])
    s.redact_sql = False
    out = tools.slow_log(s)
    assert "1234" in out["entries"][0]["sql_text"]
    assert "1234" not in out["statements"][0]["statement"]


def test_text_is_truncated():
    s = _session([_row("SELECT " + "c, " * 3000 + "x FROM t")])
    out = tools.slow_log(s)
    assert len(out["entries"][0]["sql_text"]) <= cq.QUERY_TEXT_MAX
    assert len(out["statements"][0]["statement"]) <= cq.QUERY_TEXT_MAX
    assert f"LEFT(sql_text, {cq.SLOW_LOG_FETCH_CHARS})" in s.queries[-1][0]


def test_truncated_flag_when_limit_reached():
    rows = [_row(f"SELECT {i}") for i in range(3)]
    assert tools.slow_log(_session(rows), limit=3)["truncated"] is True
    assert tools.slow_log(_session(rows), limit=4)["truncated"] is False


def test_limit_and_window_are_clamped():
    s = _session([])
    out = tools.slow_log(s, limit=99999, since_minutes=-5, min_seconds=-1)
    assert out["limit"] == cq.SLOW_LOG_LIMIT_MAX and out["since_minutes"] == 1
    assert s.queries[-1][1] == [1, 0.0, cq.SLOW_LOG_LIMIT_MAX]


def test_file_output_is_not_available_with_advice_and_no_select():
    s = FakeSession(MYSQL84, [(CFG, _cfg(log_output="FILE"))])
    out = tools.slow_log(s)
    assert out["available"] is False and "file" in out["reason"]
    assert "log_output" in out["advice"] and "TABLE" in out["advice"]
    assert not s.sql_seen(SLOW)
    assert s.set_statements == []  # advice only, never SET


def test_log_off_is_not_available_with_exact_variables():
    s = FakeSession(MYSQL84, [(CFG, _cfg(slow="OFF"))])
    out = tools.slow_log(s)
    assert out["available"] is False and out["slow_query_log"] == "OFF"
    for name in ("slow_query_log", "log_output", "long_query_time"):
        assert name in out["advice"]
    assert not s.sql_seen(SLOW)


@pytest.mark.parametrize("errno,msg", [(1142, "SELECT command denied"), (1146, "no such table")])
def test_unreadable_table_is_fail_soft(errno, msg):
    s = FakeSession(MYSQL84, [(CFG, _cfg()), (SLOW, pymysql.err.OperationalError(errno, msg))])
    out = tools.slow_log(s)
    assert out["available"] is False and msg in out["reason"]
    assert out["skipped_checks"] == [{"check": "slow_log", "reason": msg}]


def test_other_errors_propagate():
    s = FakeSession(MYSQL84, [(CFG, _cfg()), (SLOW, pymysql.err.OperationalError(2013, "lost"))])
    with pytest.raises(pymysql.err.OperationalError):
        tools.slow_log(s)


def test_mariadb_variants_text_columns_and_combined_output():
    row = {
        "start_time": "2026-11-12 10:00:00.000000",
        "user_host": "app[app] @ h [10.0.0.1]",
        "query_time": "00:00:02.500000",  # string, and TEXT rather than BLOB
        "lock_time": "00:00:00.000100",
        "rows_sent": 2,
        "rows_examined": 8000,
        "db": None,
        "sql_text": "SELECT * FROM t WHERE a = 'x'",
    }
    s = _session([row], info=MARIADB118, cfg=_cfg(log_output="FILE,TABLE", lqt="10.000000"))
    out = tools.slow_log(s)
    assert out["available"] is True
    e = out["entries"][0]
    assert e["query_time_s"] == 2.5 and e["lock_time_s"] == 0.0001 and e["db"] is None
    assert "'x'" not in e["sql_text"]


def test_seconds_parser():
    assert cq._slow_seconds(None) is None
    assert cq._slow_seconds(timedelta(minutes=1, seconds=1.5)) == 61.5
    assert cq._slow_seconds("01:00:00") == 3600.0
    assert cq._slow_seconds("2.5") == 2.5
    assert cq._slow_seconds("garbage") is None


def test_response_budget_trims_entries():
    rows = [_row(f"SELECT * FROM t WHERE c = {i}") for i in range(300)]
    out = tools.slow_log(_session(rows), limit=300)
    for r in out["entries"]:
        r["sql_text"] = "x" * 900
    trimmed = trim_to_budget(out, 16)
    assert len(trimmed["entries"]) < 300 and trimmed["response_truncated"]


def test_server_run_applies_budget(monkeypatch):
    rows = [_row("SELECT 1 FROM t WHERE note = '" + "z" * 200 + "'") for _ in range(300)]
    for i, r in enumerate(rows):
        r["user_host"] = f"user{i}[user{i}] @ host{i} [10.0.{i // 250}.{i % 250}]" + "p" * 80
    s = _session(rows)

    class Ctx:
        def __enter__(self):
            return s

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(server, "open_session", lambda settings: Ctx())
    monkeypatch.setenv("MCP_MAX_RESPONSE_KB", "8")
    server.set_settings(server.Settings(host="x"))
    try:
        out = server.slow_log(limit=300)
    finally:
        server.set_settings(None)
    assert out["response_truncated"] and len(out["entries"]) < 300


# --- findings ---------------------------------------------------------------------------


def _group(count, examined, sent, text="SELECT * FROM t WHERE a = ?"):
    return {"statement": text, "count": count, "rows_examined": examined, "rows_sent": sent}


def test_examined_ratio_finding():
    res = {
        "available": True,
        "slow_query_log": "ON",
        "long_query_time": "1.0",
        "statements": [_group(5, 50000, 5), _group(5, 500, 5), _group(1, 10**6, 0)],
    }
    skipped: list = []
    out = advisor.slow_log_findings(res, skipped)
    assert [f["id"] for f in out] == ["slow_log_examined_ratio"]
    assert out[0]["severity"] == "warning" and "10000 rows per row sent" in out[0]["title"]
    assert skipped == []


def test_disabled_when_long_query_time_is_high_or_log_off():
    high = advisor.slow_log_findings(
        {
            "available": True,
            "slow_query_log": "ON",
            "long_query_time": "10.000000",
            "statements": [],
        },
        [],
    )
    assert [f["id"] for f in high] == ["slow_log_disabled"]
    off_skipped: list = []
    off = advisor.slow_log_findings(
        {
            "available": False,
            "reason": "slow_query_log is OFF",
            "slow_query_log": "OFF",
            "long_query_time": "1",
        },
        off_skipped,
    )
    assert [f["id"] for f in off] == ["slow_log_disabled"] and off_skipped == []
    ok = advisor.slow_log_findings(
        {"available": True, "slow_query_log": "ON", "long_query_time": "1", "statements": []}, []
    )
    assert ok == []


def test_file_output_goes_to_skipped_checks():
    skipped: list = []
    out = advisor.slow_log_findings(
        {
            "available": False,
            "reason": "log_output is FILE",
            "slow_query_log": "ON",
            "long_query_time": "1",
        },
        skipped,
    )
    assert out == [] and skipped[0]["check"] == "slow_log"


def _health(extra):
    base = [(r"SHOW GLOBAL VARIABLES", []), (r"SHOW GLOBAL STATUS", [])]
    return FakeSession(MYSQL84, base + extra)


def test_health_check_slow_log_is_opt_in():
    s = _health([(CFG, _cfg()), (SLOW, [])])
    report = tools.health_check(s, sections=["status"])
    assert {"check": "slow_log", "reason": "not requested"} in report["skipped_checks"]
    assert not s.sql_seen(SLOW)


def test_health_check_runs_slow_log_when_named():
    rows = [_row(f"SELECT * FROM t WHERE a = {i}", sent=1, examined=50000) for i in range(4)]
    s = _health([(CFG, _cfg(lqt="1")), (SLOW, rows)])
    report = tools.health_check(s, sections=["slow_log"])
    assert "slow_log" in report["timings"]
    assert "slow_log_examined_ratio" in {f["id"] for f in report["findings"]}


def test_health_check_slow_log_fail_soft_on_file():
    s = _health([(CFG, _cfg(log_output="FILE"))])
    report = tools.health_check(s, sections=["slow_log"])
    assert any(c["check"] == "slow_log" for c in report["skipped_checks"])


def test_health_check_default_lists_slow_log_as_optional():
    s = _health([])
    assert "slow_log" in tools.HEALTH_SECTIONS
    assert "slow_log" in tools.OPT_IN_HEALTH_SECTIONS
    assert tools.health_check(s, sections=[])["overall"] == "ok"
