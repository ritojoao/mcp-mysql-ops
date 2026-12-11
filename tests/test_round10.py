"""Round 10: invisible-index advice, optimizer histograms, client_activity."""

from __future__ import annotations

import re

import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.compat import ServerInfo

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession
from .test_storage_review import session, table

MARIADB105 = ServerInfo("mariadb", (10, 5, 25), "10.5.25-MariaDB")

INVISIBLE = "ALTER TABLE `app`.`t` ALTER INDEX `i_a` INVISIBLE; watch for a week; then DROP"
IGNORED = "ALTER TABLE `app`.`t` ALTER INDEX `i_a` IGNORED; watch for a week; then DROP"


def _unused_session(info):
    return FakeSession(
        info,
        [
            ("@@performance_schema", [{"v": 1}]),
            (
                "table_io_waits_summary_by_index_usage",
                [
                    {
                        "table_schema": "app",
                        "table_name": "t",
                        "index_name": "i_a",
                        "writes_since_start": 5,
                    }
                ],
            ),
            (
                "information_schema.STATISTICS",
                [{"TABLE_NAME": "t", "INDEX_NAME": "i_a"}],
            ),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
        ],
    )


@pytest.mark.parametrize(
    ("info", "step"),
    [(MYSQL84, INVISIBLE), (MARIADB118, IGNORED), (MYSQL57, None), (MARIADB105, None)],
)
def test_unused_indexes_safer_step_by_version(info, step):
    res = tools.unused_indexes(_unused_session(info))
    row = res["indexes"][0]
    if step:
        assert row["safer_step"] == step
        assert "safer_step_note" not in res
    else:
        assert "safer_step" not in row
        assert "drop-only" in res["safer_step_note"]


def test_safer_step_quotes_identifiers_and_is_text_only():
    text = advisor.safer_step(MYSQL84, "a`b", "t t", "i;DROP")
    assert (
        text
        == "ALTER TABLE `a``b`.`t t` ALTER INDEX `i;DROP` INVISIBLE; watch for a week; then DROP"
    )
    s = _unused_session(MYSQL84)
    tools.unused_indexes(s)
    assert not s.sql_seen("INVISIBLE|ALTER")  # advice is never executed


def _dup_stats():
    rows = []
    for name in ("i_a", "i_b"):
        rows.append(
            {
                "TABLE_SCHEMA": "app",
                "TABLE_NAME": "t",
                "INDEX_NAME": name,
                "NON_UNIQUE": 1,
                "SEQ_IN_INDEX": 1,
                "COLUMN_NAME": "a",
                "SUB_PART": None,
                "INDEX_TYPE": "BTREE",
                "NULLABLE": "YES",
            }
        )
    return rows


@pytest.mark.parametrize(
    ("info", "step"),
    [(MYSQL84, INVISIBLE), (MARIADB118, IGNORED), (MYSQL57, None), (MARIADB105, None)],
)
def test_schema_review_redundant_index_safer_step(info, step):
    s = session(info, [table("t")], [], [])
    s.responses.insert(0, (re.compile("information_schema.STATISTICS", re.I), _dup_stats()))
    section = tools.schema_review(s)["redundant_indexes"]
    assert section["count"] == 1
    item = section["items"][0]
    assert item["index_name"] == "i_b"
    if step:
        assert item["safer_step"] == step.replace("i_a", "i_b")
        assert "safer_step_note" not in section
    else:
        assert "safer_step" not in item
        assert "drop-only" in section["safer_step_note"]


# --- client_activity -------------------------------------------------------------------------

import pymysql  # noqa: E402

from mcp_mysql_ops import server  # noqa: E402

NO_TABLE = pymysql.err.ProgrammingError(1146, "Table 'performance_schema.host_cache' doesn't exist")


def _status_rows():
    return [
        {"Variable_name": "Connections", "Value": "5000"},
        {"Variable_name": "Aborted_connects", "Value": "12"},
        {"Variable_name": "Aborted_clients", "Value": "3"},
        {"Variable_name": "Connection_errors_max_connections", "Value": "2"},
        {"Variable_name": "Connection_errors_peer_address", "Value": "1"},
    ]


def _client_session(info, accounts, hosts, perf="1", max_errors="100", sba=None):
    return FakeSession(
        info,
        [
            ("@@performance_schema", [{"v": perf}]),
            (
                "SHOW GLOBAL VARIABLES",
                [{"Variable_name": "max_connect_errors", "Value": max_errors}],
            ),
            ("SHOW GLOBAL STATUS", _status_rows()),
            ("performance_schema.accounts", accounts),
            ("performance_schema.host_cache", hosts),
            ("performance_schema.status_by_account", sba if sba is not None else []),
        ],
    )


def _acct(user, host, cur, total):
    return {"user": user, "host": host, "current_connections": cur, "total_connections": total}


def _host(ip, errors, blocked=0):
    return {
        "ip": ip,
        "host": None,
        "host_validated": 1,
        "connect_errors": errors,
        "host_blocked_errors": blocked,
        "authentication_errors": 1,
        "first_error_seen": "2026-11-10 10:00:00",
        "last_error_seen": "2026-11-12 09:00:00",
    }


def test_client_activity_mysql84_full():
    sba = [
        {"user": "app", "host": "10.0.0.5", "name": "Questions", "value": "900"},
        {"user": "app", "host": "10.0.0.5", "name": "Bytes_sent", "value": "10"},
    ]
    s = _client_session(
        MYSQL84,
        [_acct("app", "10.0.0.5", 8, 100), _acct("bi", "10.0.0.9", 2, 10)],
        [_host("10.0.0.7", 90)],
        sba=sba,
    )
    res = tools.client_activity(s, limit=5)
    assert res["skipped_checks"] == []
    assert res["max_connect_errors"] == 100
    assert res["global"]["aborted_connects"] == 12
    assert res["global"]["connection_errors"] == {"max_connections": 2, "peer_address": 1}
    assert res["accounts"][0]["share_pct"] == 80.0 and res["total_current_connections"] == 10
    assert res["hosts"][0]["pct_of_max_connect_errors"] == 90.0 and not res["hosts"][0]["blocked"]
    assert res["status_by_account"] == [
        {"user": "app", "host": "10.0.0.5", "questions": 900, "bytes_sent": 10}
    ]
    assert all(args is None or isinstance(args, list) for _, args in s.queries)


def test_client_activity_mariadb118_without_status_by_account_or_host_cache():
    s = _client_session(MARIADB118, [_acct("app", "h", 1, 1)], NO_TABLE)
    res = tools.client_activity(s)
    skipped = {c["check"]: c["reason"] for c in res["skipped_checks"]}
    assert "host_cache" in skipped and "doesn't exist" in skipped["host_cache"]
    assert "not available on mariadb" in skipped["status_by_account"]
    assert not s.sql_seen("status_by_account")
    assert res["accounts"][0]["user"] == "app" and res["hosts"] == []


def test_client_activity_57_has_status_by_account_but_old_mysql_skips_nothing_else():
    s = _client_session(MYSQL57, [], [])
    assert tools.client_activity(s)["skipped_checks"] == []


def test_client_activity_performance_schema_off():
    s = _client_session(MYSQL84, [], [], perf="0")
    res = tools.client_activity(s)
    assert {c["check"] for c in res["skipped_checks"]} == {
        "accounts",
        "host_cache",
        "status_by_account",
    }
    assert res["global"]["aborted_connects"] == 12  # global counters still answer
    assert not s.sql_seen(r"performance_schema\.(accounts|host_cache|status_by_account)")


def test_client_findings_blocked_near_and_dominant():
    ca = tools.client_activity(
        _client_session(
            MYSQL84,
            [_acct("app", "a", 9, 9), _acct("bi", "b", 3, 3)],
            [_host("1.1.1.1", 100), _host("2.2.2.2", 85), _host("3.3.3.3", 10, blocked=4)],
        )
    )
    skipped: list[dict[str, str]] = []
    found = {f["id"]: f for f in advisor.client_findings(ca, skipped)}
    assert found["client_host_blocked"]["severity"] == "critical"
    assert "1.1.1.1" in found["client_host_blocked"]["detail"]
    assert "3.3.3.3" in found["client_host_blocked"]["detail"]
    assert found["client_host_near_block"]["severity"] == "warning"
    assert "2.2.2.2" in found["client_host_near_block"]["detail"]
    assert found["client_account_dominant"]["severity"] == "info"
    assert skipped == []


def test_client_findings_quiet_and_skips_propagate():
    ca = tools.client_activity(
        _client_session(
            MYSQL84, [_acct("a", "x", 6, 6), _acct("b", "y", 6, 6)], [_host("2.2.2.2", 79)]
        )
    )
    assert advisor.client_findings(ca, []) == []
    off = tools.client_activity(_client_session(MYSQL84, [], [], perf="0"))
    skipped: list[dict[str, str]] = []
    advisor.client_findings(off, skipped)
    assert {c["check"] for c in skipped} >= {"clients.accounts", "clients.host_cache"}
    denied: list[dict[str, str]] = []
    advisor.client_findings({"available": False, "reason": "denied"}, denied)
    assert denied == [{"check": "clients", "reason": "denied"}]


def test_health_check_clients_section_runs_last_and_feeds_findings():
    s = FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"v": 1}]),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "max_connect_errors", "Value": "10"}]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
            ("performance_schema.accounts", []),
            ("performance_schema.host_cache", [_host("9.9.9.9", 10, blocked=1)]),
            ("performance_schema.status_by_account", []),
            (".", pymysql.err.OperationalError(1227, "denied")),
        ],
    )
    report = tools.health_check(s)
    assert list(report["timings"])[-1] == "clients"
    assert any(f["id"] == "client_host_blocked" for f in report["findings"])


def test_client_activity_registered_and_sensitive():
    assert "client_activity" in server.TOOL_GROUPS["sensitive"]
    assert "client_activity" in server.tool_names()


# --- item 2: optimizer histograms ----------------------------------------------------------

import json  # noqa: E402
from datetime import datetime  # noqa: E402
from pathlib import Path  # noqa: E402

from .test_round6 import td_session  # noqa: E402

FIXDIR = Path(__file__).parent / "fixtures"
HIST_RX = "COLUMN_STATISTICS|mysql.column_stats"


def _hist_rows(name):
    return json.loads((FIXDIR / f"histograms_{name}.json").read_text(encoding="utf-8"))["rows"]


def test_read_histograms_mysql84_normalizes_json_text():
    s = FakeSession(MYSQL84, [(HIST_RX, _hist_rows("mysql84"))])
    r = tools.read_histograms(s, "app", "orders")
    assert r["available"]
    by = {h["column_name"]: h for h in r["histograms"]}
    assert by["status"]["buckets"] == 4 and by["status"]["low_selectivity"] is True
    assert by["created_at"]["sampling_rate"] == 0.25 and by["created_at"]["buckets"] == 100
    assert by["created_at"]["histogram_type"] == "equi-height"
    sql, args = s.queries[0]
    assert "information_schema.COLUMN_STATISTICS" in sql and "app" in args and "orders" in args
    assert "app" not in sql  # names are bind parameters only


def test_read_histograms_mariadb118_uses_column_stats():
    s = FakeSession(MARIADB118, [(HIST_RX, _hist_rows("mariadb118"))])
    r = tools.read_histograms(s, "app", "orders")
    assert "mysql.column_stats" in s.queries[0][0]
    by = {h["column_name"]: h for h in r["histograms"]}
    assert by["status"]["histogram_type"] == "JSON_HB" and by["status"]["buckets"] == 254
    assert by["status"]["last_updated"] is None and by["amount"]["low_selectivity"] is None


def test_read_histograms_mysql57_issues_no_query():
    s = FakeSession(MYSQL57, [])
    r = tools.read_histograms(s, "app", "orders")
    assert r["available"] is False and "8.0" in r["reason"]
    assert s.queries == []


def test_read_histograms_error_is_fail_soft():
    import pymysql

    denied = pymysql.err.OperationalError(1142, "SELECT command denied")
    s = FakeSession(MARIADB118, [(HIST_RX, denied)])
    r = tools.read_histograms(s)
    assert r["available"] is False and "denied" in r["reason"]


def test_table_detail_reports_histograms_and_per_column():
    s = td_session(extra=[(HIST_RX, _hist_rows("mysql84"))])
    d = tools.table_detail(s, "app", "orders")
    assert d["histograms"]["count"] == 2 and d["skipped_checks"] == []
    assert all("histogram" not in c for c in d["columns"])  # fixture columns differ from id


def test_table_detail_histogram_column_attached():
    rows = [dict(_hist_rows("mysql84")[0], column_name="id")]
    d = tools.table_detail(td_session(extra=[(HIST_RX, rows)]), "app", "orders")
    assert d["columns"][0]["histogram"]["histogram_type"] == "singleton"


def test_table_detail_57_skips_histograms_without_query():
    s = td_session(info=MYSQL57)
    d = tools.table_detail(s, "app", "orders")
    assert d["histograms"]["available"] is False
    assert d["skipped_checks"][0]["check"] == "histograms"
    assert s.sql_seen("COLUMN_STATISTICS|column_stats") == []


def test_schema_review_flags_only_stale_mysql_histograms():
    s = session(MYSQL84, [table("orders")], [], [])
    s.responses.insert(0, (re.compile(HIST_RX, re.I), _hist_rows("mysql84")))
    r = tools.schema_review(s)["stale_histograms"]
    assert r["available"] and r["threshold_days"] == 30
    assert [i["column_name"] for i in r["items"]] == ["created_at"]
    assert r["items"][0]["severity"] == "info"


def test_schema_review_mariadb_histograms_have_no_age():
    s = session(MARIADB118, [table("orders")], [], [])
    s.responses.insert(0, (re.compile(HIST_RX, re.I), _hist_rows("mariadb118")))
    r = tools.schema_review(s)["stale_histograms"]
    assert r["available"] and r["count"] == 0


def test_schema_review_57_skipped_check():
    s = session(MYSQL57, [table("orders")], [], [])
    rep = tools.schema_review(s)
    assert rep["stale_histograms"]["available"] is False
    assert rep["skipped_checks"][0]["check"] == "histograms"
    assert s.sql_seen("COLUMN_STATISTICS|column_stats") == []


def test_stale_histograms_pure():
    rows = [{"column_name": "a", "last_updated": "2026-01-01 00:00:00"}, {"column_name": "b"}]
    out = advisor.stale_histograms(rows, datetime(2026, 11, 12), parse=tools.parse_timestamp)
    assert [i["column_name"] for i in out] == ["a"]
    assert advisor.stale_histograms(rows, None) == []


def test_index_advice_for_plan_histogram_notes():
    from .test_round5 import load_explain

    d = load_explain("mysql84_single")
    hist = {"a": {"histogram_type": "singleton", "buckets": 3, "low_selectivity": True}}
    out = advisor.index_advice_for_plan(
        "d" * 32, "opsdb", d["sql"], d["plan"], lambda sch, tbl: {}, lambda sch, tbl: hist
    )
    notes = out["advice"][0]["histogram_notes"]
    assert notes and "singleton" in notes[0]
    plain = advisor.index_advice_for_plan(
        "d" * 32, "opsdb", d["sql"], d["plan"], lambda sch, tbl: {}
    )
    assert plain["advice"][0]["histogram_notes"] == []


def test_index_advice_tool_histogram_note_and_skip_on_57():
    from .test_round5 import advice_session

    s = advice_session()
    s.responses.insert(
        0,
        (
            re.compile(HIST_RX, re.I),
            [
                dict(
                    _hist_rows("mysql84")[0],
                    table_name="ia_t",
                    column_name="a",
                    table_schema="opsdb",
                )
            ],
        ),
    )
    r = tools.index_advice(s)
    assert r["advice"][0]["histogram_notes"] and r["skipped_checks"] == []
