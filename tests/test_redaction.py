"""MYSQL_REDACT_SQL: literals never reach the client in raw statement text."""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from mcp_mysql_ops import db, tools

from .fakes import MYSQL84, FakeSession
from .test_round5 import deadlock_text
from .test_round6 import sd_responses

SECRET_SQL = "CREATE USER 'bob'@'%' IDENTIFIED BY 'secret'"


# --- redact_sql (pure) --------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        (SECRET_SQL, "CREATE USER ?@? IDENTIFIED BY ?"),
        ("ALTER USER 'a'@'h' IDENTIFIED BY 'pw'", "ALTER USER ?@? IDENTIFIED BY ?"),
        ("SET PASSWORD FOR 'a'@'h' = 'pw'", "SET PASSWORD FOR ?@? = ?"),
        (
            "SELECT * FROM t WHERE ssn = '123-45' AND age > 42",
            "SELECT * FROM t WHERE ssn = ? AND age > ?",
        ),
        ("SELECT 1.5, .5, 1e10, -3", "SELECT ?, ?, ?, -?"),
        ("SELECT 0xDEADBEEF, 0b101, X'ab12', b'01', N'x'", "SELECT ?, ?, ?, ?, ?"),
        ("SELECT * FROM t WHERE id IN (1, 2, 3)", "SELECT * FROM t WHERE id IN (?)"),
        ("SELECT * FROM t WHERE id NOT IN ('a','b')", "SELECT * FROM t WHERE id NOT IN (?)"),
        ("SELECT _utf8mb4'abc'", "SELECT _utf8mb4?"),
        ("SELECT * FROM t1 JOIN t2 ON t1.c2 = t2.c3", "SELECT * FROM t1 JOIN t2 ON t1.c2 = t2.c3"),
    ],
)
def test_redact_sql_replaces_literals(raw, expected):
    assert tools.redact_sql(raw) == expected


def test_redact_sql_escaped_quotes_stay_inside_the_literal():
    out = tools.redact_sql("SELECT 'dou''ble secret', \"tri\"\"ple secret\"")
    assert out == "SELECT ?, ?"
    assert "secret" not in out


def test_redact_sql_backslash_quote_is_masked_whole():
    # A backslash before a quote pairs the quotes differently under NO_BACKSLASH_ESCAPES or
    # ANSI_QUOTES, and redact_sql cannot know the server's sql_mode: it masks the whole text.
    out = tools.redact_sql("SELECT 'it\\'s secret', 'dou''ble secret', \"x\\\"y secret\"")
    assert out == tools.REDACTED_UNPARSEABLE
    assert "secret" not in out


def test_redact_sql_keeps_backticked_identifiers():
    out = tools.redact_sql("SELECT `pass'word`, `a``b` FROM `db`.`t` WHERE `c` = 'x'")
    assert out == "SELECT `pass'word`, `a``b` FROM `db`.`t` WHERE `c` = ?"


def test_redact_sql_drops_comments_and_their_content():
    out = tools.redact_sql(
        "SELECT 1 /* pw='hunter2' */ FROM t -- tail 'secret'\nWHERE a = 2 # more"
    )
    assert "hunter2" not in out and "secret" not in out and "more" not in out
    assert "FROM t" in out and "a = ?" in out


def test_redact_sql_executable_comment_content_is_dropped():
    assert "secret" not in tools.redact_sql("SELECT /*!50000 'secret' */ 1")


@pytest.mark.parametrize(
    "raw",
    [
        "ALTER USER 'a'@'h' IDENTIFIED BY 'secre",  # truncated string
        "SELECT 1 /* secret",  # truncated comment
        "SELECT `secret",  # truncated identifier
    ],
)
def test_redact_sql_truncated_input_is_fully_masked(raw):
    out = tools.redact_sql(raw)
    assert out == tools.REDACTED_UNPARSEABLE
    assert "secret" not in out and "secre" not in out


def test_redact_sql_none_and_empty():
    assert tools.redact_sql(None) is None
    assert tools.redact_sql("") == ""


# --- Settings -----------------------------------------------------------------------------


def test_settings_redact_sql_default_and_off():
    assert db.Settings.from_env({}).redact_sql is True
    assert db.Settings.from_env({"MYSQL_REDACT_SQL": "false"}).redact_sql is False
    assert db.Settings.from_env({"MYSQL_REDACT_SQL": "TRUE"}).redact_sql is True
    with pytest.raises(db.ConfigError):
        db.Settings.from_env({"MYSQL_REDACT_SQL": "maybe"})


# --- tools through FakeSession --------------------------------------------------------------


def _off(s: FakeSession) -> FakeSession:
    s.redact_sql = False
    return s


def _processlist_session() -> FakeSession:
    return FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"v": 1}]),
            (
                "FROM (performance_schema.processlist|information_schema.PROCESSLIST)",
                [{"id": 3, "user": "root", "command": "Query", "query": SECRET_SQL}],
            ),
        ],
    )


def test_processlist_redacts_and_setting_off_keeps_text():
    out = tools.processlist(_processlist_session())
    assert "secret" not in json.dumps(out)
    assert out["sessions"][0]["query"] == "CREATE USER ?@? IDENTIFIED BY ?"
    raw = tools.processlist(_off(_processlist_session()))
    assert raw["sessions"][0]["query"] == SECRET_SQL


def test_long_transactions_and_lock_waits_redact():
    s = FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"v": 1}]),
            ("information_schema.INNODB_TRX t", [{"trx_id": "1", "query": SECRET_SQL}]),
            ("SHOW ENGINE INNODB STATUS", [{"Status": "History list length 5"}]),
            (
                "performance_schema.data_lock_waits",
                [
                    {
                        "waiting_pid": 1,
                        "blocking_pid": 2,
                        "waiting_query": "UPDATE t SET pw = 'secret' WHERE id = 7",
                        "blocking_query": SECRET_SQL,
                    }
                ],
            ),
            (
                "performance_schema.metadata_locks",
                [{"object_name": "t", "query": "SELECT 'secret'"}],
            ),
            ("FROM (performance_schema.processlist|information_schema.PROCESSLIST)", []),
            ("FROM information_schema.INNODB_TRX WHERE", []),
        ],
    )
    out = json.dumps(tools.long_transactions(s), default=str)
    assert "secret" not in out
    out = json.dumps(tools.lock_waits(s), default=str)
    assert "secret" not in out and "IDENTIFIED BY ?" in out
    s.redact_sql = False
    assert "secret" in json.dumps(tools.lock_waits(s), default=str)


def test_session_detail_redacts_current_and_history_statements():
    def leak(rows):
        return [{**r, "query": SECRET_SQL} if "query" in r else r for r in rows]

    responses = [(p, leak(a) if isinstance(a, list) else a) for p, a in sd_responses(locks=[])]
    s = FakeSession(MYSQL84, responses)
    out = json.dumps(tools.session_detail(s, 9), default=str)
    assert "secret" not in out and "IDENTIFIED BY ?" in out
    s2 = _off(FakeSession(MYSQL84, responses))
    assert "secret" in json.dumps(tools.session_detail(s2, 9), default=str)


def _deadlock_session(text: str) -> FakeSession:
    return FakeSession(
        MYSQL84,
        [
            ("SHOW ENGINE INNODB STATUS", [{"Status": text}]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Innodb_deadlocks", "Value": "3"}]),
            (
                "SHOW GLOBAL VARIABLES",
                [{"Variable_name": "innodb_print_all_deadlocks", "Value": "OFF"}],
            ),
            ("SELECT NOW", [{"NOW()": datetime(2026, 11, 12, 7, 20)}]),
        ],
    )


def test_deadlock_analysis_redacts_statements_and_record_dumps():
    base = deadlock_text("mysql84")
    text = base.replace(
        "UPDATE opsdb.dl_cap SET v = 2 WHERE id = 2",
        "UPDATE opsdb.dl_cap SET v = 'IDENTIFIED BY secret' WHERE id = 2",
    )
    assert "secret" in text
    out = tools.deadlock_analysis(_deadlock_session(text))
    dumped = json.dumps(out)
    assert "secret" not in dumped
    queries = [tx["query"] for tx in out["latest"]["transactions"]]
    assert any(q and "SET v = ?" in q for q in queries)
    assert all(not lk.get("record") for tx in out["latest"]["transactions"] for lk in tx["holds"])
    raw = tools.deadlock_analysis(_off(_deadlock_session(text)))
    assert "secret" in json.dumps(raw)


def test_deadlock_unparsed_raw_text_is_masked():
    text = "LATEST DETECTED DEADLOCK\n------\nsomething 'secret' unparseable"
    out = tools.deadlock_analysis(_deadlock_session(text))
    assert "secret" not in json.dumps(out)


def test_explain_digest_explains_raw_sample_but_returns_only_redacted_text():
    sample = "SELECT * FROM users WHERE email = 'a@b.c' AND id = 42"
    plan = {
        "query_block": {
            "table": {
                "table_name": "users",
                "access_type": "ALL",
                "rows_examined_per_scan": 5,
                "attached_condition": "(`users`.`email` = 'a@b.c')",
            }
        }
    }
    responses = [
        ("@@performance_schema", [{"v": 1}]),
        ("QUERY_SAMPLE_TEXT", [{"schema_name": "app", "sample": sample}]),
        ("LEFT\\(DIGEST_TEXT", [{"t": "SELECT * FROM users WHERE email = ? AND id = ?"}]),
        ("SHOW GLOBAL VARIABLES", [{"Variable_name": "max_digest_length", "Value": "1024"}]),
        ("EXPLAIN FORMAT=JSON", [{"EXPLAIN": json.dumps(plan)}]),
    ]
    s = FakeSession(MYSQL84, responses)
    out = tools.explain_digest(s, "a" * 32)
    assert out["available"] is True
    assert "a@b.c" not in json.dumps(out)
    assert any(q.startswith("EXPLAIN FORMAT=JSON") and "a@b.c" in q for q, _ in s.queries)
    s2 = _off(FakeSession(MYSQL84, responses))
    assert "a@b.c" in json.dumps(tools.explain_digest(s2, "a" * 32))
