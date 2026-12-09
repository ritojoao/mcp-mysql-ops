"""Read-only guard: allow-list, rejection cases, static audit of SQL literals in the tools."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from mcp_mysql_ops.db import ReadOnlyViolation, Session, Settings, check_read_only
from tests.fakes import MYSQL84, FakeSession

ACCEPT = [
    "SELECT 1",
    "  select 1  ",
    "/* c */ SELECT 1",
    "-- note\nSELECT 1",
    "# note\nSHOW GLOBAL STATUS",
    "SHOW ENGINE INNODB STATUS",
    "WITH t AS (SELECT 1) SELECT * FROM t",
    "EXPLAIN FORMAT=JSON SELECT 1",
    "explain format = json select 1",
    "(SELECT 1) UNION (SELECT 2)",
    "SELECT 'a;b', \"x; DROP\" FROM t",
    "SELECT 'it''s FOR UPDATE'",
    "SELECT `into outfile` FROM t",
    "SELECT 1 -- FOR UPDATE\n",
    "SELECT 1 /* GET_LOCK */",
    "SELECT 'SLEEP(5)'",
    "SELECT `sleep` FROM t",
    "SELECT 1 /* BENCHMARK(1,1) */",
    "SELECT 1 -- LOAD_FILE('/x')\n",
    "SELECT sleep_time FROM t",
]

REJECT = [
    "KILL 1",
    "SET GLOBAL x=1",
    "SET SESSION x=1",
    "SELECT 1; DROP TABLE t",
    "SELECT 1;",
    "EXPLAIN ANALYZE SELECT 1",
    "EXPLAIN SELECT 1",
    "SELECT * FROM t INTO OUTFILE '/tmp/x'",
    "SELECT * FROM t INTO   DUMPFILE '/tmp/x'",
    "SELECT * FROM t FOR UPDATE",
    "SELECT * FROM t LOCK IN SHARE MODE",
    "SELECT GET_LOCK('a', 1)",
    "SELECT SLEEP(10)",
    "SELECT sleep (10)",
    "SELECT BENCHMARK(100000000, MD5('x'))",
    "SELECT LOAD_FILE('/etc/passwd')",
    "SELECT RELEASE_LOCK('a')",
    "SELECT RELEASE_ALL_LOCKS()",
    "SELECT MASTER_POS_WAIT('f', 1)",
    "SELECT SOURCE_POS_WAIT('f', 1)",
    "SELECT WAIT_FOR_EXECUTED_GTID_SET('a:1')",
    "SELECT MASTER_GTID_WAIT('0-1-1', 100)",
    "SELECT WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS('a:1')",
    "SELECT /*M!100000 SLEEP(5) */ 1",
    "/* x */ DROP TABLE t",
    "-- x\nDELETE FROM t",
    "# x\nUPDATE t SET a=1",
    "/*!50000 DROP TABLE t */",
    "SELECT 1 /*!50000 ; DROP TABLE t */",
    "SELECT 1 /*!50000 +1 */",
    "SELECT 1 /*M!100000 +1 */",
    "INSERT INTO t VALUES (1)",
    "CALL p()",
    "",
]


@pytest.mark.parametrize("sql", ACCEPT)
def test_accepts(sql: str) -> None:
    check_read_only(sql)


@pytest.mark.parametrize("sql", REJECT)
def test_rejects(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)


def test_session_methods_guard_before_cursor() -> None:
    class Boom:
        def cursor(self, *a: object) -> None:
            raise AssertionError("cursor reached")

    s = Session(Boom(), MYSQL84)  # type: ignore[arg-type]
    for call in (s.all, s.one, s.scalar):
        with pytest.raises(ReadOnlyViolation):
            call("KILL 1")
    with pytest.raises(ReadOnlyViolation):
        s.first_supported(["SELECT 1; DROP TABLE t"])


def test_try_set_only_set_session() -> None:
    s = Session(None, MYSQL84)  # type: ignore[arg-type]
    with pytest.raises(ReadOnlyViolation):
        s.try_set("SET GLOBAL x = 1")
    with pytest.raises(ReadOnlyViolation):
        s.try_set("SELECT 1")
    with pytest.raises(ReadOnlyViolation):
        s.try_set("SET SESSION x = 1; DROP TABLE t")


def test_fake_session_uses_guard() -> None:
    fake = FakeSession(MYSQL84, [(".", [{"a": 1}])])
    with pytest.raises(ReadOnlyViolation):
        fake.all("KILL 1")


def test_lock_wait_timeout_setting() -> None:
    assert Settings.from_env({}).lock_wait_timeout == 5
    assert Settings.from_env({"MYSQL_LOCK_WAIT_TIMEOUT": "2"}).lock_wait_timeout == 2


_SRC = Path(__file__).resolve().parents[1] / "src" / "mcp_mysql_ops"
_START = re.compile(r"\s*(SELECT|SHOW|WITH|EXPLAIN\s+FORMAT\s*=\s*JSON)\s", re.I)


def _sql_literals() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    """Every string constant (f-string placeholders blanked) that looks like a statement."""
    files = ["tools.py", "advisor.py"]
    files += sorted(f"collectors/{p.name}" for p in (_SRC / "collectors").glob("*.py"))
    for name in files:
        tree = ast.parse((_SRC / name).read_text(encoding="utf-8"))
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                first = node.body[0] if node.body else None
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    docstrings.add(id(first.value))
        for node in ast.walk(tree):
            text: str | None = None
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if id(node) not in docstrings:
                    text = node.value
            elif isinstance(node, ast.JoinedStr):
                text = "".join(v.value if isinstance(v, ast.Constant) else "x" for v in node.values)
            if text and _START.match(text) and "privilege" not in text:  # skip prose messages
                found.append((name, text))
    return found


def test_static_audit_finds_literals() -> None:
    assert len(_sql_literals()) > 50


def test_static_audit_every_literal_passes_guard() -> None:
    for name, sql in _sql_literals():
        try:
            check_read_only(sql)
        except ReadOnlyViolation as exc:
            pytest.fail(f"{name}: {exc}: {sql[:80]!r}")


def test_static_audit_covers_slow_log_select() -> None:
    hits = [sql for _, sql in _sql_literals() if "mysql.slow_log" in sql]
    assert hits, "the mysql.slow_log SELECT must be inside the audited literals"
    for sql in hits:
        check_read_only(sql)
        assert re.search(r"\bFROM\s+mysql\.slow_log\b", sql, re.I)
        assert "%s" in sql and "ORDER BY start_time DESC" in sql


def test_static_audit_covers_binlog_events_statement() -> None:
    hits = [sql for name, sql in _sql_literals() if "SHOW BINLOG EVENTS" in sql]
    assert hits, "the SHOW BINLOG EVENTS statement must be inside the audited literals"
    for sql in hits:
        check_read_only(sql)
        assert sql.startswith("SHOW BINLOG EVENTS IN '"), sql
    check_read_only("SHOW BINLOG EVENTS IN 'binlog.000002' FROM 4 LIMIT 50")
    for hostile in ("SHOW BINLOG EVENTS IN 'a'; DROP TABLE t -- ' FROM 4 LIMIT 5",):
        with pytest.raises(ReadOnlyViolation):
            check_read_only(hostile)
