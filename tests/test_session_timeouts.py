"""open_session applies a server-side statement time limit and lock_wait_timeout.

MySQL 5.7.8+/8.x use ``max_execution_time`` (ms), MariaDB 10.1.1+ uses ``max_statement_time`` (s).
Servers that reject the variable (errors 1193 unknown variable, 1231 invalid value) must not break
connect.
"""

from __future__ import annotations

from typing import Any

import pymysql
import pytest

from mcp_mysql_ops import db
from mcp_mysql_ops.compat import parse_version
from mcp_mysql_ops.db import Settings, open_session


class _Cursor:
    def __init__(self, conn: _Conn) -> None:
        self.conn = conn

    def __enter__(self) -> _Cursor:
        return self

    def __exit__(self, *a: object) -> None:
        return None

    def execute(self, sql: str, args: Any = None) -> None:
        self.conn.executed.append(sql)
        if self.conn.fail_on and self.conn.fail_on in sql:
            raise pymysql.err.OperationalError(self.conn.fail_code, "boom")


class _Conn:
    def __init__(self, fail_on: str = "", fail_code: int = 0) -> None:
        self.executed: list[str] = []
        self.fail_on = fail_on
        self.fail_code = fail_code
        self.closed = False

    def cursor(self, *a: object) -> _Cursor:
        return _Cursor(self)

    def close(self) -> None:
        self.closed = True


def _open(monkeypatch: pytest.MonkeyPatch, version: str, comment: str = "", **kw: Any) -> _Conn:
    conn = _Conn(**kw)
    info = parse_version(version, comment)
    monkeypatch.setattr(db, "_establish", lambda settings, sleep: (conn, info))
    settings = Settings(query_timeout=30, lock_wait_timeout=5)
    with open_session(settings):
        pass
    assert conn.closed
    return conn


@pytest.mark.parametrize(
    ("version", "comment", "expected"),
    [
        ("5.7.44", "", "SET SESSION max_execution_time = 30000"),
        ("8.4.0", "", "SET SESSION max_execution_time = 30000"),
        ("10.6.18-MariaDB", "mariadb.org binary", "SET SESSION max_statement_time = 30"),
    ],
)
def test_statement_limit_variable_chosen(
    monkeypatch: pytest.MonkeyPatch, version: str, comment: str, expected: str
) -> None:
    conn = _open(monkeypatch, version, comment)
    assert expected in conn.executed
    assert "SET SESSION lock_wait_timeout = 5" in conn.executed
    assert "SET SESSION TRANSACTION READ ONLY" in conn.executed


def test_old_mysql_has_no_statement_limit_but_keeps_lock_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = _open(monkeypatch, "5.6.51")
    assert not any("max_execution_time" in s or "max_statement_time" in s for s in conn.executed)
    assert "SET SESSION lock_wait_timeout = 5" in conn.executed


@pytest.mark.parametrize("code", [1193, 1231])
@pytest.mark.parametrize(
    ("version", "comment", "var"),
    [
        ("5.7.44", "", "max_execution_time"),
        ("8.4.0", "", "max_execution_time"),
        ("10.6.18-MariaDB", "mariadb.org binary", "max_statement_time"),
    ],
)
def test_unsupported_statement_limit_does_not_break_connect(
    monkeypatch: pytest.MonkeyPatch, code: int, version: str, comment: str, var: str
) -> None:
    conn = _open(monkeypatch, version, comment, fail_on=var, fail_code=code)
    assert any(var in s for s in conn.executed)
    # later setup still ran after the rejected SET
    assert "SET SESSION lock_wait_timeout = 5" in conn.executed


def test_zero_timeout_skips_statement_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = _Conn()
    monkeypatch.setattr(db, "_establish", lambda s, sl: (conn, parse_version("8.4.0", "")))
    with open_session(Settings(query_timeout=0, lock_wait_timeout=0)):
        pass
    assert not any("max_execution_time" in s for s in conn.executed)
    assert not any("lock_wait_timeout" in s for s in conn.executed)
