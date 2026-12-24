"""Lost connections, error mapping, audit destination, response trimming and settings ranges."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import ssl

import pymysql
import pytest
from fastmcp.exceptions import ToolError

from mcp_mysql_ops import audit, changes, db, server, tools
from mcp_mysql_ops.budget import trim_to_budget
from mcp_mysql_ops.compat import parse_version
from mcp_mysql_ops.db import ConfigError, ReadOnlyViolation, Session, Settings
from mcp_mysql_ops.server import core

MYSQL = parse_version("8.4.0", "")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv("MCP_AUDIT_LOG", raising=False)
    server.set_settings(Settings(host="db.example", user="svc", password="s3cr3t-value"))
    changes.reset()
    yield
    server.set_settings(None)
    changes.reset()


class DroppingConn:
    """Answers with no rows until query number ``drop_at``, then behaves as PyMySQL does."""

    def __init__(self, drop_at: int):
        self.drop_at = drop_at
        self.count = 0
        self.open = True

    def cursor(self, cls=None):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, args=None):
        if not self.open:
            raise pymysql.err.InterfaceError(0, "")
        self.count += 1
        if self.count >= self.drop_at:
            self.open = False
            raise pymysql.err.OperationalError(2013, "Lost connection to MySQL server")

    def fetchall(self):
        return []

    def fetchone(self):
        return None

    def select_db(self, name):
        pass

    def close(self):
        pass


def _connect_to(monkeypatch, conn):
    monkeypatch.setattr(db, "_establish", lambda settings, sleep: (conn, MYSQL))


def _swallowing(s):
    """A collector that hides errors, as most do per section."""
    for _ in range(3):
        with contextlib.suppress(pymysql.err.MySQLError):
            s.all("SELECT 1")
    return {"findings": []}


@pytest.mark.parametrize("drop_at", [1, 5])
def test_swallowed_connection_loss_fails_the_tool(monkeypatch, tmp_path, drop_at):
    path = tmp_path / "audit.log"
    monkeypatch.setenv("MCP_AUDIT_LOG", str(path))
    _connect_to(monkeypatch, DroppingConn(drop_at))  # 3 SET SESSION run first
    with pytest.raises(ToolError, match=r"MySQL error 2013: connection to db.example"):
        core.run(_swallowing)
    assert '"outcome":"error","error_code":2013' in path.read_text()


def test_unguarded_query_after_loss_reports_the_first_error(monkeypatch):
    def fn(s):
        with contextlib.suppress(pymysql.err.MySQLError):
            s.all("SELECT 1")
        return s.all("SELECT 2")

    _connect_to(monkeypatch, DroppingConn(4))
    with pytest.raises(ToolError, match="MySQL error 2013"):
        core.run(fn)


@pytest.mark.parametrize("drop_at", [1, 9])
def test_health_check_does_not_report_a_dropped_connection_as_ok(monkeypatch, drop_at):
    conn = DroppingConn(drop_at)
    session = Session(conn, MYSQL)
    with pytest.raises(pymysql.err.MySQLError):
        tools.health_check(session, store_key="t")
    assert "t" not in changes._store


def test_map_error_interface_error():
    text = core.map_error(pymysql.err.InterfaceError(0, ""), None)
    assert "connection to the server lost" in text and "Retry" in text


def _tls_error():
    exc = pymysql.err.OperationalError(2003, "Can't connect")
    exc.original_exception = ssl.SSLCertVerificationError("certificate verify failed")
    return exc


def test_map_error_tls_is_not_host_unreachable():
    text = core.map_error(_tls_error(), server.get_settings())
    assert "TLS handshake" in text and "MYSQL_SSL_CA" in text
    assert "unreachable" not in text and "RETRIES" not in text


def test_map_error_lock_wait_names_the_setting():
    exc = pymysql.err.OperationalError(1205, "Lock wait timeout exceeded")
    text = core.map_error(exc, Settings(lock_wait_timeout=7))
    assert "MYSQL_LOCK_WAIT_TIMEOUT (7 s)" in text and "lock_waits" in text


@pytest.mark.parametrize(
    ("code", "advice"),
    [
        (1049, "MYSQL_DATABASE"),
        (1130, "client host"),
        (1820, "MYSQL_PASSWORD_FILE"),
        (1862, "MYSQL_PASSWORD_FILE"),
        (3159, "MYSQL_SSL_MODE=REQUIRED"),
    ],
)
def test_map_error_setup_advice_keeps_the_server_message(code, advice):
    text = core.map_error(pymysql.err.OperationalError(code, "server says"), None)
    assert text.startswith(f"MySQL error {code}: server says") and advice in text


@pytest.mark.parametrize(
    ("kwargs", "name"),
    [
        ({"ssl_ca": "/nonexistent/ca.pem"}, "MYSQL_SSL_CA"),
        ({"ssl_cert": "/nonexistent/c.pem", "ssl_key": "/nonexistent/k.pem"}, "MYSQL_SSL_CERT"),
    ],
)
def test_unreadable_tls_file_names_the_setting(kwargs, name):
    settings = Settings(**kwargs)
    with pytest.raises(ConfigError, match=name) as info:
        with db.open_session(settings, sleep=lambda s: pytest.fail("retried")):
            pass
    assert isinstance(info.value, OSError)  # fleet tools report the target, not fail
    server.set_settings(settings)
    with pytest.raises(ToolError, match=name):
        core.run(lambda s: {})


@pytest.mark.parametrize(
    ("exc", "outcome"),
    [
        (KeyError("x"), "error"),
        (ssl.SSLError("x"), "error"),
        (ReadOnlyViolation("x"), "rejected"),
    ],
)
def test_unexpected_exceptions_are_audited(monkeypatch, tmp_path, exc, outcome):
    path = tmp_path / "audit.log"
    monkeypatch.setenv("MCP_AUDIT_LOG", str(path))

    def boom(settings):
        raise exc

    monkeypatch.setattr(server, "open_session", boom)
    with pytest.raises(type(exc)):
        core.run(lambda s: {})
    assert f'"outcome":"{outcome}"' in path.read_text()


def test_audit_check_destination(monkeypatch, tmp_path):
    for good in ("", "stderr", str(tmp_path / "new.log")):
        monkeypatch.setenv("MCP_AUDIT_LOG", good)
        assert audit.check_destination() is None
    assert not (tmp_path / "new.log").exists()
    for bad in (str(tmp_path), str(tmp_path / "missing" / "a.log")):
        monkeypatch.setenv("MCP_AUDIT_LOG", bad)
        assert "MCP_AUDIT_LOG" in audit.check_destination()


def test_audit_write_failure_warns_once(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(audit, "_write_failed", False, raising=False)
    monkeypatch.setenv("MCP_AUDIT_LOG", str(tmp_path / "missing" / "a.log"))
    with caplog.at_level(logging.WARNING, logger="mcp_mysql_ops"):
        audit.record("t", None, 0.0, "ok")
        audit.record("t", None, 0.0, "ok")
    assert [r.getMessage() for r in caplog.records if "MCP_AUDIT_LOG" in r.getMessage()] == [
        "cannot write the audit log (MCP_AUDIT_LOG): No such file or directory"
    ]


def test_doctor_reports_bad_audit_path(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("MCP_AUDIT_LOG", str(tmp_path / "missing" / "a.log"))
    _connect_to(monkeypatch, DroppingConn(10_000))
    assert server.run_doctor() == 1
    out = capsys.readouterr().out
    assert "audit: FAIL: MCP_AUDIT_LOG" in out and "doctor: FAILED" in out


def test_startup_warns_on_bad_audit_path_and_still_serves(monkeypatch, tmp_path, caplog):
    served = []
    monkeypatch.setenv("MCP_AUDIT_LOG", str(tmp_path / "missing" / "a.log"))
    monkeypatch.setattr(core.mcp, "run", lambda **kw: served.append(kw))
    with caplog.at_level(logging.WARNING, logger="mcp_mysql_ops"):
        server.main([])
    assert served and "MCP_AUDIT_LOG" in caplog.text


def test_unauthenticated_http_exits_2(monkeypatch, capsys):
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    with pytest.raises(SystemExit) as info:
        server.main(["--transport", "http", "--host", "0.0.0.0"])
    assert info.value.code == 2
    assert "mysql-ops-mcp: refusing to serve HTTP on 0.0.0.0" in capsys.readouterr().err


def _within(seconds, fn):
    def expired(*_):
        raise TimeoutError("trim_to_budget did not return")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        return fn()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_trim_returns_when_the_data_cannot_fit():
    data = {"a": [1, 2, 3, 4], "b": [1, 2, 3, 4], "sql": "x" * 2000}
    out = _within(5, lambda: trim_to_budget(data, 1))
    assert out["a"] == [1] and out["b"] == [1] and out["truncated"]
    assert out["response_truncated"]["trimmed_paths"] == ["a", "b"]


@pytest.mark.parametrize(
    ("tool", "hint"),
    [
        ("users", "raise MCP_MAX_RESPONSE_KB"),
        ("variables", "narrow with limit/pattern, or raise MCP_MAX_RESPONSE_KB"),
    ],
)
def test_truncation_hint_names_only_accepted_parameters(monkeypatch, tool, hint):
    @contextlib.contextmanager
    def opened(settings):
        yield None

    monkeypatch.setattr(server, "open_session", opened)
    monkeypatch.setenv("MCP_MAX_RESPONSE_KB", "1")
    monkeypatch.setattr(tools, tool, lambda s, *a, **k: {"rows": ["x" * 100] * 50})
    out = asyncio.run(core.mcp.call_tool(tool, {})).structured_content
    assert out["response_truncated"]["hint"] == hint


@pytest.mark.parametrize(
    ("first", "second"),
    [("shard1", "shard2"), ("shard-1", "shard-2"), ("db.2024", "db.2025")],
)
def test_names_that_differ_by_digits_are_different_findings(first, second):
    def finding(name):
        return [{"id": "r", "severity": "critical", "title": f"Channel '{name}' is broken"}]

    changes.record_and_diff("t", finding(first))
    diff = changes.record_and_diff("t", finding(second))
    assert len(diff["new"]) == 1 and len(diff["resolved"]) == 1


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("Lag is 30s (93%)", "Lag is 45s (95%)"),
        ("Pool 1.5 GiB, 2.0GiB of data", "Pool 1.7 GiB, 2.5GiB of data"),
        ("long_query_time=10: up 3h20m", "long_query_time=12: up 4h05m"),
    ],
)
def test_values_are_still_masked(first, second):
    assert changes.subject_of({"title": first}) == changes.subject_of({"title": second})


@pytest.mark.parametrize(
    ("name", "value"),
    [("MYSQL_QUERY_TIMEOUT", "-30"), ("MYSQL_LOCK_WAIT_TIMEOUT", "-1")],
)
def test_negative_timeouts_are_rejected(name, value):
    with pytest.raises(ConfigError, match=name):
        Settings.from_env({name: value})


@pytest.mark.parametrize(
    ("env", "read", "connect"),
    [
        ({}, 35, 10),
        ({"MYSQL_QUERY_TIMEOUT": "7", "MYSQL_CONNECT_TIMEOUT": "3"}, 12, 3),
        ({"MYSQL_QUERY_TIMEOUT": "0"}, None, 10),
    ],
)
def test_client_side_timeouts(monkeypatch, env, read, connect):
    seen = {}
    monkeypatch.setattr(db.pymysql, "connect", lambda **kw: seen.update(kw))
    db.connect(Settings.from_env(env))
    assert seen["read_timeout"] == read and seen["connect_timeout"] == connect


def test_health_check_description_lists_every_section():
    description = {t.name: t.description for t in asyncio.run(core.mcp.list_tools())}
    words = description["health_check"]
    assert [n for n in tools.HEALTH_SECTIONS if n not in words] == []


def test_innodb_without_its_inputs_is_listed_as_skipped():
    report = tools.health_check(Session(DroppingConn(10_000), MYSQL), sections=["innodb"])
    reasons = {c["check"]: c["reason"] for c in report["skipped_checks"]}
    assert reasons["innodb"] == "needs the status and variables sections"
