"""--doctor: pre-flight report, exit code, actionable failure, never prints the password."""

from __future__ import annotations

import contextlib

import pymysql
import pytest

from mcp_mysql_ops import server
from mcp_mysql_ops.db import Settings

from .fakes import MYSQL84, FakeSession

SECRET = "s3cr3t-pw-value"
GRANTS = [{"Grants for svc@%": "GRANT SELECT, PROCESS ON *.* TO `svc`@`%`"}]


def _session():
    return FakeSession(
        MYSQL84,
        [
            (r"^SELECT CURRENT_USER", [{"u": "svc@%"}]),
            ("SHOW GRANTS", GRANTS),
            ("@@performance_schema", [{"v": 1}]),
            (r".", []),
        ],
    )


@pytest.fixture(autouse=True)
def _settings():
    server.set_settings(Settings(host="db.example", user="svc", password=SECRET))
    yield
    server.set_settings(None)


def test_doctor_success(monkeypatch, capsys):
    @contextlib.contextmanager
    def ok(settings):
        yield _session()

    monkeypatch.setattr(server, "open_session", ok)
    assert server.run_doctor() == 0
    out = capsys.readouterr().out
    assert "mysql 8.4.0" in out and "support: lts" in out
    assert "tls: disabled" in out and "privileges:" in out and "tools enabled:" in out
    assert "doctor: OK" in out and SECRET not in out


def test_doctor_connect_failure(monkeypatch, capsys):
    def boom(settings):
        raise pymysql.err.OperationalError(1045, f"Access denied using password {SECRET}")

    monkeypatch.setattr(server, "open_session", boom)
    assert server.run_doctor() == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "authentication failed" in out and "MYSQL_PASSWORD_FILE" in out
    assert "doctor: FAILED" in out and SECRET not in out


def test_doctor_main_exit_code(monkeypatch):
    def boom(settings):
        raise ConnectionError("down")

    monkeypatch.setattr(server, "open_session", boom)
    with pytest.raises(SystemExit) as exc:
        server.main(["--doctor"])
    assert exc.value.code == 1


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        server.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip()
