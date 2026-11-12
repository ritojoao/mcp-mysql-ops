"""A tool refused for lack of privilege degrades to available=false; bad credentials still raise."""

from __future__ import annotations

import contextlib

import pymysql
import pytest
from fastmcp.exceptions import ToolError

from mcp_mysql_ops import server
from mcp_mysql_ops.db import Settings


@pytest.fixture
def fake_session(monkeypatch):
    @contextlib.contextmanager
    def opener(settings):
        yield object()

    monkeypatch.setattr(server, "open_session", opener)
    server.set_settings(Settings(host="h", port=1, user="u", password="pw-secret-1"))
    yield
    server.set_settings(None)


def _raiser(code: int, msg: str):
    def long_transactions(s):
        raise pymysql.err.OperationalError(code, msg)

    return long_transactions


@pytest.mark.parametrize("code", [1044, 1142, 1143, 1227])
def test_privilege_errors_degrade(fake_session, code):
    out = server.run(_raiser(code, "denied for the account"))
    assert out["available"] is False
    assert out["reason"] == "denied for the account"
    assert "access_check" in out["advice"]
    assert out["skipped_checks"] == [
        {"check": "long_transactions", "reason": "denied for the account"}
    ]


def test_bad_credentials_still_raise_without_password(fake_session):
    with pytest.raises(ToolError) as e:
        server.run(_raiser(1045, "Access denied for user 'u' (using password: YES)"))
    assert "1045" in str(e.value)
    assert "pw-secret-1" not in str(e.value)


def test_other_database_errors_still_raise(fake_session):
    with pytest.raises(ToolError):
        server.run(_raiser(1064, "syntax error"))


@pytest.mark.parametrize("code", [1044, 1142, 1227])
def test_failover_readiness_degrades_through_run(monkeypatch, code):
    """failover_readiness on a refused account answers with a dict, never a ToolError."""
    from mcp_mysql_ops.collectors import failover
    from tests.fakes import MYSQL84, FakeSession

    err = pymysql.err.OperationalError(code, "denied for the account")
    session = FakeSession(MYSQL84, [(r"information_schema\.PROCESSLIST|processlist", err)])

    @contextlib.contextmanager
    def opener(settings):
        yield session

    def refused(s, include_raw=False):
        raise err

    monkeypatch.setattr(server, "open_session", opener)
    monkeypatch.setattr(failover, "replication_status", refused)
    server.set_settings(Settings(host="h", port=1, user="u", password="pw-secret-1"))
    try:
        out = server.run(failover.failover_readiness)
    finally:
        server.set_settings(None)
    assert isinstance(out, dict)
    assert out.get("available") is False
    assert any(f["id"] == "failover_privilege_missing" for f in out["findings"])
