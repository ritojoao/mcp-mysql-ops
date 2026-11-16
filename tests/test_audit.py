import json

import pymysql
import pytest
from fastmcp.exceptions import ToolError

from mcp_mysql_ops import audit
from mcp_mysql_ops.server import core


class _Ctx:
    def __enter__(self):
        return object()

    def __exit__(self, *a):
        return False


@pytest.fixture
def log_file(tmp_path, monkeypatch):
    path = tmp_path / "audit.log"
    monkeypatch.setenv("MCP_AUDIT_LOG", str(path))
    monkeypatch.setattr(core, "open_session", lambda settings: _Ctx())
    monkeypatch.setattr(
        core, "get_settings", lambda: type("S", (), {"for_target": lambda self, t: object()})()
    )
    return path


def _lines(path):
    return [json.loads(x) for x in path.read_text().splitlines()]


def test_ok_call_is_logged_without_arguments(log_file):
    def collector(session, secret_filter=None):
        return {"rows": [1]}

    def my_tool():
        return core.run(collector, secret_filter="password123", target="db1")

    my_tool()
    (entry,) = _lines(log_file)
    assert entry["tool"] == "my_tool" and entry["target"] == "db1" and entry["outcome"] == "ok"
    assert "password123" not in log_file.read_text()


def test_error_and_degraded_outcomes(log_file):
    def denied(session):
        raise pymysql.err.OperationalError(1227, "Access denied")

    def broken(session):
        raise pymysql.err.OperationalError(1064, "syntax")

    assert core.run(denied)["available"] is False
    with pytest.raises(ToolError):
        core.run(broken)
    outcomes = [(e["outcome"], e["error_code"]) for e in _lines(log_file)]
    assert outcomes == [("degraded", 1227), ("error", 1064)]


def test_disabled_by_default_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("MCP_AUDIT_LOG", raising=False)
    audit.record("x", None, 0.0, "ok")
    assert list(tmp_path.iterdir()) == []


def test_unwritable_destination_never_raises(monkeypatch, tmp_path):
    monkeypatch.setenv("MCP_AUDIT_LOG", str(tmp_path / "no" / "such" / "dir" / "a.log"))
    audit.record("x", None, 0.0, "ok")
