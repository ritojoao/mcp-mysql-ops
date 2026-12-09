"""Startup validation of MCP_TRANSPORT, MCP_PORT and MCP_LOG_LEVEL."""

from __future__ import annotations

from typing import Any

import pytest

from mcp_mysql_ops.server import cli


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("MCP_TRANSPORT", "MCP_PORT", "MCP_LOG_LEVEL", "MCP_HOST", "MCP_AUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("MYSQL_HOST", "127.0.0.1")
    monkeypatch.setenv("MYSQL_USER", "u")


@pytest.fixture
def runs(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(cli.mcp, "run", lambda **kw: calls.append(kw))
    return calls


def _fails(capsys: pytest.CaptureFixture[str], expected: str) -> None:
    with pytest.raises(SystemExit) as info:
        cli.main([])
    assert info.value.code == 2
    err = capsys.readouterr().err.strip()
    assert err.startswith("mcp-mysql-ops: ")
    assert expected in err
    assert "\n" not in err
    assert "Traceback" not in err


@pytest.mark.parametrize("value", ["abc", " ", "0", "65536", "-1", "80.5"])
def test_bad_port_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    monkeypatch.setenv("MCP_PORT", value)
    _fails(capsys, "MCP_PORT")


def test_empty_port_uses_default(
    monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]]
) -> None:
    monkeypatch.setenv("MCP_PORT", "")
    monkeypatch.setenv("MCP_TRANSPORT", "http")
    cli.main([])
    assert runs[0]["port"] == 8000


def test_valid_port_http(monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]]) -> None:
    monkeypatch.setenv("MCP_PORT", "65535")
    monkeypatch.setenv("MCP_TRANSPORT", "http")
    cli.main([])
    assert runs[0]["transport"] == "http"
    assert runs[0]["port"] == 65535


def test_bad_log_level_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MCP_LOG_LEVEL", "LOUD")
    _fails(capsys, "MCP_LOG_LEVEL")


def test_log_level_lowercase_ok(
    monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]]
) -> None:
    monkeypatch.setenv("MCP_LOG_LEVEL", "debug")
    cli.main([])
    assert runs[0]["transport"] == "stdio"


@pytest.mark.parametrize("value", ["ftp", "HTTP", "sse", " "])
def test_unknown_transport_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    monkeypatch.setenv("MCP_TRANSPORT", value)
    _fails(capsys, "MCP_TRANSPORT must be stdio or http")


@pytest.mark.parametrize("value", [None, "", "stdio"])
def test_stdio_transport_values(
    monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]], value: str | None
) -> None:
    if value is not None:
        monkeypatch.setenv("MCP_TRANSPORT", value)
    cli.main([])
    assert runs[0]["transport"] == "stdio"


def test_transport_flag_overrides_bad_env(
    monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]]
) -> None:
    monkeypatch.setenv("MCP_TRANSPORT", "ftp")
    cli.main(["--transport", "stdio"])
    assert runs[0]["transport"] == "stdio"


@pytest.mark.parametrize("value", ["STDIO", "Stdio", " stdio ", "stdio\n", "\tSTDIO"])
def test_stdio_spellings_from_main_still_start_stdio(
    monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]], value: str
) -> None:
    monkeypatch.setenv("MCP_TRANSPORT", value)
    cli.main([])
    assert runs[0]["transport"] == "stdio"


def test_http_still_selects_http(
    monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]]
) -> None:
    monkeypatch.setenv("MCP_TRANSPORT", "http")
    cli.main([])
    assert runs[0]["transport"] == "http"
    assert runs[0]["port"] == 8000


@pytest.mark.parametrize("value", ["debug", "DEBUG", "Warn", "WARN", "fatal", "NOTSET", "Info"])
def test_log_levels_accepted_on_main_still_work(
    monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]], value: str
) -> None:
    monkeypatch.setenv("MCP_LOG_LEVEL", value)
    cli.main([])
    assert runs[0]["transport"] == "stdio"


@pytest.mark.parametrize("value", ["8080", " 8080 ", "\t8080\n", "+8080"])
def test_port_spellings_that_parse_on_main_still_parse(
    monkeypatch: pytest.MonkeyPatch, runs: list[dict[str, Any]], value: str
) -> None:
    monkeypatch.setenv("MCP_TRANSPORT", "http")
    monkeypatch.setenv("MCP_PORT", value)
    cli.main([])
    assert runs[0]["port"] == 8080
