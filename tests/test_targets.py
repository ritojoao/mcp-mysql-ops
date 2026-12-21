"""Named multi-instance targets: file parsing, routing, list_targets."""

from __future__ import annotations

import json
from contextlib import contextmanager

import pytest
from fastmcp.exceptions import ToolError

from mcp_mysql_ops import server
from mcp_mysql_ops.db import ConfigError, Settings
from tests.fakes import MYSQL84, FakeSession


def write(tmp_path, data):
    f = tmp_path / "targets.json"
    f.write_text(json.dumps(data), encoding="utf-8")
    return str(f)


def env_for(tmp_path, data, **extra):
    return {"MYSQL_TARGETS_FILE": write(tmp_path, data), **extra}


def test_targets_parsed_and_listed(tmp_path):
    pw = tmp_path / "pw"
    pw.write_text("s3cret\n")
    s = Settings.from_env(
        env_for(
            tmp_path,
            {"replica": {"host": "r1", "port": 3307, "user": "mon", "password_file": "pw"}},
            MYSQL_HOST="primary",
        )
    )
    assert s.target_names() == ["default", "replica"]
    r = s.for_target("replica")
    assert (r.host, r.port, r.user, r.password) == ("r1", 3307, "mon", "s3cret")
    assert s.for_target(None).host == "primary"
    assert s.for_target("default").host == "primary"


def test_inline_password_rejected(tmp_path):
    with pytest.raises(ConfigError, match="inline 'password'") as exc:
        Settings.from_env(env_for(tmp_path, {"a": {"host": "h", "password": "hunter2"}}))
    assert "hunter2" not in str(exc.value)


@pytest.mark.parametrize(
    "data",
    [
        {"default": {"host": "h"}},
        {"a": {"nope": 1}},
        {"bad name": {"host": "h"}},
        {"web\n": {"host": "h"}},
        {"a": "x"},
        [],
        {"a": {"port": "abc"}},
    ],
)
def test_bad_targets_file(tmp_path, data):
    with pytest.raises(ValueError):
        Settings.from_env(env_for(tmp_path, data))


def test_missing_and_invalid_json(tmp_path):
    with pytest.raises(ConfigError, match="could not be read"):
        Settings.from_env({"MYSQL_TARGETS_FILE": str(tmp_path / "nope.json")})
    f = tmp_path / "bad.json"
    f.write_text("{oops")
    with pytest.raises(ConfigError, match="not valid JSON"):
        Settings.from_env({"MYSQL_TARGETS_FILE": str(f)})


def test_main_bad_targets_file_exits_2(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(server, "_settings", None)
    monkeypatch.setenv("MYSQL_TARGETS_FILE", str(tmp_path / "nope.json"))
    with pytest.raises(SystemExit) as exc:
        server.main(["--transport", "stdio"])
    assert exc.value.code == 2
    assert "MYSQL_TARGETS_FILE" in capsys.readouterr().err


def test_unknown_target_lists_valid_names(tmp_path):
    s = Settings.from_env(env_for(tmp_path, {"replica": {"host": "r1"}}))
    with pytest.raises(ConfigError, match="Valid targets: default, replica"):
        s.for_target("nope")


@pytest.fixture
def seen(monkeypatch, tmp_path):
    hosts: list[str] = []

    @contextmanager
    def fake_open(settings):
        hosts.append(settings.host)
        yield FakeSession(MYSQL84, [(".", [])])

    monkeypatch.setattr(server, "open_session", fake_open)
    server.set_settings(
        Settings.from_env(env_for(tmp_path, {"replica": {"host": "r1"}}, MYSQL_HOST="primary"))
    )
    yield hosts
    server.set_settings(None)


def test_run_routes_by_target(seen):
    server.run(lambda s: {"ok": True})
    server.run(lambda s: {"ok": True}, target="replica")
    assert seen == ["primary", "r1"]


def test_run_unknown_target_is_tool_error(seen):
    with pytest.raises(ToolError, match="Valid targets: default, replica"):
        server.run(lambda s: {}, target="nope")
    assert seen == []


async def test_list_targets_has_no_secrets(tmp_path):
    from fastmcp import Client

    pw = tmp_path / "pw"
    pw.write_text("hunter2")
    server.set_settings(
        Settings.from_env(env_for(tmp_path, {"replica": {"host": "r1", "password_file": str(pw)}}))
    )
    try:
        async with Client(server.mcp) as client:
            res = await client.call_tool("list_targets", {})
    finally:
        server.set_settings(None)
    out = res.data
    assert out["count"] == 2
    assert [t["name"] for t in out["targets"]] == ["default", "replica"]
    text = json.dumps(out)
    assert "hunter2" not in text and "password" not in text and str(pw) not in text
