"""End to end: the server as a subprocess speaking MCP over stdio (FakeSession data, no DB)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import MCPError

pytestmark = pytest.mark.slow  # every test spawns the server subprocess

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "tests" / "e2e_launcher.py"
README = ROOT / "README.md"
TIMEOUT = 30


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MCP_", "MYSQL_"))}
    env.update({"MYSQL_HOST": "fake.invalid", "MYSQL_USER": "u", "MYSQL_PASSWORD": "p"})
    env.update(extra)
    return env


async def _session(fn, **extra: str):
    params = StdioServerParameters(
        command=sys.executable, args=["-I", str(LAUNCHER)], env=_env(**extra)
    )
    with anyio.fail_after(TIMEOUT):
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                init = await client.initialize()
                return await fn(client, init)


def _readme_tools() -> set[str]:
    text = README.read_text(encoding="utf-8")
    section = text.split("## Tools", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
    return set(re.findall(r"^\|\s*`([a-z_]+)`\s*\|", section, flags=re.M))


async def test_initialize_and_tools_match_readme():
    async def check(client, init):
        assert init.server_info.name
        return {t.name for t in (await client.list_tools()).tools}

    assert await _session(check) == _readme_tools()


async def test_enabled_tools_filter():
    async def check(client, init):
        return {t.name for t in (await client.list_tools()).tools}

    assert await _session(check, MCP_ENABLED_TOOLS="health_check,server_info") == {
        "health_check",
        "server_info",
    }


async def test_disabled_tools_filter():
    async def check(client, init):
        return {t.name for t in (await client.list_tools()).tools}

    names = await _session(check, MCP_DISABLED_TOOLS="health_check")
    assert "health_check" not in names and "server_info" in names


async def test_prompts_list_has_the_nine_prompts():
    async def check(client, init):
        return {p.name for p in (await client.list_prompts()).prompts}

    assert await _session(check) == {
        "triage_overview",
        "slow_query_investigation",
        "replication_lag",
        "lock_contention",
        "backup_and_capacity",
        "security_audit",
        "upgrade_readiness",
        "failover_readiness",
        "maintenance_window",
    }


async def test_health_check_returns_json_within_budget():
    async def check(client, init):
        res = await client.call_tool("health_check", {})
        assert not res.is_error
        text = "".join(c.text for c in res.content if c.type == "text")
        return text

    text = await _session(check, MCP_MAX_RESPONSE_KB="8")
    data = json.loads(text)
    assert "findings" in data and "overall" in data
    assert len(text.encode()) <= 8 * 1024 * 2  # budget plus envelope slack


async def test_unknown_tool_and_bad_argument_are_protocol_errors_not_crashes():
    async def check(client, init):
        for name, args in (("no_such_tool", {}), ("health_check", {"min_severity": 12345})):
            try:
                res = await client.call_tool(name, args)
            except MCPError:
                pass
            else:
                assert res.is_error, (name, res)
        # server still alive afterwards
        return len((await client.list_tools()).tools)

    assert await _session(check) == len(_readme_tools())


def test_stdout_carries_only_protocol_frames():
    frames = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    proc = subprocess.Popen(
        [sys.executable, "-I", str(LAUNCHER)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=_env(),
        text=True,
    )
    seen: list[dict] = []
    timer = threading.Timer(TIMEOUT, proc.kill)
    timer.start()
    try:
        assert proc.stdin is not None and proc.stdout is not None
        for frame in frames:
            proc.stdin.write(json.dumps(frame) + "\n")
            proc.stdin.flush()
            if "id" in frame:  # wait for the answer before sending the next frame
                line = proc.stdout.readline()
                assert line, "server closed stdout"
                msg = json.loads(line)  # raises if anything but a JSON frame is on stdout
                assert msg["jsonrpc"] == "2.0" and msg["id"] == frame["id"]
                seen.append(msg)
        proc.stdin.close()
        rest = proc.stdout.read()
        for ln in rest.splitlines():
            if ln.strip():
                assert json.loads(ln)["jsonrpc"] == "2.0"
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    assert [m["id"] for m in seen] == [1, 2]
    assert "tools" in seen[1]["result"]
