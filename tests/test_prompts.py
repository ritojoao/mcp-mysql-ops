import re
from importlib import metadata
from pathlib import Path

import pytest
from fastmcp import Client

import mcp_mysql_ops
from mcp_mysql_ops.server import mcp

README = (Path(__file__).resolve().parent.parent / "docs" / "tools.md").read_text(encoding="utf-8")

PROMPTS = {
    "triage_overview": [{}],
    "slow_query_investigation": [{}, {"schema": "shop"}],
    "replication_lag": [{}, {"channel": "ch1"}],
    "lock_contention": [{}],
}

SQL_WORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|FROM|WHERE)\b")


def _readme_prompts() -> set[str]:
    section = README.split("\n## Prompts", 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"^\|\s*`([a-z_]+)`\s*\|", section, re.M))


async def _tool_names() -> set[str]:
    async with Client(mcp) as c:
        return {t.name for t in await c.list_tools()}


async def test_prompts_listed():
    async with Client(mcp) as c:
        names = {p.name for p in await c.list_prompts()}
    assert names == set(PROMPTS)


def test_readme_prompts_match_registered():
    assert _readme_prompts() == set(PROMPTS)


@pytest.mark.parametrize(
    ("name", "args"), [(n, a) for n, variants in PROMPTS.items() for a in variants]
)
async def test_prompt_renders(name, args):
    async with Client(mcp) as c:
        res = await c.get_prompt(name, args)
    text = "\n".join(m.content.text for m in res.messages)
    assert text.strip()
    assert "read-only" in text
    for word in ("KILL", "DDL", "SET GLOBAL", "human operator"):
        assert word in text
    # the only SQL-ish uppercase words allowed are the ones naming what is forbidden
    assert not SQL_WORDS.search(text)
    for value in args.values():
        assert value in text


async def test_optional_args_change_text_only_when_given():
    async with Client(mcp) as c:
        a = (await c.get_prompt("slow_query_investigation", {})).messages[0].content.text
        b = (await c.get_prompt("slow_query_investigation", {"schema": "shop"})).messages[0]
    assert "shop" not in a
    assert "shop" in b.content.text


async def test_prompts_reference_existing_tools_only():
    tools = await _tool_names()
    async with Client(mcp) as c:
        for name, variants in PROMPTS.items():
            for args in variants:
                text = (await c.get_prompt(name, args)).messages[0].content.text
                called = set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", text))
                called -= {
                    "read_only",
                    "innodb_print_all_deadlocks",
                    "skipped_checks",
                    "min_severity",
                    "counts_by_severity",
                }
                assert called & tools, name
                assert called <= tools, (name, called - tools)


def test_version_matches_metadata():
    assert mcp_mysql_ops.__version__ == metadata.version("mcp-mysql-ops")
