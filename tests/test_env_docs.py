"""Every environment variable the code reads is documented in docs/configuration.md."""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "mcp_mysql_ops"
DOC = ROOT / "docs" / "configuration.md"
ENV_NAME = re.compile(r"(?:MYSQL|MCP)_[A-Z0-9_]+")


def env_vars_in_src() -> dict[str, set[str]]:
    """Names that appear as whole string constants (os.environ[...], .get(...), name tuples and
    the Settings docs), mapped to the files using them. Docstrings and messages are sentences,
    so a whole-string match only catches the names themselves."""
    found: dict[str, set[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and ENV_NAME.fullmatch(node.value)
            ):
                found.setdefault(node.value, set()).add(path.name)
    return found


def test_the_scan_finds_the_known_variables():
    found = env_vars_in_src()
    for name in (
        "MYSQL_HOST",
        "MYSQL_PASSWORD_FILE",
        "MCP_AUTH_TOKEN",
        "MYSQL_HEALTH_BUDGET_SECONDS",
    ):
        assert name in found, name
    assert len(found) >= 25


def test_every_env_var_read_in_src_is_documented():
    text = DOC.read_text(encoding="utf-8")
    missing = {n: sorted(f) for n, f in env_vars_in_src().items() if f"`{n}`" not in text}
    assert not missing, f"not in docs/configuration.md: {missing}"


def test_documented_env_vars_exist_in_src():
    documented = set(re.findall(r"`((?:MYSQL|MCP)_[A-Z0-9_]+)`", DOC.read_text(encoding="utf-8")))
    stale = documented - set(env_vars_in_src())
    assert not stale, f"documented but never read in src/: {sorted(stale)}"
