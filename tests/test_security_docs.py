"""The README grant block must match what access_check expects."""

from __future__ import annotations

import re
from pathlib import Path

from mcp_mysql_ops.rules.accounts import assess_grants
from tests.fakes import MARIADB118

README = Path(__file__).resolve().parent.parent / "docs" / "configuration.md"


def _grant_block() -> list[str]:
    text = README.read_text(encoding="utf-8")
    section = text.split("## Security model", 1)[1].split("\n## ", 1)[0]
    return re.search(r"```sql\n(.*?)```", section, re.S).group(1).splitlines()  # type: ignore[union-attr]


def _parse() -> tuple[set[str], set[str]]:
    """(required labels, optional labels) in the labels assess_grants uses."""
    required: set[str] = set()
    optional: set[str] = set()
    target = required
    for line in _grant_block():
        line = line.strip()
        if line.startswith("-- optional"):
            target = optional
        elif line.startswith("--"):
            target = required
        m = re.match(r"GRANT (.+?) ON (\S+) TO ", line)
        if not m:
            continue
        privs = [p.strip().upper() for p in m.group(1).split(",")]
        # a runnable placeholder in the docs, `<app_schema>` in the access_check output
        scope = m.group(2).replace("`your_schema`", "<app_schema>")
        for p in privs:
            target.add(p if scope == "*.*" else f"{p} ON {scope}")
    return required, optional


def test_readme_grants_match_access_check_expectations():
    expected = {m["grant"] for m in assess_grants([], MARIADB118)["missing"]}
    required, optional = _parse()
    assert required == expected
    mysql_tables = (
        "slow_log",
        "db",
        "innodb_index_stats",
        "innodb_table_stats",
        "role_edges",
        "default_roles",
        "global_priv",
    )
    assert optional == {"SELECT ON sys.*", *(f"SELECT ON mysql.{t}" for t in mysql_tables)}


def test_security_policy_has_no_personal_contact():
    text = (README.parent.parent / "SECURITY.md").read_text(encoding="utf-8")
    assert "private vulnerability reporting" in text.lower()
    assert not re.search(r"[\w.]+@[\w.]+\.\w+", text)
