"""Column aliases must be quoted when a server version reserves the word (READS in MySQL 8.4)."""

from __future__ import annotations

import pathlib
import re

SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "mcp_mysql_ops"
RESERVED = ("reads", "writes")
PATTERN = re.compile(r"\bAS\s+(" + "|".join(RESERVED) + r")\b", re.IGNORECASE)


def test_no_unquoted_reads_alias_in_sql():
    bad = []
    for path in SRC.rglob("*.py"):
        for no, line in enumerate(path.read_text().splitlines(), 1):
            if PATTERN.search(line):
                bad.append(f"{path.relative_to(SRC)}:{no}: {line.strip()}")
    assert not bad, "\n".join(bad)
