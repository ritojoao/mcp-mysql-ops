"""READ_WRITE is a reserved word on every MySQL series, so the alias must be quoted."""

from __future__ import annotations

import pathlib
import re

from mcp_mysql_ops.collectors.innodb import transaction_health
from tests.fakes import MYSQL84, FakeSession

SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "mcp_mysql_ops"
SUMMARY = "events_transactions_summary_global_by_event_name"
UNQUOTED_READ_WRITE = re.compile(r"\bAS\s+read_write\b", re.IGNORECASE)


def test_transaction_summary_query_quotes_the_read_write_alias():
    s = FakeSession(
        MYSQL84,
        [
            (SUMMARY, [{"total": 5, "read_write": 4, "read_only": 1}]),
            ("events_transactions_current", []),
        ],
    )
    tx = transaction_health(s, {"Com_commit": "1", "Com_rollback": "0"})
    sent = [sql for sql, _ in s.queries if SUMMARY in sql]
    assert sent and not any(UNQUOTED_READ_WRITE.search(q) for q in sent), sent
    assert tx["read_write"] == 4 and tx["read_only"] == 1


def test_no_unquoted_read_write_alias_in_sql():
    bad = []
    for path in SRC.rglob("*.py"):
        for no, line in enumerate(path.read_text().splitlines(), 1):
            if UNQUOTED_READ_WRITE.search(line):
                bad.append(f"{path.relative_to(SRC)}:{no}: {line.strip()}")
    assert not bad, "\n".join(bad)
