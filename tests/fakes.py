"""A Session stand-in that answers SQL from a script, so tool logic runs without a server."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.db import Session, check_read_only

MYSQL84 = ServerInfo("mysql", (8, 4, 0), "8.4.0")
MYSQL57 = ServerInfo("mysql", (5, 7, 44), "5.7.44")
MARIADB118 = ServerInfo("mariadb", (11, 8, 2), "11.8.2-MariaDB")


class FakeSession(Session):
    """``responses`` is an ordered list of ``(regex, answer)``; the first regex that matches wins.

    answer: a list of row dicts, an Exception instance (raised), or a callable
    ``(sql, args) -> list[dict] | Exception``. Unmatched SQL fails the test, which keeps the
    fake honest: every statement a tool sends must be anticipated.
    """

    def __init__(self, info: ServerInfo, responses: Sequence[tuple[str, Any]] = ()):
        super().__init__(None, info)  # type: ignore[arg-type]
        self.responses = [(re.compile(p, re.S | re.I), a) for p, a in responses]
        self.queries: list[tuple[str, Any]] = []
        self.set_statements: list[str] = []
        self.selected_db: str | None = None
        self.conn = self  # tools call s.conn.select_db(...)

    # tools use s.conn.select_db(schema)
    def select_db(self, name: str) -> None:
        self.selected_db = name

    def _answer(self, sql: str, args: Any) -> list[dict[str, Any]]:
        check_read_only(sql)  # same guard as the real Session
        self.queries.append((sql, args))
        for pattern, answer in self.responses:
            if pattern.search(sql):
                if callable(answer):
                    answer = answer(sql, args)
                if isinstance(answer, BaseException):
                    raise answer
                return [dict(r) for r in answer]
        raise AssertionError(f"FakeSession: unexpected SQL: {sql!r}")

    def all(self, sql: str, args: Sequence[Any] | None = None) -> list[dict[str, Any]]:
        return self._answer(sql, args)

    def scalar(self, sql: str, args: Sequence[Any] | None = None) -> Any:
        rows = self._answer(sql, args)
        return next(iter(rows[0].values())) if rows else None

    def try_set(self, sql: str | None) -> bool:
        if sql:
            self.set_statements.append(sql)
        return bool(sql)

    def sql_seen(self, pattern: str) -> list[str]:
        rx = re.compile(pattern, re.S | re.I)
        return [q for q, _ in self.queries if rx.search(q)]
