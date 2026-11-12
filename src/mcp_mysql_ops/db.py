"""Connection settings and a small read-only session wrapper around PyMySQL."""

from __future__ import annotations

import datetime as dt
import decimal
import os
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import pymysql
import pymysql.cursors

from .compat import ServerInfo, parse_version

# MySQL error 1064 = ER_PARSE_ERROR: the statement does not exist on this version.
_SYNTAX_ERRORS = {1064}


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 3306
    user: str = "root"
    password: str = ""
    database: str | None = None
    unix_socket: str | None = None
    ssl_ca: str | None = None
    connect_timeout: int = 10
    query_timeout: int = 30

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env
        return cls(
            host=e.get("MYSQL_HOST", "127.0.0.1"),
            port=int(e.get("MYSQL_PORT", "3306")),
            user=e.get("MYSQL_USER", "root"),
            password=e.get("MYSQL_PASSWORD", ""),
            database=e.get("MYSQL_DATABASE") or None,
            unix_socket=e.get("MYSQL_SOCKET") or None,
            ssl_ca=e.get("MYSQL_SSL_CA") or None,
            connect_timeout=int(e.get("MYSQL_CONNECT_TIMEOUT", "10")),
            query_timeout=int(e.get("MYSQL_QUERY_TIMEOUT", "30")),
        )


def to_jsonable(value: Any) -> Any:
    if isinstance(value, decimal.Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, dt.timedelta):
        return value.total_seconds()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, set):
        return sorted(value)
    return value


def _clean_row(row: dict[str, Any]) -> dict[str, Any]:
    return {k: to_jsonable(v) for k, v in row.items()}


class Session:
    """One connection, read-only transaction mode, statement timeout applied."""

    def __init__(self, conn: pymysql.connections.Connection, info: ServerInfo):
        self.conn = conn
        self.info = info

    def all(self, sql: str, args: Sequence[Any] | None = None) -> list[dict[str, Any]]:
        with self.conn.cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute(sql, args)
            return [_clean_row(r) for r in cur.fetchall()]

    def one(self, sql: str, args: Sequence[Any] | None = None) -> dict[str, Any] | None:
        rows = self.all(sql, args)
        return rows[0] if rows else None

    def scalar(self, sql: str, args: Sequence[Any] | None = None) -> Any:
        with self.conn.cursor() as cur:
            cur.execute(sql, args)
            row = cur.fetchone()
            return to_jsonable(row[0]) if row else None

    def first_supported(self, statements: Sequence[str]) -> tuple[str, list[dict[str, Any]]]:
        """Run the first statement the server understands (newest syntax first)."""
        last: Exception | None = None
        for sql in statements:
            try:
                return sql, self.all(sql)
            except pymysql.err.ProgrammingError as exc:
                if exc.args and exc.args[0] in _SYNTAX_ERRORS:
                    last = exc
                    continue
                raise
        assert last is not None
        raise last

    def try_set(self, sql: str | None) -> bool:
        if not sql:
            return False
        try:
            with self.conn.cursor() as cur:
                cur.execute(sql)
            return True
        except pymysql.err.MySQLError:
            return False

    def variables(self, names: Sequence[str]) -> dict[str, Any]:
        if not names:
            return {}
        marks = ",".join(["%s"] * len(names))
        rows = self.all(f"SHOW GLOBAL VARIABLES WHERE Variable_name IN ({marks})", list(names))
        return {r["Variable_name"]: r["Value"] for r in rows}

    def status(self, names: Sequence[str] | None = None) -> dict[str, Any]:
        if names:
            marks = ",".join(["%s"] * len(names))
            rows = self.all(f"SHOW GLOBAL STATUS WHERE Variable_name IN ({marks})", list(names))
        else:
            rows = self.all("SHOW GLOBAL STATUS")
        return {r["Variable_name"]: r["Value"] for r in rows}


def connect(settings: Settings) -> pymysql.connections.Connection:
    kwargs: dict[str, Any] = dict(
        user=settings.user,
        password=settings.password,
        database=settings.database,
        connect_timeout=settings.connect_timeout,
        read_timeout=settings.query_timeout + 5 if settings.query_timeout > 0 else None,
        charset="utf8mb4",
        autocommit=True,
        program_name="mcp-mysql-ops",
    )
    if settings.unix_socket:
        kwargs["unix_socket"] = settings.unix_socket
    else:
        kwargs["host"] = settings.host
        kwargs["port"] = settings.port
    if settings.ssl_ca:
        kwargs["ssl"] = {"ca": settings.ssl_ca}
    return pymysql.connect(**kwargs)


@contextmanager
def open_session(settings: Settings) -> Iterator[Session]:
    conn = connect(settings)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT VERSION(), @@version_comment")
            version, comment = cur.fetchone()
        info = parse_version(str(version), str(comment or ""))
        session = Session(conn, info)
        # Defence in depth: tools only issue SELECT/SHOW, but make any write fail.
        session.try_set("SET SESSION TRANSACTION READ ONLY")
        session.try_set(info.statement_timeout_sql(settings.query_timeout))
        yield session
    finally:
        conn.close()
