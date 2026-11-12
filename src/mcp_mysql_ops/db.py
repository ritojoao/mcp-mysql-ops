"""Connection settings and a small read-only session wrapper around PyMySQL."""

from __future__ import annotations

import datetime as dt
import decimal
import os
import re
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import pymysql
import pymysql.cursors

from .compat import ServerInfo, parse_version

# MySQL error 1064 = ER_PARSE_ERROR: the statement does not exist on this version.
_SYNTAX_ERRORS = {1064}


SSL_MODES = ("DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY")
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


HEARTBEAT_TABLE_RE = re.compile(r"^[A-Za-z0-9_$]{1,64}\.[A-Za-z0-9_$]{1,64}$")
DEFAULT_HEARTBEAT_WARN_SECONDS = 30.0


class ConfigError(ValueError):
    """Invalid connection settings; the message names the variable, never a secret."""


def validate_heartbeat_table(value: str | None) -> str | None:
    """``schema.table`` or None. The only identifier ever interpolated into SQL."""
    if value is None or value.strip() == "":
        return None
    value = value.strip()
    if not HEARTBEAT_TABLE_RE.match(value):
        raise ConfigError(
            "MYSQL_HEARTBEAT_TABLE must look like schema.table (letters, digits, _ and $ only, "
            "64 characters per part)"
        )
    return value


def _env_int(e: Mapping[str, str], name: str, default: int) -> int:
    raw = e.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip())
    except ValueError:
        raise ConfigError(f"{name} must be an integer (got {raw!r})") from None


def _env_bool(e: Mapping[str, str], name: str) -> bool | None:
    raw = e.get(name)
    if raw is None or raw.strip() == "":
        return None
    v = raw.strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    raise ConfigError(f"{name} must be true or false (got {raw!r})")


def _read_password_file(path: str) -> str:
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            text = fh.read()
    except OSError as exc:
        raise ConfigError(
            f"MYSQL_PASSWORD_FILE could not be read ({type(exc).__name__}: {exc.strerror})"
        ) from None
    if text.endswith("\r\n"):
        return text[:-2]
    if text.endswith("\n"):
        return text[:-1]
    return text


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 3306
    user: str = "root"
    password: str = field(default="", repr=False)
    database: str | None = None
    unix_socket: str | None = None
    ssl_ca: str | None = None
    ssl_cert: str | None = None
    ssl_key: str | None = None
    ssl_verify_identity: bool | None = None  # None: true when a CA is set
    ssl_mode: str | None = None
    connect_timeout: int = 10
    query_timeout: int = 30
    redact_sql: bool = True  # MYSQL_REDACT_SQL: replace literals in raw statement text
    lock_wait_timeout: int = 5  # MYSQL_LOCK_WAIT_TIMEOUT: seconds to wait on metadata locks
    heartbeat_table: str | None = None  # MYSQL_HEARTBEAT_TABLE: pt-heartbeat table, schema.table
    heartbeat_warn_seconds: float = DEFAULT_HEARTBEAT_WARN_SECONDS  # MYSQL_HEARTBEAT_WARN_SECONDS

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env
        password = e.get("MYSQL_PASSWORD", "")
        pw_file = e.get("MYSQL_PASSWORD_FILE") or None
        if pw_file:
            if password:
                raise ConfigError("set only one of MYSQL_PASSWORD and MYSQL_PASSWORD_FILE")
            password = _read_password_file(pw_file)
        mode_raw = (e.get("MYSQL_SSL_MODE") or "").strip().upper()
        if mode_raw and mode_raw not in SSL_MODES:
            raise ConfigError(f"MYSQL_SSL_MODE must be one of {', '.join(SSL_MODES)}")
        ssl_ca = e.get("MYSQL_SSL_CA") or None
        if mode_raw in ("VERIFY_CA", "VERIFY_IDENTITY") and not ssl_ca:
            raise ConfigError(f"MYSQL_SSL_MODE={mode_raw} requires MYSQL_SSL_CA")
        ssl_cert = e.get("MYSQL_SSL_CERT") or None
        ssl_key = e.get("MYSQL_SSL_KEY") or None
        if bool(ssl_cert) != bool(ssl_key):
            raise ConfigError("MYSQL_SSL_CERT and MYSQL_SSL_KEY must be set together")
        heartbeat_table = validate_heartbeat_table(e.get("MYSQL_HEARTBEAT_TABLE"))
        warn_raw = (e.get("MYSQL_HEARTBEAT_WARN_SECONDS") or "").strip()
        try:
            heartbeat_warn = float(warn_raw) if warn_raw else DEFAULT_HEARTBEAT_WARN_SECONDS
        except ValueError:
            raise ConfigError(
                f"MYSQL_HEARTBEAT_WARN_SECONDS must be a number (got {warn_raw!r})"
            ) from None
        if heartbeat_warn <= 0:
            raise ConfigError("MYSQL_HEARTBEAT_WARN_SECONDS must be greater than 0")
        return cls(
            host=e.get("MYSQL_HOST", "127.0.0.1"),
            port=_env_int(e, "MYSQL_PORT", 3306),
            user=e.get("MYSQL_USER", "root"),
            password=password,
            database=e.get("MYSQL_DATABASE") or None,
            unix_socket=e.get("MYSQL_SOCKET") or None,
            ssl_ca=ssl_ca,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            ssl_verify_identity=_env_bool(e, "MYSQL_SSL_VERIFY_IDENTITY"),
            ssl_mode=mode_raw or None,
            connect_timeout=_env_int(e, "MYSQL_CONNECT_TIMEOUT", 10),
            query_timeout=_env_int(e, "MYSQL_QUERY_TIMEOUT", 30),
            redact_sql=_env_bool(e, "MYSQL_REDACT_SQL") is not False,
            lock_wait_timeout=_env_int(e, "MYSQL_LOCK_WAIT_TIMEOUT", 5),
            heartbeat_table=heartbeat_table,
            heartbeat_warn_seconds=heartbeat_warn,
        )

    def ssl_kwargs(self) -> dict[str, Any]:
        """PyMySQL ``ssl``/``ssl_verify_*`` kwargs for these settings (empty: no TLS)."""
        mode = self.ssl_mode
        if mode == "DISABLED":
            return {}
        have_files = bool(self.ssl_ca or self.ssl_cert)
        if mode is None and not have_files:
            return {}
        if mode == "PREFERRED" and not have_files:
            return {}  # PyMySQL cannot fall back from TLS; PREFERRED without material is plain
        verify_identity = self.ssl_verify_identity
        if verify_identity is None:
            verify_identity = mode == "VERIFY_IDENTITY" or (mode is None and bool(self.ssl_ca))
        if mode == "VERIFY_IDENTITY":
            verify_identity = True
        ssl: dict[str, Any] = {}
        for key, value in (("ca", self.ssl_ca), ("cert", self.ssl_cert), ("key", self.ssl_key)):
            if value:
                ssl[key] = value
        out: dict[str, Any] = {}
        if self.ssl_ca and mode not in ("PREFERRED", "REQUIRED"):
            ssl["check_hostname"] = bool(verify_identity)
        else:
            # Encrypt without validating the server certificate: REQUIRED/PREFERRED semantics,
            # or client certificate only (no CA to validate against).
            ssl["check_hostname"] = False
            ssl["verify_mode"] = False
            out["ssl_verify_cert"] = False
        out["ssl"] = ssl
        return out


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


class ReadOnlyViolation(Exception):
    """A statement outside the read-only allow-list was refused before reaching the server."""


_FORBIDDEN = re.compile(
    r"\b(?:INTO\s+(?:OUTFILE|DUMPFILE)|FOR\s+UPDATE|LOCK\s+IN\s+SHARE\s+MODE|GET_LOCK)\b",
    re.I,
)
_ALLOWED_START = re.compile(r"(?:SELECT|SHOW|WITH)\b|EXPLAIN\s+FORMAT\s*=\s*JSON\b", re.I)
_LEADING_NOISE = re.compile(r"(?:\s+|/\*(?!!|M!).*?\*/|--[ \t][^\n]*|--(?=\n)|#[^\n]*)*", re.S)


def _mask_literals(sql: str) -> str:
    """Blank quoted strings, identifiers and comments; executable comments become ';'."""
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if c in "'\"`":
            j = i + 1
            while j < n:
                if sql[j] == "\\" and c != "`":
                    j += 2
                    continue
                if sql[j] == c:
                    if j + 1 < n and sql[j + 1] == c:
                        j += 2
                        continue
                    break
                j += 1
            out.append(" ")
            i = j + 1
        elif sql.startswith("/*", i):
            if sql.startswith(("/*!", "/*M!"), i):
                out.append(";")  # executable comment: version-conditional code, refuse
                i += 3
                continue
            j = sql.find("*/", i + 2)
            out.append(" ")
            i = n if j < 0 else j + 2
        elif c == "#" or (sql.startswith("--", i) and (i + 2 >= n or sql[i + 2] in " \t\r\n")):
            j = sql.find("\n", i)
            out.append(" ")
            i = n if j < 0 else j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_read_only(sql: str) -> None:
    """Raise ReadOnlyViolation unless ``sql`` is a single SELECT/SHOW/EXPLAIN FORMAT=JSON/WITH."""
    body = _LEADING_NOISE.sub("", sql, count=1).lstrip("( \t\r\n")
    if not _ALLOWED_START.match(body):
        raise ReadOnlyViolation(f"statement not allowed in read-only mode: {body[:40]!r}")
    masked = _mask_literals(sql)
    if ";" in masked:
        raise ReadOnlyViolation("multiple statements or executable comments are not allowed")
    m = _FORBIDDEN.search(masked)
    if m:
        raise ReadOnlyViolation(f"clause not allowed in read-only mode: {m.group(0).upper()}")


_SET_SESSION = re.compile(r"\s*SET\s+SESSION\s+[^;'\"`#/-]+$", re.I)


class Session:
    """One connection, read-only transaction mode, statement timeout applied."""

    def __init__(
        self, conn: pymysql.connections.Connection, info: ServerInfo, redact_sql: bool = True
    ):
        self.conn = conn
        self.info = info
        self.redact_sql = redact_sql
        self.heartbeat_table: str | None = None
        self.heartbeat_warn_seconds: float = DEFAULT_HEARTBEAT_WARN_SECONDS

    def all(self, sql: str, args: Sequence[Any] | None = None) -> list[dict[str, Any]]:
        check_read_only(sql)
        with self.conn.cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute(sql, args)
            return [_clean_row(r) for r in cur.fetchall()]

    def one(self, sql: str, args: Sequence[Any] | None = None) -> dict[str, Any] | None:
        rows = self.all(sql, args)
        return rows[0] if rows else None

    def scalar(self, sql: str, args: Sequence[Any] | None = None) -> Any:
        check_read_only(sql)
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
        if not _SET_SESSION.match(sql):
            raise ReadOnlyViolation(f"only SET SESSION is allowed here: {sql[:40]!r}")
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
    kwargs.update(settings.ssl_kwargs())
    return pymysql.connect(**kwargs)


@contextmanager
def open_session(settings: Settings) -> Iterator[Session]:
    conn = connect(settings)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT VERSION(), @@version_comment")
            version, comment = cur.fetchone()
        info = parse_version(str(version), str(comment or ""))
        session = Session(conn, info, settings.redact_sql)
        session.heartbeat_table = validate_heartbeat_table(settings.heartbeat_table)
        session.heartbeat_warn_seconds = settings.heartbeat_warn_seconds
        # Defence in depth: tools only issue SELECT/SHOW, but make any write fail.
        session.try_set("SET SESSION TRANSACTION READ ONLY")
        session.try_set(info.statement_timeout_sql(settings.query_timeout))
        if settings.lock_wait_timeout > 0:
            session.try_set(f"SET SESSION lock_wait_timeout = {int(settings.lock_wait_timeout)}")
        yield session
    finally:
        conn.close()
