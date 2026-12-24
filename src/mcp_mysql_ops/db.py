"""Connection settings and a small read-only session wrapper around PyMySQL."""

from __future__ import annotations

import datetime as dt
import decimal
import json
import os
import re
import ssl
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import pymysql
import pymysql.cursors

from .compat import ServerInfo, parse_version

# MySQL error 1064 = ER_PARSE_ERROR: the statement does not exist on this version.
_SYNTAX_ERRORS = {1064}


# Client-side errors that mean "could not reach / lost the server": 2002 cannot connect (socket),
# 2003 cannot connect (TCP), 2006 server has gone away, 2013 lost connection during the query.
RETRYABLE_CONNECT_ERRORS = frozenset({2002, 2003, 2006, 2013})
CONNECTION_LOST_ERRORS = frozenset({2006, 2013})
CONNECT_BACKOFF_SECONDS = (0.5, 1.0)  # fixed waits between attempts; the last one repeats
DEFAULT_CONNECT_RETRIES = 2

SSL_MODES = ("DISABLED", "PREFERRED", "REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY")
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


HEARTBEAT_TABLE_RE = re.compile(r"^[A-Za-z0-9_$]{1,64}\.[A-Za-z0-9_$]{1,64}$")
DEFAULT_HEARTBEAT_WARN_SECONDS = 30.0


DEFAULT_SCHEMA_SCAN_LIMIT = 20000
MIN_SCHEMA_SCAN_LIMIT = 1000
MAX_SCHEMA_SCAN_LIMIT = 1_000_000


def _schema_scan_limit(e: Mapping[str, str]) -> int:
    raw = (e.get("MYSQL_SCHEMA_SCAN_LIMIT") or "").strip()
    if not raw:
        return DEFAULT_SCHEMA_SCAN_LIMIT
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"MYSQL_SCHEMA_SCAN_LIMIT must be an integer (got {raw!r})") from None
    if not MIN_SCHEMA_SCAN_LIMIT <= value <= MAX_SCHEMA_SCAN_LIMIT:
        raise ConfigError(
            f"MYSQL_SCHEMA_SCAN_LIMIT must be between {MIN_SCHEMA_SCAN_LIMIT} and "
            f"{MAX_SCHEMA_SCAN_LIMIT} (got {value})"
        )
    return value


class ConfigError(ValueError):
    """Invalid connection settings; the message names the variable, never a secret."""


class TLSFileError(ConfigError, OSError):
    """A configured CA, certificate or key file cannot be read."""


class UnknownTarget(ConfigError):
    """A tool was called with a target name that is not configured."""


DEFAULT_TARGET = "default"
TARGET_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# targets-file key -> the environment variable whose validation it shares
_TARGET_FIELDS = {
    "host": "MYSQL_HOST",
    "port": "MYSQL_PORT",
    "unix_socket": "MYSQL_SOCKET",
    "user": "MYSQL_USER",
    "password_file": "MYSQL_PASSWORD_FILE",
    "database": "MYSQL_DATABASE",
    "ssl_ca": "MYSQL_SSL_CA",
    "ssl_cert": "MYSQL_SSL_CERT",
    "ssl_key": "MYSQL_SSL_KEY",
    "ssl_verify_identity": "MYSQL_SSL_VERIFY_IDENTITY",
    "ssl_mode": "MYSQL_SSL_MODE",
    "heartbeat_table": "MYSQL_HEARTBEAT_TABLE",
}
# process-wide knobs every target inherits from the environment
_SHARED_ENV = (
    "MYSQL_CONNECT_TIMEOUT",
    "MYSQL_QUERY_TIMEOUT",
    "MYSQL_REDACT_SQL",
    "MYSQL_LOCK_WAIT_TIMEOUT",
    "MYSQL_HEARTBEAT_WARN_SECONDS",
    "MYSQL_CONNECT_RETRIES",
    "MYSQL_SCHEMA_SCAN_LIMIT",
)


def validate_heartbeat_table(value: str | None) -> str | None:
    """``schema.table`` or None. The only identifier ever interpolated into SQL."""
    if value is None or value.strip() == "":
        return None
    value = value.strip()
    if not HEARTBEAT_TABLE_RE.fullmatch(value):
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


def _env_int_range(e: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    value = _env_int(e, name, default)
    if not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high} (got {value})")
    return value


def _connect_retries(e: Mapping[str, str]) -> int:
    n = _env_int(e, "MYSQL_CONNECT_RETRIES", DEFAULT_CONNECT_RETRIES)
    if n < 0 or n > 10:
        raise ConfigError("MYSQL_CONNECT_RETRIES must be between 0 and 10")
    return n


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
    connect_retries: int = DEFAULT_CONNECT_RETRIES  # MYSQL_CONNECT_RETRIES: extra attempts
    schema_scan_limit: int = DEFAULT_SCHEMA_SCAN_LIMIT  # MYSQL_SCHEMA_SCAN_LIMIT: table row cap
    # MYSQL_TARGETS_FILE: named instances next to the implicit "default" (this object)
    targets: Mapping[str, Settings] = field(default_factory=dict, repr=False, compare=False)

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
        targets_file = (e.get("MYSQL_TARGETS_FILE") or "").strip()
        targets = load_targets(targets_file, e) if targets_file else {}
        return cls(
            host=e.get("MYSQL_HOST", "127.0.0.1"),
            port=_env_int_range(e, "MYSQL_PORT", 3306, 1, 65535),
            user=e.get("MYSQL_USER", "root"),
            password=password,
            database=e.get("MYSQL_DATABASE") or None,
            unix_socket=e.get("MYSQL_SOCKET") or None,
            ssl_ca=ssl_ca,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            ssl_verify_identity=_env_bool(e, "MYSQL_SSL_VERIFY_IDENTITY"),
            ssl_mode=mode_raw or None,
            connect_timeout=_env_int_range(e, "MYSQL_CONNECT_TIMEOUT", 10, 1, 31536000),
            # upper bound: max_execution_time is a 32-bit count of milliseconds
            query_timeout=_env_int_range(e, "MYSQL_QUERY_TIMEOUT", 30, 0, 4294967),
            redact_sql=_env_bool(e, "MYSQL_REDACT_SQL") is not False,
            lock_wait_timeout=_env_int_range(e, "MYSQL_LOCK_WAIT_TIMEOUT", 5, 0, 31536000),
            heartbeat_table=heartbeat_table,
            heartbeat_warn_seconds=heartbeat_warn,
            connect_retries=_connect_retries(e),
            schema_scan_limit=_schema_scan_limit(e),
            targets=targets,
        )

    def target_names(self) -> list[str]:
        return [DEFAULT_TARGET, *sorted(self.targets)]

    def for_target(self, name: str | None) -> Settings:
        """Settings of a named target; None or "default" is the environment-configured instance."""
        if name is None or name == DEFAULT_TARGET:
            return self
        try:
            return self.targets[name]
        except KeyError:
            raise UnknownTarget(
                f"unknown target {name!r}. Valid targets: {', '.join(self.target_names())}"
            ) from None

    def tls_mode(self) -> str:
        """Human label of the TLS behaviour: disabled, preferred, required, verify_ca, ..."""
        kw = self.ssl_kwargs()
        if not kw:
            return "disabled"
        if self.ssl_mode:
            return self.ssl_mode.lower()
        ssl = kw["ssl"]
        if ssl.get("verify_mode") is False:
            return "required"
        return "verify_identity" if ssl.get("check_hostname") else "verify_ca"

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


def load_targets(path: str, env: Mapping[str, str]) -> dict[str, Settings]:
    """Parse MYSQL_TARGETS_FILE: ``{name: {host, port, ..., password_file}}``.

    Inline ``password`` keys are refused so secrets stay in password files. Every entry is
    validated like the environment configuration. Messages never include file contents.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except OSError as exc:
        raise ConfigError(
            f"MYSQL_TARGETS_FILE could not be read ({type(exc).__name__}: {exc.strerror})"
        ) from None
    except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError
        where = (
            f" at line {exc.lineno} column {exc.colno}"
            if isinstance(exc, json.JSONDecodeError)
            else ""
        )
        raise ConfigError(f"MYSQL_TARGETS_FILE is not valid JSON{where}") from None
    if not isinstance(raw, dict) or not raw:
        raise ConfigError("MYSQL_TARGETS_FILE must be a JSON object mapping name to settings")
    base_dir = os.path.dirname(os.path.abspath(path))
    shared = {k: env[k] for k in _SHARED_ENV if k in env}
    out: dict[str, Settings] = {}
    for name, entry in raw.items():
        if not TARGET_NAME_RE.fullmatch(name):
            raise ConfigError(
                f"MYSQL_TARGETS_FILE: target name {name!r} must be 1-64 characters of "
                "letters, digits, _ . -"
            )
        if name == DEFAULT_TARGET:
            raise ConfigError(
                "MYSQL_TARGETS_FILE: 'default' is reserved for the instance configured through "
                "MYSQL_HOST and friends"
            )
        if not isinstance(entry, dict):
            raise ConfigError(f"MYSQL_TARGETS_FILE: target {name!r} must be a JSON object")
        if "password" in entry:
            raise ConfigError(
                f"MYSQL_TARGETS_FILE: target {name!r} has an inline 'password'; use "
                "'password_file' so secrets stay out of this file"
            )
        unknown = sorted(set(entry) - set(_TARGET_FIELDS))
        if unknown:
            raise ConfigError(
                f"MYSQL_TARGETS_FILE: target {name!r} has unknown key(s) {', '.join(unknown)}. "
                f"Valid keys: {', '.join(_TARGET_FIELDS)}"
            )
        mapped = dict(shared)
        for key, value in entry.items():
            if value is None:
                continue
            if isinstance(value, bool):
                value = "true" if value else "false"
            elif not isinstance(value, (str, int)):
                raise ConfigError(
                    f"MYSQL_TARGETS_FILE: target {name!r} key {key!r} must be a scalar"
                )
            text = str(value)
            if key == "password_file" and not os.path.isabs(text):
                text = os.path.join(base_dir, text)
            mapped[_TARGET_FIELDS[key]] = text
        try:
            out[name] = Settings.from_env(mapped)
        except ConfigError as exc:
            raise ConfigError(f"MYSQL_TARGETS_FILE: target {name!r}: {exc}") from None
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
    r"\b(?:INTO|FOR\s+(?:UPDATE|SHARE)|LOCK\s+IN\s+SHARE\s+MODE|GET_LOCK)\b"
    r"|\bNEXT\s+VALUE\s+FOR\b"  # MariaDB sequence: advances it, like NEXTVAL()
    r"|\.\s*NEXTVAL\b"  # MariaDB sql_mode=ORACLE: seq.nextval advances it too
    r"|\b(?:SLEEP|BENCHMARK|LOAD_FILE|RELEASE_LOCK|RELEASE_ALL_LOCKS|MASTER_POS_WAIT"
    r"|SOURCE_POS_WAIT|WAIT_FOR_EXECUTED_GTID_SET|MASTER_GTID_WAIT|WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS"
    r"|NEXTVAL|SETVAL)\s*\(",
    re.I,
)
_ALLOWED_START = re.compile(r"(?:SELECT|SHOW|WITH)\b|EXPLAIN\s+FORMAT\s*=\s*JSON\b", re.I)
# MySQL 8.0 accepts WITH ... DELETE/UPDATE (and the parser tolerates INSERT/REPLACE forms), so a
# statement starting with WITH is only read-only when no DML keyword follows. INSERT( and REPLACE(
# are string functions; a name after a dot (t.update) is an identifier.
_WITH_DML = re.compile(r"(?<!\.)\b(?:DELETE|UPDATE|(?:INSERT|REPLACE)(?!\s*\())\b", re.I)
_WITH_START = re.compile(r"WITH\b", re.I)
_LEADING_NOISE = re.compile(r"(?:\s+|/\*(?!!|M!).*?\*/|--[ \t][^\n]*|--(?=\n)|#[^\n]*)*", re.S)


# Names of the functions _FORBIDDEN refuses. MySQL runs `sleep`(1) as the built-in SLEEP (and
# "sleep"(1) under ANSI_QUOTES), so a quoted name from this set stays in the masked text.
_REFUSED_FUNCTIONS = frozenset(
    {
        "BENCHMARK",
        "GET_LOCK",
        "LOAD_FILE",
        "MASTER_GTID_WAIT",
        "MASTER_POS_WAIT",
        "NEXTVAL",
        "RELEASE_ALL_LOCKS",
        "RELEASE_LOCK",
        "SETVAL",
        "SLEEP",
        "SOURCE_POS_WAIT",
        "WAIT_FOR_EXECUTED_GTID_SET",
        "WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS",
    }
)


def _quoted_name(sql: str, quote: str, start: int, end: int) -> str:
    """Masked form of the quoted text sql[start:end + 1].

    A quoted identifier that names a refused function is kept, so _FORBIDDEN still sees a call
    to it; comments between the name and "(" are blanked later in the same pass. Any other
    quoted text is blanked.
    """
    name = sql[start + 1 : end]
    if quote != "'" and name.upper() in _REFUSED_FUNCTIONS:
        return f" {name} "
    return " "


_QUOTE_READINGS = ("'\"", "", "'")


def _mask_literals(sql: str, escaped_quotes: str = "'\"") -> str:
    """Blank quoted strings, identifiers and comments; executable comments become ';'.

    ``escaped_quotes`` lists the quote characters whose contents honour backslash escapes. The
    default is the server default. ``""`` is NO_BACKSLASH_ESCAPES, where ``'\\'`` is a complete
    string; ``"'"`` is ANSI_QUOTES alone, where ``"..."`` is an identifier without escapes.

    A quoted name of a refused function stays visible (see _quoted_name).
    """
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if c in "'\"`":
            j = i + 1
            while j < n:
                if sql[j] == "\\" and c in escaped_quotes:
                    j += 2
                    continue
                if sql[j] == c:
                    if j + 1 < n and sql[j + 1] == c:
                        j += 2
                        continue
                    break
                j += 1
            out.append(_quoted_name(sql, c, i, j))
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
    # The guard cannot know the server's sql_mode, so it checks every way the server can read the
    # quotes: the default, NO_BACKSLASH_ESCAPES (with or without ANSI_QUOTES) and ANSI_QUOTES alone.
    # The server's own reading is one of these, so a clause it would run cannot stay hidden.
    for masked in dict.fromkeys(_mask_literals(sql, quotes) for quotes in _QUOTE_READINGS):
        if ";" in masked:
            raise ReadOnlyViolation("multiple statements or executable comments are not allowed")
        m = _FORBIDDEN.search(masked)
        if m:
            raise ReadOnlyViolation(f"clause not allowed in read-only mode: {m.group(0).upper()}")
        if _WITH_START.match(body):
            m = _WITH_DML.search(masked)
            if m:
                raise ReadOnlyViolation(
                    f"WITH must lead into a SELECT, not {m.group(0).upper()}, in read-only mode"
                )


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
        self.schema_scan_limit: int = DEFAULT_SCHEMA_SCAN_LIMIT
        self.scan_cache: dict[str, Any] = {}  # per-session memo of catalog counts
        self.lost: pymysql.err.MySQLError | None = None  # first connection loss seen

    @contextmanager
    def _watch(self) -> Iterator[None]:
        """Remember a lost connection, so a collector that catches the error cannot hide it."""
        try:
            yield
        except pymysql.err.MySQLError as exc:
            if self.lost is None and is_connection_lost(exc, self.conn):
                self.lost = exc
            raise

    def all(self, sql: str, args: Sequence[Any] | None = None) -> list[dict[str, Any]]:
        check_read_only(sql)
        with self._watch(), self.conn.cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute(sql, args)
            return [_clean_row(r) for r in cur.fetchall()]

    def one(self, sql: str, args: Sequence[Any] | None = None) -> dict[str, Any] | None:
        rows = self.all(sql, args)
        return rows[0] if rows else None

    def scalar(self, sql: str, args: Sequence[Any] | None = None) -> Any:
        check_read_only(sql)
        with self._watch(), self.conn.cursor() as cur:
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
            with self._watch(), self.conn.cursor() as cur:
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
        program_name="mysql-ops-mcp",
    )
    if settings.unix_socket:
        kwargs["unix_socket"] = settings.unix_socket
    else:
        kwargs["host"] = settings.host
        kwargs["port"] = settings.port
    kwargs.update(settings.ssl_kwargs())
    try:
        return pymysql.connect(**kwargs)
    except OSError:  # PyMySQL loads the TLS files before connecting and lets this through
        _check_tls_files(kwargs.get("ssl") or {})
        raise


def _check_tls_files(options: Mapping[str, Any]) -> None:
    """Raise TLSFileError naming the setting of a CA, certificate or key that cannot be read."""
    names = (("ca", "MYSQL_SSL_CA"), ("cert", "MYSQL_SSL_CERT"), ("key", "MYSQL_SSL_KEY"))
    for key, name in names:
        path = options.get(key)
        if not path:
            continue
        try:
            with open(path, "rb"):
                pass
        except OSError as exc:
            raise TLSFileError(
                f"{name} (ssl_{key} in MYSQL_TARGETS_FILE) could not be read "
                f"({type(exc).__name__}: {exc.strerror}); point it at a readable PEM file"
            ) from None


_TLS_TRANSIENT = (ssl.SSLEOFError, ssl.SSLZeroReturnError)


def _is_tls_config_error(exc: BaseException, unix_socket: bool) -> bool:
    """True if the exception or its cause/context is a TLS or CA-file failure (not transient)."""
    kinds: tuple[type[BaseException], ...] = (ssl.SSLError,)
    if not unix_socket:  # a missing socket file is transient; a missing CA file is not
        kinds += (FileNotFoundError, PermissionError)
    seen: set[int] = set()
    stack: list[BaseException | None] = [exc]
    while stack:
        cur = stack.pop()
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, _TLS_TRANSIENT):  # connection cut mid-handshake: network, not config
            continue
        if isinstance(cur, kinds):
            return True
        stack.extend((cur.__cause__, cur.__context__))
    return False


def is_retryable_connect_error(exc: BaseException, unix_socket: bool = False) -> bool:
    """True for transient connect failures (never auth, TLS or too many connections)."""
    if isinstance(exc, ConfigError) or _is_tls_config_error(exc, unix_socket):
        return False
    if isinstance(exc, pymysql.err.MySQLError):
        return bool(exc.args) and exc.args[0] in RETRYABLE_CONNECT_ERRORS
    return isinstance(exc, (OSError, ConnectionError))


def is_connection_lost(exc: BaseException, conn: Any) -> bool:
    """True when ``exc`` means the connection is gone and later statements cannot run."""
    if isinstance(exc, pymysql.err.InterfaceError):
        return True
    if exc.args and exc.args[0] in CONNECTION_LOST_ERRORS:
        return True
    return not getattr(conn, "open", True)


def _establish(
    settings: Settings, sleep: Callable[[float], None]
) -> tuple[pymysql.connections.Connection, ServerInfo]:
    """Open the connection and read the version, retrying only transient failures.

    Retries cover connection establishment and the version handshake only; nothing a tool runs
    afterwards is ever repeated. The raised exception carries ``mcp_attempts``.
    """
    retries = max(0, settings.connect_retries)
    attempt = 0
    while True:
        attempt += 1
        conn: pymysql.connections.Connection | None = None
        try:
            conn = connect(settings)
            with conn.cursor() as cur:
                cur.execute("SELECT VERSION(), @@version_comment")
                version, comment = cur.fetchone()
            return conn, parse_version(str(version), str(comment or ""))
        except Exception as exc:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001 - the connection is already broken
                    pass
            exc.mcp_attempts = attempt  # type: ignore[attr-defined]
            if attempt > retries or not is_retryable_connect_error(exc, bool(settings.unix_socket)):
                raise
            wait = CONNECT_BACKOFF_SECONDS[min(attempt - 1, len(CONNECT_BACKOFF_SECONDS) - 1)]
            sleep(wait)


@contextmanager
def open_session(
    settings: Settings, sleep: Callable[[float], None] = time.sleep
) -> Iterator[Session]:
    conn, info = _establish(settings, sleep)
    try:
        session = Session(conn, info, settings.redact_sql)
        session.heartbeat_table = validate_heartbeat_table(settings.heartbeat_table)
        session.heartbeat_warn_seconds = settings.heartbeat_warn_seconds
        session.schema_scan_limit = settings.schema_scan_limit
        # Defence in depth: tools only issue SELECT/SHOW, but make any write fail.
        session.try_set("SET SESSION TRANSACTION READ ONLY")
        session.try_set(info.statement_timeout_sql(settings.query_timeout))
        if settings.lock_wait_timeout > 0:
            session.try_set(f"SET SESSION lock_wait_timeout = {int(settings.lock_wait_timeout)}")
        try:
            yield session
        except Exception as exc:
            if session.lost is not None and exc is not session.lost:
                raise session.lost from exc
            raise
        if session.lost is not None:
            raise session.lost
    finally:
        conn.close()
