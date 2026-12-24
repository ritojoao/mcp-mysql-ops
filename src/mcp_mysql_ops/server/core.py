"""Shared FastMCP instance, settings holder, error mapping and the ``run`` wrapper."""

from __future__ import annotations

import inspect
import logging
import sys
import time
from collections.abc import Callable
from typing import Any

import pymysql
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from .. import audit, findings_config
from ..budget import response_budget_kb, trim_to_budget
from ..db import (
    ReadOnlyViolation,
    Settings,
    _is_tls_config_error,
    open_session as open_session,
)
from ..rules._core import apply_suppressions

log = logging.getLogger("mcp_mysql_ops")


READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}


mcp = FastMCP(
    "mysql-ops-mcp",
)


_settings: Settings | None = None

# Tools disabled on this deployment (filled by cli.apply_tool_filter, read by the prompts).
_REMOVED: set[str] = set()

# Parameters that narrow a result; _NARROWING keeps the ones each registered tool accepts.
_NARROWING_PARAMS = ("schema", "limit", "sections", "pattern")
_NARROWING: dict[str, list[str]] = {}

# Connection-setup errors that have one obvious next step.
_SETUP_ADVICE = {
    1049: "Fix or unset MYSQL_DATABASE (or the target's database).",
    1130: "Ask the DBA to allow this client host for the account.",
    1820: "Reset the password with another client, then update MYSQL_PASSWORD_FILE.",
    1862: "Reset the password with another client, then update MYSQL_PASSWORD_FILE.",
    3159: "Set MYSQL_SSL_MODE=REQUIRED, or VERIFY_CA with MYSQL_SSL_CA.",
}


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings.from_env()
    return _settings


def set_settings(settings: Settings | None) -> None:
    """Override connection settings (tests)."""
    global _settings
    _settings = settings


def _where(settings: Settings | None) -> str:
    if settings is None:
        return "the server"
    return settings.unix_socket or f"{settings.host}:{settings.port}"


def map_error(exc: BaseException, settings: Settings | None) -> str:
    """Actionable ToolError text for a database or connection error. Never includes secrets."""
    attempts = getattr(exc, "mcp_attempts", 1)
    code = exc.args[0] if isinstance(exc, pymysql.err.MySQLError) and exc.args else None
    if code == 1045:
        who = f"{settings.user}@{_where(settings)}" if settings else "the configured user"
        return (
            f"MySQL error 1045: authentication failed for {who} "
            "(check MYSQL_USER / MYSQL_PASSWORD_FILE)"
        )
    if code in (1040, 1203):
        return (
            f"MySQL error {code}: too many connections on {_where(settings)}; the server or the "
            "account (max_connections / max_user_connections) is at its limit. Free a connection "
            "or retry later; this server does not retry it."
        )
    causes = (exc, getattr(exc, "original_exception", None))
    if any(_is_tls_config_error(c, True) for c in causes if c is not None):
        return (
            f"MySQL error {code or 2003}: TLS handshake with {_where(settings)} failed. Check "
            "that MYSQL_SSL_CA matches the server certificate (and MYSQL_SSL_CERT / "
            "MYSQL_SSL_KEY if set); for a hostname mismatch check MYSQL_HOST or "
            "MYSQL_SSL_VERIFY_IDENTITY. MYSQL_SSL_MODE controls verification."
        )
    if code in (2002, 2003) or (code is None and isinstance(exc, (ConnectionError, TimeoutError))):
        return (
            f"MySQL error {code or 2003}: host unreachable ({_where(settings)}) after "
            f"{attempts} attempt(s). Check that the server is running and reachable "
            "(MYSQL_HOST / MYSQL_PORT / MYSQL_SOCKET), or raise MYSQL_CONNECT_RETRIES."
        )
    if code in (2006, 2013) or isinstance(exc, pymysql.err.InterfaceError):
        return (
            f"MySQL error {code or 2013}: connection to {_where(settings)} lost after {attempts} "
            "attempt(s); the server may have restarted or failed over. Retry the call."
        )
    if code in (3024, 1969):
        return (
            f"MySQL error {code}: statement timeout (max_execution_time on MySQL, "
            "max_statement_time on MariaDB). Raise MYSQL_QUERY_TIMEOUT or narrow the call with "
            "schema/limit."
        )
    if code == 1205:
        after = f" ({settings.lock_wait_timeout} s)" if settings else ""
        return (
            "MySQL error 1205: gave up waiting for a lock (usually a metadata lock behind DDL) "
            f"after MYSQL_LOCK_WAIT_TIMEOUT{after}. Check ddl_progress or lock_waits, then retry "
            "later or raise MYSQL_LOCK_WAIT_TIMEOUT."
        )
    if code is not None:
        msg = exc.args[-1] if exc.args else str(exc)
        advice = _SETUP_ADVICE.get(code)
        return f"MySQL error {code}: {msg}" + (f" {advice}" if advice else "")
    return str(exc)


# Missing privilege on a table, column or global operation: the account cannot see this, which is
# an answer ("not visible to this account"), not a failure. 1045 (bad credentials) stays an error.
_PRIVILEGE_DENIED = frozenset({1044, 1142, 1143, 1227})


def _degraded(fn: Callable[..., Any], exc: pymysql.err.MySQLError) -> dict[str, Any]:
    """Result of a tool whose whole query was refused for lack of privilege. Never raises."""
    msg = str(exc.args[-1]) if exc.args else str(exc)
    name = getattr(fn, "__name__", "tool")
    return {
        "available": False,
        "reason": msg,
        "advice": (
            "The connected account lacks a privilege this tool needs; run access_check to see "
            "which grants are missing. This server never grants or changes privileges."
        ),
        "skipped_checks": [{"check": name, "reason": msg}],
    }


def run(
    fn: Callable[..., Any], *args: Any, target: str | None = None, **kwargs: Any
) -> dict[str, Any]:
    started = time.monotonic()
    # The caller is the registered tool function, so its name is the public tool name.
    name = sys._getframe(1).f_code.co_name
    settings: Settings | None = None
    try:
        settings = get_settings().for_target(target)
        with open_session(settings) as s:
            result: dict[str, Any] = fn(s, *args, **kwargs)
        result = apply_suppressions(result, findings_config.suppress_rules())
        result = trim_to_budget(result, response_budget_kb(), _NARROWING.get(name))
        audit.record(name, target, started, "ok")
        return result
    except pymysql.err.MySQLError as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else None
        if code in _PRIVILEGE_DENIED:
            audit.record(name, target, started, "degraded", code)
            return _degraded(fn, exc)
        audit.record(name, target, started, "error", code)
        raise ToolError(map_error(exc, settings)) from exc
    except (ConnectionError, TimeoutError) as exc:
        audit.record(name, target, started, "error")
        raise ToolError(map_error(exc, settings)) from exc
    except ValueError as exc:
        audit.record(name, target, started, "rejected")
        raise ToolError(str(exc)) from exc
    except Exception as exc:  # FastMCP logs it; the audit trail must still have the call
        outcome = "rejected" if isinstance(exc, ReadOnlyViolation) else "error"
        audit.record(name, target, started, outcome)
        raise


# Parameter descriptions that apply the same way on every tool that takes the parameter. Tool
# docstrings carry the tool-specific meaning; this fills the schema for the rest.
PARAM_DOCS = {
    "target": "Named target from list_targets (default: the default target).",
    "limit": "Maximum rows returned; values above the cap are clamped (see Output limits).",
    "schema": "Restrict to one schema (default: all non-system schemas).",
    "target_a": "First target name from list_targets.",
    "target_b": "Second target name from list_targets.",
    "include_sleeping": "Also list sleeping and daemon threads.",
    "min_time_seconds": "Only sessions running at least this many seconds.",
    "order_by": "Ranking column; one of the listed values.",
    "min_priority": "Lowest severity to include.",
    "subsystem": "Only entries from this server subsystem, for example InnoDB.",
    "include_raw": "Also return the raw SHOW REPLICA STATUS row.",
}


def _tool(fn: Callable[..., Any]) -> Any:
    registered = mcp.tool(annotations=READ_ONLY)(fn)
    accepted = inspect.signature(fn).parameters
    _NARROWING[fn.__name__] = [p for p in _NARROWING_PARAMS if p in accepted]
    for component in mcp.local_provider._components.values():
        if getattr(component, "name", None) != fn.__name__:
            continue
        parameters = getattr(component, "parameters", None)
        if parameters is None:  # a prompt that shares the tool's name
            continue
        props = parameters.get("properties", {})
        for name, doc in PARAM_DOCS.items():
            if name in props and "description" not in props[name]:
                props[name]["description"] = doc
    return registered
