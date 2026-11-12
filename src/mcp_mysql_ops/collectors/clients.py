"""Client activity: connections and connect errors per account and host (read-only)."""

from __future__ import annotations

from typing import Any

import pymysql

from ..db import Session
from ._common import _num, _perf_schema_on, clamp

CONNECTION_STATUS = (
    "Connections",
    "Aborted_connects",
    "Aborted_clients",
    "Connection_errors_accept",
    "Connection_errors_internal",
    "Connection_errors_max_connections",
    "Connection_errors_peer_address",
    "Connection_errors_select",
    "Connection_errors_tcpwrap",
)
ACCOUNT_STATUS_NAMES = ("Questions", "Bytes_received", "Bytes_sent", "Created_tmp_disk_tables")


def _msg(exc: Exception) -> str:
    return str(exc.args[-1]) if exc.args else str(exc)


def _ts(value: Any) -> Any:
    return value.isoformat(sep=" ") if hasattr(value, "isoformat") else value


def _int_or_none(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def client_activity(s: Session, limit: int = 20) -> dict[str, Any]:
    """Connections per account (performance_schema.accounts), connect errors per host
    (performance_schema.host_cache), per-account status counters (MySQL only) and the global
    Aborted_connects / Connection_errors_* counters with max_connect_errors.

    Every source is read on its own: one that is missing, disabled or not permitted goes into
    ``skipped_checks`` and the others still answer.
    """
    limit = clamp(limit, 1, 200)
    skipped: list[dict[str, str]] = []
    result: dict[str, Any] = {"available": True}

    def skip(check: str, reason: str) -> None:
        skipped.append({"check": check, "reason": reason})

    # global counters and max_connect_errors need no performance_schema
    max_errors: int | None = None
    try:
        max_errors = _int_or_none(s.variables(["max_connect_errors"]).get("max_connect_errors"))
        status = s.status(list(CONNECTION_STATUS))
        result["global"] = {
            "connections": _int_or_none(status.get("Connections")),
            "aborted_connects": _int_or_none(status.get("Aborted_connects")),
            "aborted_clients": _int_or_none(status.get("Aborted_clients")),
            "connection_errors": {
                k[len("Connection_errors_") :]: _int_or_none(v)
                for k, v in sorted(status.items())
                if k.startswith("Connection_errors_")
            },
        }
    except pymysql.err.MySQLError as exc:
        skip("global_status", _msg(exc))
    result["max_connect_errors"] = max_errors

    try:
        perf_on = _perf_schema_on(s)
    except pymysql.err.MySQLError as exc:
        perf_on = False
        skip("performance_schema", _msg(exc))
    if not perf_on:
        for check in ("accounts", "host_cache", "status_by_account"):
            skip(check, "performance_schema is OFF")
        result.update({"accounts": [], "hosts": [], "total_current_connections": 0})
        result["skipped_checks"] = skipped
        return result

    accounts: list[dict[str, Any]] = []
    total_current = 0
    try:
        rows = s.all(
            """SELECT USER AS user, HOST AS host, CURRENT_CONNECTIONS AS current_connections,
                      TOTAL_CONNECTIONS AS total_connections
               FROM performance_schema.accounts
               WHERE USER IS NOT NULL
               ORDER BY CURRENT_CONNECTIONS DESC, TOTAL_CONNECTIONS DESC
               LIMIT 5000"""
        )
        total_current = sum(int(_num(r["current_connections"])) for r in rows)
        for r in rows[:limit]:
            cur = int(_num(r["current_connections"]))
            accounts.append(
                {
                    "user": r["user"],
                    "host": r["host"],
                    "current_connections": cur,
                    "total_connections": int(_num(r["total_connections"])),
                    "share_pct": round(100.0 * cur / total_current, 1) if total_current else 0.0,
                }
            )
    except pymysql.err.MySQLError as exc:
        skip("accounts", _msg(exc))
    result["accounts"] = accounts
    result["total_current_connections"] = total_current

    hosts: list[dict[str, Any]] = []
    try:
        rows = s.all(
            """SELECT IP AS ip, HOST AS host, HOST_VALIDATED AS host_validated,
                      SUM_CONNECT_ERRORS AS connect_errors,
                      COUNT_HOST_BLOCKED_ERRORS AS host_blocked_errors,
                      COUNT_AUTHENTICATION_ERRORS AS authentication_errors,
                      FIRST_ERROR_SEEN AS first_error_seen, LAST_ERROR_SEEN AS last_error_seen
               FROM performance_schema.host_cache
               WHERE SUM_CONNECT_ERRORS > 0 OR COUNT_HOST_BLOCKED_ERRORS > 0
               ORDER BY SUM_CONNECT_ERRORS DESC
               LIMIT %s""",
            [limit],
        )
        for r in rows:
            errors = int(_num(r["connect_errors"]))
            blocked_errors = int(_num(r["host_blocked_errors"]))
            hosts.append(
                {
                    "ip": r["ip"],
                    "host": r["host"],
                    "host_validated": r["host_validated"],
                    "connect_errors": errors,
                    "host_blocked_errors": blocked_errors,
                    "authentication_errors": int(_num(r["authentication_errors"])),
                    "first_error_seen": _ts(r["first_error_seen"]),
                    "last_error_seen": _ts(r["last_error_seen"]),
                    "pct_of_max_connect_errors": (
                        round(100.0 * errors / max_errors, 1) if max_errors else None
                    ),
                    "blocked": blocked_errors > 0 or bool(max_errors and errors >= max_errors),
                }
            )
    except pymysql.err.MySQLError as exc:
        skip("host_cache", _msg(exc))
    result["hosts"] = hosts

    if s.info.is_mariadb or not s.info.at_least(5, 7, 6):
        skip("status_by_account", f"not available on {s.info.flavor} {s.info.version_str}")
    else:
        names = ",".join(f"'{n}'" for n in ACCOUNT_STATUS_NAMES)
        try:
            rows = s.all(
                f"""SELECT USER AS user, HOST AS host, VARIABLE_NAME AS name,
                           VARIABLE_VALUE AS value
                    FROM performance_schema.status_by_account
                    WHERE USER IS NOT NULL AND VARIABLE_NAME IN ({names})
                    ORDER BY USER, HOST LIMIT %s""",
                [limit * len(ACCOUNT_STATUS_NAMES)],
            )
            by_account: dict[tuple[Any, Any], dict[str, Any]] = {}
            for r in rows:
                acct = by_account.setdefault(
                    (r["user"], r["host"]), {"user": r["user"], "host": r["host"]}
                )
                acct[str(r["name"]).lower()] = _int_or_none(r["value"])
            result["status_by_account"] = list(by_account.values())
        except pymysql.err.MySQLError as exc:
            skip("status_by_account", _msg(exc))
    result["skipped_checks"] = skipped
    return result
