"""Command line entry: tool filtering, auth, doctor and ``main``."""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import logging
import os
import sys
from collections.abc import Sequence
from typing import Any

import pymysql
from fastmcp.server.auth import AccessToken, TokenVerifier

from .. import __version__, audit, findings_config, tools
from ..budget import response_budget_kb
from ..db import ConfigError, Settings
from . import core
from .core import (
    _where,
    log,
    map_error,
    mcp,
)


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class SharedTokenVerifier(TokenVerifier):
    """Accepts exactly one shared bearer token, compared in constant time.

    Replaces fastmcp's ``StaticTokenVerifier``, which its docstring marks as for testing only and
    which looks the token up in a dict. The token is never logged and is kept out of ``repr``.
    """

    def __init__(self, token: str) -> None:
        if not token:
            raise ValueError("MCP_AUTH_TOKEN must not be empty")
        super().__init__()
        self._expected = token.encode("utf-8")

    def __repr__(self) -> str:
        return f"{type(self).__name__}(token=<redacted>)"

    async def verify_token(self, token: str) -> AccessToken | None:
        if not hmac.compare_digest(token.encode("utf-8"), self._expected):
            return None
        return AccessToken(
            token=token,
            client_id="mysql-ops-mcp",
            scopes=[],
            expires_at=None,
            subject=None,
            claims={"client_id": "mysql-ops-mcp", "scopes": []},
        )


def build_auth(token: str) -> SharedTokenVerifier:
    """Bearer-token auth for the HTTP transport. The token itself is never logged."""
    return SharedTokenVerifier(token)


TOOL_GROUPS = {
    "sensitive": (
        "users",
        "session_detail",
        "processlist",
        "error_log",
        "explain_digest",
        "client_activity",
        "account_workload",
        "slow_log",
        "innodb_status",
    ),
}


def tool_names() -> list[str]:
    return sorted(
        k[5:].split("@")[0] for k in mcp.local_provider._components if k.startswith("tool:")
    )


# One short blurb per tool; the server instructions are built from this dict and the groups
# below, filtered by the tools that are still registered (see apply_tool_filter). Blurbs must
# not name other tools, so a disabled tool never leaks into the text.
TOOL_BLURBS: dict[str, str] = {
    "list_targets": "configured database targets (pass a name as the target argument)",
    "health_check": "ranked findings (critical/warning/info) over every area; start here",
    "fleet_overview": "health summary of every configured target, worst first",
    "config_drift": "global variables that differ between targets",
    "schema_diff": "table, column and index differences between two targets",
    "server_info": "version, flavor, uptime, key settings",
    "server_status": "global status counters",
    "variables": "configuration variables",
    "config_review": "config, cache sizing and security findings for the workload and role",
    "upgrade_check": "readiness for the next MySQL version",
    "status_sample": "per-second rates over a short interval",
    "processlist": "running threads",
    "connection_summary": "connections by user, host, db and command",
    "client_activity": "connections per account, connect errors vs max_connect_errors",
    "account_workload": "statement load, errors and full scans per account",
    "perf_schema_readiness": "disabled consumers and instruments, digest overflow, lost counters",
    "long_transactions": "old open transactions",
    "lock_waits": "blocking tree and idle-in-transaction roots",
    "session_detail": "one thread drill-down",
    "deadlock_analysis": "latest deadlock explained",
    "error_log": "recent server errors (MySQL 8.0.22+)",
    "slow_log": "slow statements from mysql.slow_log (log_output TABLE), grouped",
    "top_queries": "digests ranked by time, with p95/p99 on 8.0+",
    "query_review": "ranked digest-level findings",
    "digest_detail": "counters, latency percentiles, sample and findings for one digest",
    "explain_digest": "plan for one digest",
    "index_advice": "candidate indexes and histogram notes",
    "workload_sample": "digest deltas over a time window",
    "innodb_metrics": "buffer pool, redo, purge",
    "io_hotspots": "table and file I/O",
    "memory_usage": "allocated memory and worst-case estimate",
    "table_sizes": "largest tables",
    "index_sizes": "index size per table",
    "unused_indexes": "never-read indexes with a safer INVISIBLE/IGNORED step",
    "schema_review": "design, partition, fragmentation, statistics, stored-object definers",
    "table_detail": "one-table drill-down",
    "ddl_progress": "running ALTER/CREATE INDEX with ETA and queued sessions",
    "ddl_advice": "best ALGORITHM and LOCK for an ALTER, with rebuild, lag and lock risks",
    "innodb_status": "InnoDB engine status sections",
    "replication_status": "lag, GTIDs, errant transactions, binary log use",
    "failover_readiness": "promotion checklist: ranked replicas, blockers, GTID gap",
    "backup_readiness": "point-in-time recovery, binlog retention, durability, backup source",
    "binlog_events": "bounded SHOW BINLOG EVENTS window, large transactions",
    "cluster_status": "Group Replication and Galera",
    "users": "accounts and risky grants",
    "access_check": "the monitoring account's own grants and session safety",
    "explain_finding": "what a finding code means, how to verify it and the text-only fix",
}


INSTRUCTION_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Triage",
        (
            "list_targets",
            "health_check",
            "fleet_overview",
            "config_drift",
            "schema_diff",
            "server_info",
            "server_status",
            "variables",
            "config_review",
            "upgrade_check",
            "status_sample",
        ),
    ),
    (
        "Incidents",
        (
            "processlist",
            "connection_summary",
            "client_activity",
            "account_workload",
            "long_transactions",
            "lock_waits",
            "session_detail",
            "deadlock_analysis",
            "error_log",
        ),
    ),
    (
        "Workload",
        (
            "top_queries",
            "slow_log",
            "query_review",
            "digest_detail",
            "explain_digest",
            "index_advice",
            "workload_sample",
            "innodb_metrics",
            "io_hotspots",
            "memory_usage",
            "perf_schema_readiness",
        ),
    ),
    (
        "Storage",
        (
            "table_sizes",
            "index_sizes",
            "unused_indexes",
            "schema_review",
            "table_detail",
            "ddl_advice",
            "ddl_progress",
            "innodb_status",
        ),
    ),
    (
        "Replication/HA",
        (
            "replication_status",
            "failover_readiness",
            "backup_readiness",
            "binlog_events",
            "cluster_status",
        ),
    ),
    ("Security", ("users", "access_check")),
    ("Reference", ("explain_finding",)),
)


def build_instructions(available: Sequence[str] | None = None) -> str:
    """Server instructions from TOOL_BLURBS for the tools that are registered (or given)."""
    have = set(tool_names() if available is None else available)
    head = "Read-only operations and monitoring for MySQL 5.7/8.0/8.4 and MariaDB."
    if "health_check" in have:
        head += (
            " Start with health_check; checks the account cannot run are listed in skipped_checks."
        )
    if "list_targets" in have:
        head += (
            " Every other tool takes an optional target (a name from list_targets); without it"
            " the default instance is used."
        )
    lines = [head]
    for label, names in INSTRUCTION_GROUPS:
        items = [f"{n} ({TOOL_BLURBS[n]})" for n in names if n in have]
        if items:
            lines.append(f"{label}: " + "; ".join(items) + ".")
    return chr(10).join(lines)


mcp.instructions = build_instructions()


def resolve_tool_list(spec: str, valid: Sequence[str], label: str) -> set[str]:
    """Comma list of tool names and group names to a set of tool names; unknown -> ValueError."""
    out: set[str] = set()
    unknown: list[str] = []
    for item in (x.strip() for x in spec.split(",")):
        if not item:
            continue
        if item in TOOL_GROUPS:
            out.update(n for n in TOOL_GROUPS[item] if n in valid)
        elif item in valid:
            out.add(item)
        else:
            unknown.append(item)
    if unknown:
        raise ValueError(
            f"{label}: unknown tool(s) {', '.join(unknown)}. Valid tools: "
            f"{', '.join(sorted(valid))}. Groups: {', '.join(sorted(TOOL_GROUPS))}"
        )
    return out


def apply_tool_filter(enabled: str | None, disabled: str | None) -> list[str]:
    """Remove tools not allowed by MCP_ENABLED_TOOLS / MCP_DISABLED_TOOLS; returns removed names.

    Raises ValueError for unknown names or when both are set. Prompts stay registered and
    mention the removed tools (see _note).
    """
    if enabled and disabled:
        raise ValueError("set only one of MCP_ENABLED_TOOLS and MCP_DISABLED_TOOLS, not both")
    valid = tool_names()
    if enabled:
        keep = resolve_tool_list(enabled, valid, "enabled tools")
        drop = [n for n in valid if n not in keep]
    elif disabled:
        drop = sorted(resolve_tool_list(disabled, valid, "disabled tools"))
    else:
        return []
    for name in drop:
        mcp.local_provider.remove_tool(name)
    core._REMOVED.update(drop)
    mcp.instructions = build_instructions()
    return drop


def _doctor_target(name: str, settings: Settings, out: Any) -> bool:
    """Connect to one target and print the pre-flight report. True when it is usable."""
    from ..compat import support_status

    where = _where(settings)
    print(f"[{name}] {settings.user}@{where}", file=out)
    try:
        with core.open_session(settings) as s:
            info = s.info
            status = support_status(info)
            access = tools.access_check(s)
    except pymysql.err.MySQLError as exc:
        print(f"[{name}] FAIL: {map_error(exc, settings)}", file=out)
        return False
    except (ConnectionError, TimeoutError, OSError) as exc:
        print(f"[{name}] FAIL: {map_error(exc, settings)}", file=out)
        return False
    print(
        f"[{name}] server: {info.flavor} {info.raw} "
        f"(support: {status['status']}, series {status['series']})",
        file=out,
    )
    print(f"[{name}] tls: {settings.tls_mode()}", file=out)
    missing = [
        str(m.get("grant", m)) if isinstance(m, dict) else str(m)
        for m in access.get("missing_grants") or []
    ]
    detail = ": " + "; ".join(missing[:8]) if missing else ""
    print(f"[{name}] privileges: {len(missing)} missing{detail}", file=out)
    ps = access.get("performance_schema") or {}
    ready = bool(ps.get("performance_schema"))
    print(
        f"[{name}] instrumentation: performance_schema {'ON' if ready else 'OFF or not visible'}",
        file=out,
    )
    for finding in access.get("findings") or []:
        if isinstance(finding, dict) and finding.get("severity") in ("critical", "warning"):
            print(
                f"[{name}] {finding['severity']}: {finding.get('title') or finding.get('id')}",
                file=out,
            )
    return True


def run_doctor(out: Any = None) -> int:
    """Pre-flight check (--doctor): read-only, never prints the password. Exit code 0 or 1."""
    out = out or sys.stdout
    try:
        settings = core.get_settings()
        response_budget_kb()
        findings_config.get()
    except (ConfigError, ValueError) as exc:
        print(f"mysql-ops-mcp: configuration error: {exc}", file=sys.stderr)
        return 1
    ok = True
    problem = audit.check_destination()
    if problem:
        print(f"audit: FAIL: {problem}", file=out)
        ok = False
    for name in settings.target_names():
        ok = _doctor_target(name, settings.for_target(name), out) and ok
    print(f"tools enabled: {len(tool_names())}", file=out)
    print("doctor: " + ("OK" if ok else "FAILED"), file=out)
    return 0 if ok else 1


# Names logging.basicConfig accepted on main (after upper()).
_LOG_LEVELS = ("CRITICAL", "FATAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG", "NOTSET")


def _validate_startup_args(args: argparse.Namespace) -> None:
    """Check transport, port and log level (flag or env var); normalise them in place."""
    # main treated any value other than exactly "http" as stdio, so keep every spelling of
    # stdio (case, surrounding whitespace) working; "http" stays exact.
    if args.transport.strip().lower() == "stdio":
        args.transport = "stdio"
    elif args.transport != "http":
        raise ValueError("MCP_TRANSPORT must be stdio or http")
    try:
        port = int(args.port)
    except ValueError:
        raise ValueError(
            f"MCP_PORT must be an integer from 1 to 65535, got {args.port!r}"
        ) from None
    if not 1 <= port <= 65535:
        raise ValueError(f"MCP_PORT must be an integer from 1 to 65535, got {args.port!r}")
    args.port = port
    level = str(args.log_level).upper()
    if level not in _LOG_LEVELS:
        raise ValueError(
            f"MCP_LOG_LEVEL must be one of {', '.join(_LOG_LEVELS)} (any case), "
            f"got {args.log_level!r}"
        )
    args.log_level = level


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="mysql-ops-mcp", description=__doc__)
    parser.add_argument(
        "--transport",
        choices=["stdio", "http"],
        default=os.environ.get("MCP_TRANSPORT") or "stdio",
    )
    parser.add_argument("--host", default=os.environ.get("MCP_HOST", "127.0.0.1"))
    parser.add_argument("--port", default=os.environ.get("MCP_PORT") or "8000")
    parser.add_argument("--log-level", default=os.environ.get("MCP_LOG_LEVEL") or "WARNING")
    parser.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help="allow HTTP on a non-loopback address without MCP_AUTH_TOKEN (not recommended)",
    )
    parser.add_argument(
        "--enable-tools",
        default=os.environ.get("MCP_ENABLED_TOOLS", ""),
        help="comma list of tools (or groups: sensitive) to expose; all others are removed",
    )
    parser.add_argument(
        "--disable-tools",
        default=os.environ.get("MCP_DISABLED_TOOLS", ""),
        help="comma list of tools (or groups: sensitive) to remove",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="check configuration, connectivity and privileges, print a report and exit "
        "(0 ok, 1 failed); does not start the server",
    )
    args = parser.parse_args(argv)
    try:
        _validate_startup_args(args)
    except ValueError as exc:
        print(f"mysql-ops-mcp: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
    logging.basicConfig(level=args.log_level)

    if args.doctor:
        try:
            apply_tool_filter(args.enable_tools, args.disable_tools)
        except ValueError as exc:
            print(f"mysql-ops-mcp: {exc}", file=sys.stderr)
            raise SystemExit(2) from None
        raise SystemExit(run_doctor())

    try:
        core.get_settings()
        response_budget_kb()
        findings_config.get()
    except (ConfigError, ValueError) as exc:
        print(f"mysql-ops-mcp: configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    try:
        apply_tool_filter(args.enable_tools, args.disable_tools)
    except ValueError as exc:
        print(f"mysql-ops-mcp: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    problem = audit.check_destination()
    if problem:
        log.warning("%s", problem)

    if args.transport == "http":
        token = os.environ.get("MCP_AUTH_TOKEN", "")
        if token:
            mcp.auth = build_auth(token)
        elif not is_loopback(args.host):
            if not args.allow_unauthenticated:
                print(
                    f"mysql-ops-mcp: refusing to serve HTTP on {args.host} without "
                    "authentication: set MCP_AUTH_TOKEN (environment variable) or pass "
                    "--allow-unauthenticated",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            log.warning(
                "HTTP transport has no authentication; %s is reachable from the network",
                args.host,
            )
        mcp.run(transport="http", host=args.host, port=args.port, show_banner=False)
    else:
        mcp.run(transport="stdio", show_banner=False)
