"""Fleet tools: targets, overview, config drift and schema diff."""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Literal

from fastmcp.exceptions import ToolError

from .. import audit, findings_config
from ..budget import response_budget_kb, trim_to_budget
from ..collectors import fleet
from ..report import render_fleet_markdown
from ..rules._core import apply_suppressions
from . import core
from .core import (
    _tool,
    map_error,
)


@contextmanager
def _audited(tool: str, targets: list[str] | None = None) -> Iterator[None]:
    """One audit line for a tool that does not go through ``core.run``."""
    started = time.monotonic()
    target = ",".join(targets) if targets else "*"
    outcome = "error"
    try:
        yield
        outcome = "ok"
    except ValueError as exc:
        outcome = "rejected"
        raise ToolError(str(exc)) from exc
    finally:
        audit.record(tool, target, started, outcome)


@_tool
def list_targets() -> dict[str, Any]:
    """Configured database targets: name, host or socket, port, user and TLS mode. "default" is
    the instance configured through MYSQL_HOST and friends; others come from MYSQL_TARGETS_FILE.
    Pass a name as the target argument of any other tool. No passwords or file contents."""
    with _audited("list_targets"):
        settings = core.get_settings()
        items = []
        for name in settings.target_names():
            st = settings.for_target(name)
            items.append(
                {
                    "name": name,
                    "host": None if st.unix_socket else st.host,
                    "socket": st.unix_socket,
                    "port": None if st.unix_socket else st.port,
                    "user": st.user,
                    "database": st.database,
                    "tls": st.tls_mode(),
                }
            )
        return {"count": len(items), "targets": items}


@_tool
def fleet_overview(
    sections: list[str] | None = None,
    min_severity: str = "warning",
    max_findings_per_target: int = 5,
    format: Literal["json", "markdown"] = "json",
) -> dict[str, Any]:
    """health_check summary across every configured target (see list_targets), worst first.
    Per target: name, endpoint (host:port, no user or password), version, overall,
    counts_by_severity, the top max_findings_per_target findings at or above min_severity
    (default warning) and elapsed_ms. A target that cannot be reached or does not finish in time
    is status unreachable with an actionable hint and does not fail the call. At most 4 targets
    run at once under the health_check time budget. sections works as in health_check. totals
    count targets by overall (ok, warning, critical, unreachable). format=markdown adds the key
    markdown: one table row per target, worst first (target, status, critical, warning, top
    finding, error), plus the unreachable targets; escaped and capped at 40% of
    MCP_MAX_RESPONSE_KB. The default json adds nothing."""
    with _audited("fleet_overview"):
        settings = core.get_settings()
        out = fleet.fleet_overview(
            settings,
            sections,
            min_severity,
            max_findings_per_target,
            mapper=map_error,
        )
        if format == "markdown":
            kb = response_budget_kb()
            out["markdown"] = render_fleet_markdown(
                out, max_bytes=int(kb * 1024 * 0.4) if kb > 0 else None
            )
        return trim_to_budget(out, response_budget_kb())


@_tool
def config_drift(targets: list[str] | None = None, pattern: str | None = None) -> dict[str, Any]:
    """Global variables whose values differ between targets (default: all targets), with the
    value per target; use it for a source against its replicas or between cluster members.
    pattern is a SHOW GLOBAL VARIABLES LIKE pattern. Instance identity and volatile variables
    (server_id, server_uuid, paths, GTID sets and the like) are ignored; read_only differences
    on replicas are kind expected, the rest kind drift. Findings: warning for drift in
    replication or durability variables (binlog_format, gtid_mode, sync_binlog, sql_mode,
    character set and collation, isolation level, a replica max_allowed_packet below the source),
    info for the others. An unreachable target is listed in skipped_checks."""
    with _audited("config_drift", targets):
        settings = core.get_settings()
        out = fleet.config_drift(settings, targets, pattern, mapper=map_error)
        out = apply_suppressions(out, findings_config.suppress_rules())
        return trim_to_budget(out, response_budget_kb())


@_tool
def schema_diff(target_a: str, target_b: str, schema: str | None = None) -> dict[str, Any]:
    """Compare table, column and index definitions between two named targets (see list_targets),
    for example a source against a replica or staging against production. schema limits the
    comparison to one schema (default: all non-system schemas). Reports tables present on one
    side only, columns whose type, nullability, default or collation differ, and indexes that
    differ or exist on one side only. Reads information_schema with capped queries; literal
    column defaults are redacted when MYSQL_REDACT_SQL is on. A target that cannot be read gives
    partial output with an entry in errors; a scan above MYSQL_SCHEMA_SCAN_LIMIT sets truncated."""
    with _audited("schema_diff", [target_a, target_b]):
        settings = core.get_settings()
        out = fleet.schema_diff(settings, target_a, target_b, schema, mapper=map_error)
        return trim_to_budget(out, response_budget_kb())
