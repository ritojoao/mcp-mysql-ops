"""Fleet tools: health and configuration across all configured targets (read-only).

Both tools open one short session per target (at most ``MAX_WORKERS`` at a time) with the same
read-only guard as every other tool. A target that cannot be reached is reported, never fatal.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import AbstractContextManager
from typing import Any

import pymysql

from .. import advisor
from ..db import Session, Settings, open_session
from ._common import clamp

MAX_WORKERS = 4
DEFAULT_MAX_FINDINGS_PER_TARGET = 5
# since_last baseline key for fleet runs: not a target name, so no target's baseline is replaced
_FLEET_STORE_KEY = "fleet_overview (discarded)"
BUDGET_REASON = "fleet time budget exhausted before this target finished"
_OVERALL_RANK = {"unreachable": 0, "critical": 1, "warning": 2, "ok": 3}

Opener = Callable[[Settings], AbstractContextManager[Session]]
ErrorMapper = Callable[[BaseException, Settings | None], str]
_UNREACHABLE = (pymysql.err.MySQLError, ConnectionError, TimeoutError, OSError)


def endpoint(st: Settings) -> str:
    """host:port (or the socket path). Never the user or the password."""
    return st.unix_socket or f"{st.host}:{st.port}"


def _default_mapper(exc: BaseException, settings: Settings | None) -> str:
    return type(exc).__name__


def _run_all(
    names: Sequence[str],
    settings: Settings,
    work: Callable[[str, Settings, Session], dict[str, Any]],
    opener: Opener,
    mapper: ErrorMapper,
    deadline: float | None,
    clock: Callable[[], float],
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Run ``work`` on every target with bounded concurrency; yield ``(name, entry)`` in the
    order of ``names``. ``entry`` has ``status`` ok (plus the work result) or unreachable."""

    def one(name: str) -> dict[str, Any]:
        st = settings.for_target(name)
        t0 = clock()
        try:
            with opener(st) as s:
                entry = work(name, st, s)
            entry["status"] = "ok"
        except _UNREACHABLE as exc:
            entry = {"status": "unreachable", "hint": mapper(exc, st)}
        entry["name"] = name
        entry["endpoint"] = endpoint(st)
        entry["elapsed_ms"] = int(round((clock() - t0) * 1000))
        return entry

    pool = ThreadPoolExecutor(max_workers=min(MAX_WORKERS, max(1, len(names))))
    futures: dict[str, Future[dict[str, Any]]] = {}
    try:
        for name in names:
            futures[name] = pool.submit(one, name)
        timeout = None if deadline is None else max(0.0, deadline - clock())
        wait(list(futures.values()), timeout=timeout)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    for name in names:
        fut = futures[name]
        if fut.done() and not fut.cancelled():
            yield name, fut.result()
        else:
            st = settings.for_target(name)
            yield (
                name,
                {
                    "name": name,
                    "endpoint": endpoint(st),
                    "status": "unreachable",
                    "hint": BUDGET_REASON,
                    "elapsed_ms": None,
                },
            )


def _budget(budget_seconds: float | None) -> float:
    from .. import tools

    return tools.health_budget_seconds() if budget_seconds is None else budget_seconds


def _deadline(
    budget: float, count: int, settings: Settings, clock: Callable[[], float]
) -> float | None:
    if budget <= 0:
        return None
    waves = math.ceil(count / MAX_WORKERS)
    return clock() + budget * waves + settings.connect_timeout


def fleet_overview(
    settings: Settings,
    sections: list[str] | None = None,
    min_severity: str = "warning",
    max_findings_per_target: int = DEFAULT_MAX_FINDINGS_PER_TARGET,
    *,
    opener: Opener = open_session,
    mapper: ErrorMapper = _default_mapper,
    budget_seconds: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """health_check summary per configured target, worst first, plus fleet totals.

    Each target runs ``tools.health_check`` (so ``sections``, ``min_severity`` and the per-section
    time budget behave as there) on its own session; at most 4 run at once. The overall budget is
    the health budget times the number of waves of 4 targets, plus the connect timeout; targets
    still running then are reported ``unreachable``.
    """
    from .. import tools

    if min_severity not in advisor.SEVERITIES:
        raise ValueError(
            f"unknown min_severity {min_severity!r}. Valid values: {', '.join(advisor.SEVERITIES)}"
        )
    if sections is not None:
        unknown = [n for n in sections if n not in tools.HEALTH_SECTIONS]
        if unknown:
            raise ValueError(
                f"unknown section(s): {', '.join(map(repr, unknown))}. "
                f"Valid sections: {', '.join(tools.HEALTH_SECTIONS)}"
            )
    top_n = clamp(max_findings_per_target, 1, 50)
    budget = _budget(budget_seconds)
    names = settings.target_names()

    def work(name: str, st: Settings, s: Session) -> dict[str, Any]:
        report = tools.health_check(
            s,
            budget_seconds=budget,
            clock=clock,
            min_severity=min_severity,
            sections=sections,
            store_key=_FLEET_STORE_KEY,
        )
        server = report.get("server") or {}
        return {
            "version": server.get("version") or s.info.version_str,
            "flavor": server.get("flavor") or s.info.flavor,
            "overall": report["overall"],
            "counts_by_severity": report["counts_by_severity"],
            "findings": [
                {k: f[k] for k in ("id", "severity", "area", "title")}
                for f in report["findings"][:top_n]
            ],
            "findings_not_shown": max(0, len(report["findings"]) - top_n),
            "skipped_checks": len(report.get("skipped_checks") or []),
            "budget_exhausted": bool(report.get("budget_exhausted")),
        }

    entries = [
        entry
        for _, entry in _run_all(
            names,
            settings,
            work,
            opener,
            mapper,
            _deadline(budget, len(names), settings, clock),
            clock,
        )
    ]
    entries.sort(
        key=lambda e: (
            _OVERALL_RANK[e["overall"] if e["status"] == "ok" else "unreachable"],
            e["name"],
        )
    )
    totals = {"targets": len(entries), "ok": 0, "warning": 0, "critical": 0, "unreachable": 0}
    findings = {sev: 0 for sev in advisor.SEVERITIES}
    for e in entries:
        if e["status"] == "ok":
            totals[e["overall"]] += 1
            for sev, n in e["counts_by_severity"].items():
                findings[sev] += n
        else:
            totals["unreachable"] += 1
    worst = entries[0] if entries else None
    overall = (
        "ok" if worst is None else ("unreachable" if worst["status"] != "ok" else worst["overall"])
    )
    return {
        "overall": overall,
        "totals": totals,
        "counts_by_severity": findings,
        "min_severity": min_severity,
        "budget_seconds": budget if budget > 0 else None,
        "targets": entries,
    }


def config_drift(
    settings: Settings,
    targets: list[str] | None = None,
    pattern: str | None = None,
    *,
    opener: Opener = open_session,
    mapper: ErrorMapper = _default_mapper,
    budget_seconds: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Global variables that differ between targets (default: all), with the value per target.

    Reads ``SHOW GLOBAL VARIABLES LIKE <pattern>`` (default ``%``) from each target; identity and
    volatile variables are ignored, read-only differences on replicas are ``expected``. An
    unreachable target is listed in ``skipped_checks``. Findings come from the advisor.
    """
    from .. import tools

    names = list(dict.fromkeys(targets)) if targets is not None else settings.target_names()
    for n in names:
        settings.for_target(n)  # unknown names raise, listing the valid ones
    if len(names) < 2:
        hint = (
            f"; only {', '.join(names)} is configured, declare more instances in MYSQL_TARGETS_FILE"
            if targets is None
            else ""
        )
        raise ValueError(f"config_drift needs at least two different targets{hint}")
    budget = _budget(budget_seconds)

    def work(name: str, st: Settings, s: Session) -> dict[str, Any]:
        values = tools.variables(s, pattern or "%", limit=2000)["variables"]
        replica_rows: list[dict[str, Any]] = []
        role, role_skipped = tools.detect_role(s, values, replica_rows)
        filters = tools.filter_values(replica_rows, values, tools.binlog_status_row(s))
        return {
            "values": values,
            "filters": filters,
            "role": {"replica": role["replica"], "source": role["source"]},
            "role_skipped": role_skipped,
        }

    entries = [
        e
        for _, e in _run_all(
            names,
            settings,
            work,
            opener,
            mapper,
            _deadline(budget, len(names), settings, clock),
            clock,
        )
    ]
    skipped: list[dict[str, str]] = []
    values: dict[str, dict[str, Any]] = {}
    roles: dict[str, dict[str, Any] | None] = {}
    summary: list[dict[str, Any]] = []
    for e in entries:
        item: dict[str, Any] = {k: e[k] for k in ("name", "endpoint", "status", "elapsed_ms")}
        if e["status"] == "ok":
            values[e["name"]] = e["values"]
            roles[e["name"]] = e["role"]
            item["role"] = e["role"]
            item["variables"] = len(e["values"])
            skipped.extend(
                {**r, "check": f"{e['name']}.{r['check']}"} for r in e.get("role_skipped", [])
            )
        else:
            item["hint"] = e["hint"]
            skipped.append(
                {"check": f"config_drift.{e['name']}", "reason": f"unreachable: {e['hint']}"}
            )
        summary.append(item)
    if len(values) < 2:
        skipped.append(
            {"check": "config_drift", "reason": "fewer than two reachable targets to compare"}
        )
        cmp: dict[str, Any] = {"differences": [], "ignored_count": 0, "partial_count": 0}
    else:
        cmp = advisor.compare_variables(values, roles)
        # Replication filters: MySQL keeps them in the replica and binlog status columns, not in
        # variables, so they are compared as pseudo-variables (skipping any name the targets
        # already report as a real variable, which the comparison above covers).
        if not pattern:
            fvalues = {
                n: {k: v for k, v in e["filters"].items() if k not in values[n]}
                for n, e in ((e["name"], e) for e in entries if e["status"] == "ok")
            }
            cmp["differences"] += advisor.compare_variables(fvalues, roles)["differences"]
    findings = advisor.drift_findings(cmp["differences"], roles)
    return {
        "pattern": pattern,
        "targets": summary,
        "compared_targets": sorted(values),
        "drift_count": sum(1 for d in cmp["differences"] if d["kind"] == "drift"),
        "expected_count": sum(1 for d in cmp["differences"] if d["kind"] == "expected"),
        "ignored_count": cmp["ignored_count"],
        "not_on_all_targets_count": cmp["partial_count"],
        "differences": cmp["differences"],
        "findings": advisor.sort_findings(findings),
        "counts_by_severity": advisor.counts_by_severity(findings),
        "skipped_checks": skipped,
    }


def schema_diff(
    settings: Settings,
    target_a: str,
    target_b: str,
    schema: str | None = None,
    *,
    opener: Opener = open_session,
    mapper: ErrorMapper = _default_mapper,
    budget_seconds: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Tables, columns and indexes that differ between two named targets (read-only).

    Reads information_schema TABLES, COLUMNS and STATISTICS from each target (capped, statement
    timeout applies). A target that fails is reported in ``errors`` and ``skipped_checks`` and the
    output is partial (nothing to compare). Literal column defaults are redacted when
    ``MYSQL_REDACT_SQL`` is on.
    """
    from ..rules.schema import diff_schema_snapshots
    from .schema import read_schema_snapshot

    for n in (target_a, target_b):
        settings.for_target(n)  # unknown names raise, listing the valid ones
    budget = _budget(budget_seconds)
    names = list(dict.fromkeys([target_a, target_b]))

    def work(name: str, st: Settings, s: Session) -> dict[str, Any]:
        return {"snapshot": read_schema_snapshot(s, schema), "redact": s.redact_sql}

    entries = {
        name: e
        for name, e in _run_all(
            names,
            settings,
            work,
            opener,
            mapper,
            _deadline(budget, len(names), settings, clock),
            clock,
        )
    }
    errors: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    targets: dict[str, dict[str, Any]] = {}
    truncation: list[dict[str, Any]] = []
    for label, name in (("a", target_a), ("b", target_b)):
        e = entries[name]
        targets[label] = {k: e[k] for k in ("name", "endpoint", "status", "elapsed_ms") if k in e}
        if e["status"] == "ok":
            truncation.extend({**t, "target": name} for t in e["snapshot"]["truncation"])
        else:
            errors.append({"target": name, "error": e["hint"]})
            skipped.append({"check": f"schema_diff.{name}", "reason": f"unreachable: {e['hint']}"})
    out: dict[str, Any] = {
        "schema": schema,
        "target_a": target_a,
        "target_b": target_b,
        "targets": targets,
        "errors": errors,
        "truncated": bool(truncation),
        "truncation": truncation,
    }
    if errors:
        skipped.append({"check": "schema_diff", "reason": "needs both targets to compare"})
        out["identical"] = None
        out["skipped_checks"] = skipped
        return out
    redact = settings.redact_sql or any(e["redact"] for e in entries.values())
    out.update(
        diff_schema_snapshots(
            entries[target_a]["snapshot"], entries[target_b]["snapshot"], redact_defaults=redact
        )
    )
    out["skipped_checks"] = skipped
    return out
