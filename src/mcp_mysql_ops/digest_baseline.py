"""Digest regression detection against the previous call, kept in process memory only.

Per ``key`` (target plus tool) the store holds the previous top-N digest snapshot: digest, count,
total latency, rows examined, rows sent and errors. A later query_review or top_queries call
compares counter deltas against it. Nothing is written to disk, no SQL runs here (the rows come
from the same events_statements_summary_by_digest query the tool already makes), and at most
``MAX_KEYS`` keys are remembered (least recently used is dropped). A restart forgets everything.

A counter that went down means the summary table was truncated (or a digest was evicted and
recreated), so the whole baseline is discarded and the current rows become the new baseline.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from .rules.queries import latency_regression_findings

MAX_KEYS = 16
MAX_LISTED = 20
MIN_EXECUTIONS = 20  # executions in the interval, and in the baseline, for an average to count
MIN_RATIO = 2.0  # average latency per execution over the interval vs the baseline average
MIN_AVG_MS = 1.0  # ignore digests that are still sub-millisecond after the slowdown
THRESHOLDS = {
    "min_executions": MIN_EXECUTIONS,
    "min_latency_ratio": MIN_RATIO,
    "min_avg_latency_ms": MIN_AVG_MS,
}

_COUNTERS = ("count", "timer_s", "rows_examined", "rows_sent", "errors")

_lock = threading.Lock()
_store: OrderedDict[str, dict[str, Any]] = OrderedDict()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _f(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _snapshot(rows: Sequence[dict[str, Any]]) -> dict[tuple[Any, Any], dict[str, Any]]:
    snap: dict[tuple[Any, Any], dict[str, Any]] = {}
    for r in rows:
        snap[(r.get("db"), r.get("digest"))] = {
            "count": _f(r.get("exec_count")),
            "timer_s": _f(r.get("total_latency_s")),
            "rows_examined": _f(r.get("rows_examined")),
            "rows_sent": _f(r.get("rows_sent")),
            "errors": _f(r.get("errors")),
            "query": str(r.get("query") or ""),
        }
    return snap


def _per_sent(c: dict[str, float]) -> float | None:
    return round(c["rows_examined"] / c["rows_sent"], 1) if c["rows_sent"] > 0 else None


def reset() -> None:
    """Forget every baseline (tests)."""
    with _lock:
        _store.clear()


def compare_and_store(
    key: str, rows: Sequence[dict[str, Any]], now: datetime | None = None
) -> dict[str, Any]:
    """Store ``rows`` as the baseline for ``key``; return the regression block and findings.

    ``rows`` use the keys of top_queries and query_review (db, digest, query, exec_count,
    total_latency_s, rows_examined, rows_sent, errors).
    """
    now = now or _now()
    snap = _snapshot(rows)
    with _lock:
        prev = _store.pop(key, None)
        _store[key] = {"at": now, "rows": snap}
        while len(_store) > MAX_KEYS:
            _store.popitem(last=False)
    block: dict[str, Any] = {
        "status": "no_baseline",
        "baseline_at": None,
        "interval_seconds": None,
        "thresholds": THRESHOLDS,
        "regressed": [],
        "new_digests": [],
        "new_digests_count": 0,
        "findings": [],
    }
    if prev is None:
        block["note"] = (
            "no previous call for this target in this server process; this call is now the "
            "baseline (kept in memory only, lost on restart)"
        )
        return block
    before: dict[tuple[Any, Any], dict[str, Any]] = prev["rows"]
    block["baseline_at"] = prev["at"].isoformat(timespec="seconds")
    block["interval_seconds"] = max(0, int((now - prev["at"]).total_seconds()))
    for k, cur in snap.items():
        old = before.get(k)
        if old is not None and any(cur[c] < old[c] for c in _COUNTERS):
            block["status"] = "reset"
            block["note"] = (
                "a digest counter decreased since the previous call (the digest summary was "
                "truncated, or a digest was evicted and recreated); the baseline was discarded "
                "and this call is the new baseline"
            )
            return block
    block["status"] = "compared"
    regressed: list[dict[str, Any]] = []
    new: list[dict[str, Any]] = []
    for k, cur in snap.items():
        old = before.get(k)
        if old is None:
            new.append(
                {
                    "db": k[0],
                    "digest": k[1],
                    "executions": int(cur["count"]),
                    "query": cur["query"],
                }
            )
            continue
        d = {c: cur[c] - old[c] for c in _COUNTERS}
        if d["count"] < MIN_EXECUTIONS or old["count"] < MIN_EXECUTIONS or old["timer_s"] <= 0:
            continue
        avg_before = old["timer_s"] / old["count"] * 1000
        avg_now = d["timer_s"] / d["count"] * 1000
        ratio = avg_now / avg_before
        if ratio < MIN_RATIO or avg_now < MIN_AVG_MS:
            continue
        delta = {"rows_examined": d["rows_examined"], "rows_sent": d["rows_sent"]}
        regressed.append(
            {
                "db": k[0],
                "digest": k[1],
                "query": cur["query"],
                "executions": int(d["count"]),
                "avg_latency_ms_before": round(avg_before, 3),
                "avg_latency_ms_now": round(avg_now, 3),
                "latency_ratio": round(ratio, 1),
                "rows_examined_per_sent_before": _per_sent(old),
                "rows_examined_per_sent_now": _per_sent(delta),
                "errors_delta": int(d["errors"]),
            }
        )
    regressed.sort(key=lambda r: r["latency_ratio"], reverse=True)
    block["regressed"] = regressed[:MAX_LISTED]
    block["regressed_count"] = len(regressed)
    block["new_digests"] = new[:MAX_LISTED]
    block["new_digests_count"] = len(new)
    block["findings"] = latency_regression_findings(regressed[:MAX_LISTED])
    return block


def attach(result: dict[str, Any], key: str | None, rows: Sequence[dict[str, Any]]) -> None:
    """Add ``regression`` to a tool result (and its findings, when it has a findings list)."""
    if key is None:
        return
    block = compare_and_store(key, rows)
    found = block["findings"]
    result["regression"] = block
    if isinstance(result.get("findings"), list):
        block.pop("findings")
        result["findings"] = found + result["findings"]
