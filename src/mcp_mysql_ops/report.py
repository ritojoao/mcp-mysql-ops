"""Ticket-ready Markdown rendering of an already-computed health_check result.

Pure functions: no SQL, no I/O. ``render_health_markdown`` takes the dict health_check built and
returns one string; it never changes the dict.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

SEVERITY_ORDER = ("critical", "warning", "info")
EVIDENCE_MAX = 240
FIX_MAX = 240
SKIPPED_MAX = 30


def escape_cell(value: Any, limit: int | None = None) -> str:
    """Text safe inside one Markdown table cell: pipes escaped, line breaks folded to spaces,
    cut to ``limit`` characters with an ellipsis."""
    text = " ".join(str(value if value is not None else "").split())
    if limit is not None and len(text) > limit:
        text = text[: max(0, limit - 3)].rstrip() + "..."
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _rank(severity: Any) -> int:
    try:
        return SEVERITY_ORDER.index(str(severity))
    except ValueError:
        return len(SEVERITY_ORDER)


def _findings_table(findings: list[Mapping[str, Any]]) -> list[str]:
    lines = [
        "| Severity | Area | Finding | Evidence | Fix |",
        "| --- | --- | --- | --- | --- |",
    ]
    for f in findings:
        lines.append(
            "| "
            + " | ".join(
                [
                    escape_cell(f.get("severity")),
                    escape_cell(f.get("area")),
                    escape_cell(f"{f.get('title', '')} (`{f.get('id', '')}`)"),
                    escape_cell(f.get("detail"), EVIDENCE_MAX),
                    escape_cell(f.get("recommendation"), FIX_MAX),
                ]
            )
            + " |"
        )
    return lines


def _changes_block(changes: Mapping[str, Any]) -> list[str]:
    lines = ["## Changes since the previous run", ""]
    prev = changes.get("previous_run_at")
    lines.append(
        f"Previous run: {prev}" if prev else "Previous run: none (this run is the baseline)"
    )
    for name in ("new", "worsened", "resolved"):
        items = changes.get(name) or []
        lines.append(f"- **{name.capitalize()}**: {len(items)}")
        for item in items:
            extra = f" (was {item['previous_severity']})" if item.get("previous_severity") else ""
            lines.append(
                f"  - {escape_cell(item.get('severity'))}: {escape_cell(item.get('title'), 160)}"
                f" (`{escape_cell(item.get('id'))}`){extra}"
            )
    if changes.get("note"):
        lines.append(f"- Note: {escape_cell(changes['note'])}")
    return lines


def render_health_markdown(result: Mapping[str, Any], max_bytes: int | None = None) -> str:
    """One Markdown report from a health_check result.

    Findings are ordered by severity (critical first, order kept within a severity). With
    ``max_bytes`` set, the lowest-severity rows are dropped from the table until the text fits,
    and a truncation note says how many were left out (the structured result still has them).
    """
    server = result.get("server") or {}
    counts = result.get("counts_by_severity") or {}
    findings = sorted(
        (f for f in result.get("findings") or [] if isinstance(f, Mapping)),
        key=lambda f: _rank(f.get("severity")),
    )

    def build(shown: list[Mapping[str, Any]]) -> str:
        out = [f"# Database health report: {str(result.get('overall', 'unknown')).upper()}", ""]
        bits = [f"{counts.get(sev, 0)} {sev}" for sev in SEVERITY_ORDER if sev in counts] or [
            "no findings"
        ]
        facts = [f"**Findings**: {', '.join(bits)}"]
        if server:
            facts.insert(
                0,
                f"**Server**: {escape_cell(server.get('flavor'))} "
                f"{escape_cell(server.get('version'))}"
                + (f", up {escape_cell(server['uptime'])}" if server.get("uptime") else ""),
            )
        if result.get("min_severity") and result["min_severity"] != "info":
            facts.append(f"**Filter**: findings at or above `{result['min_severity']}` listed")
        out += [f"- {x}" for x in facts] + [""]
        out += ["## Findings", ""]
        if shown:
            out += _findings_table(shown)
            if len(shown) < len(findings):
                out += [
                    "",
                    f"_Truncated: {len(findings) - len(shown)} lower-severity finding(s) left "
                    "out to fit the response size limit (MCP_MAX_RESPONSE_KB); the JSON "
                    "`findings` list has them._",
                ]
        else:
            out.append("No findings at this severity filter.")
        if isinstance(result.get("changes"), Mapping):
            out += [""] + _changes_block(result["changes"])
        skipped = [c for c in result.get("skipped_checks") or [] if isinstance(c, Mapping)]
        if skipped:
            out += ["", "## Skipped checks", ""]
            out += [
                f"- `{escape_cell(c.get('check'))}`: {escape_cell(c.get('reason'), 200)}"
                for c in skipped[:SKIPPED_MAX]
            ]
            if len(skipped) > SKIPPED_MAX:
                out.append(f"- ... and {len(skipped) - SKIPPED_MAX} more")
        timings = result.get("timings") or {}
        if timings:
            out += ["", "## Section timings", "", "| Section | Elapsed (ms) |", "| --- | ---: |"]
            out += [
                f"| {escape_cell(name)} | {escape_cell((t or {}).get('elapsed_ms'))} |"
                for name, t in timings.items()
            ]
        notes = []
        if result.get("budget_exhausted"):
            notes.append(
                "The health budget ran out: later sections did not run "
                f"(budget {result.get('budget_seconds')} s, MYSQL_HEALTH_BUDGET_SECONDS)."
            )
        if notes:
            out += ["", "## Notes", ""] + [f"- {n}" for n in notes]
        return "\n".join(out) + "\n"

    shown = list(findings)
    text = build(shown)
    if max_bytes and max_bytes > 0:
        while len(text.encode("utf-8")) > max_bytes and shown:
            del shown[len(shown) * 2 // 3 if len(shown) > 3 else len(shown) - 1 :]
            text = build(shown)
    return text


def render_fleet_markdown(overview: Mapping[str, Any], max_bytes: int | None = None) -> str:
    """One Markdown table from a fleet_overview result: one row per target, worst first.

    Columns: target, status, critical, warning, top finding, error (the hint of an unreachable
    target). Unreachable targets are also listed under their own heading. With ``max_bytes`` set,
    rows from the end (the healthiest targets) are dropped until the text fits and a note says how
    many were left out. Pure: no SQL, the dict is not changed.
    """
    targets = [t for t in overview.get("targets") or [] if isinstance(t, Mapping)]
    totals = overview.get("totals") or {}
    unreachable = [t for t in targets if t.get("status") != "ok"]

    def row(t: Mapping[str, Any]) -> str:
        ok = t.get("status") == "ok"
        counts = t.get("counts_by_severity") or {}
        findings = [f for f in t.get("findings") or [] if isinstance(f, Mapping)]
        top = f"{findings[0].get('title', '')} (`{findings[0].get('id', '')}`)" if findings else ""
        return (
            "| "
            + " | ".join(
                [
                    escape_cell(t.get("name"), 80),
                    escape_cell(t.get("overall") if ok else "unreachable"),
                    escape_cell(counts.get("critical", 0) if ok else ""),
                    escape_cell(counts.get("warning", 0) if ok else ""),
                    escape_cell(top, EVIDENCE_MAX),
                    escape_cell(t.get("hint") if not ok else "", EVIDENCE_MAX),
                ]
            )
            + " |"
        )

    def build(shown: list[Mapping[str, Any]]) -> str:
        out = [f"# Fleet health: {str(overview.get('overall', 'unknown')).upper()}", ""]
        bits = [f"{totals.get(k, 0)} {k}" for k in ("critical", "warning", "ok", "unreachable")]
        out += [f"- **Targets**: {totals.get('targets', len(targets))} ({', '.join(bits)})", ""]
        out += [
            "| Target | Status | Critical | Warning | Top finding | Error |",
            "| --- | --- | ---: | ---: | --- | --- |",
        ]
        out += [row(t) for t in shown]
        if len(shown) < len(targets):
            out += [
                "",
                f"_Truncated: {len(targets) - len(shown)} target(s) left out to fit the response "
                "size limit (MCP_MAX_RESPONSE_KB); the JSON `targets` list has them._",
            ]
        if unreachable:
            out += ["", "## Unreachable targets", ""]
            out += [
                f"- `{escape_cell(t.get('name'), 80)}` ({escape_cell(t.get('endpoint'), 120)}): "
                f"{escape_cell(t.get('hint'), 200)}"
                for t in unreachable
            ]
        return "\n".join(out) + "\n"

    shown = list(targets)
    text = build(shown)
    if max_bytes and max_bytes > 0:
        while len(text.encode("utf-8")) > max_bytes and shown:
            del shown[len(shown) * 2 // 3 if len(shown) > 3 else len(shown) - 1 :]
            text = build(shown)
    return text
