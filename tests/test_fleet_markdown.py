"""render_fleet_markdown: pure rendering of a fleet_overview result."""

from __future__ import annotations

from mcp_mysql_ops.report import render_fleet_markdown


def _overview():
    return {
        "overall": "unreachable",
        "totals": {"targets": 3, "ok": 1, "warning": 1, "critical": 0, "unreachable": 1},
        "targets": [
            {
                "name": "down|1",
                "endpoint": "db1:3306",
                "status": "unreachable",
                "hint": "connection refused\nsecond | line",
            },
            {
                "name": "prod",
                "status": "ok",
                "overall": "warning",
                "counts_by_severity": {"critical": 0, "warning": 2, "info": 1},
                "findings": [{"id": "x_rule", "title": "Pipe | here\nnewline"}],
            },
            {
                "name": "dev",
                "status": "ok",
                "overall": "ok",
                "counts_by_severity": {"critical": 0, "warning": 0, "info": 0},
                "findings": [],
            },
        ],
    }


def test_rows_in_order_with_escaping_and_unreachable():
    text = render_fleet_markdown(_overview())
    lines = text.splitlines()
    rows = [ln for ln in lines if ln.startswith("| ") and "---" not in ln][1:]
    assert len(rows) == 3
    assert rows[0].startswith(r"| down\|1 | unreachable")
    assert rows[1].startswith("| prod | warning | 0 | 2 |")
    assert r"Pipe \| here newline (`x_rule`)" in rows[1]
    assert r"second \| line" in rows[0]
    assert "## Unreachable targets" in text
    assert "db1:3306" in text


def test_size_cap_drops_trailing_targets_with_note():
    ov = _overview()
    ov["targets"] += [
        {"name": f"t{i}", "status": "ok", "overall": "ok", "counts_by_severity": {}}
        for i in range(60)
    ]
    text = render_fleet_markdown(ov, max_bytes=1500)
    assert "Truncated:" in text
    assert r"down\|1" in text
    assert len(text.encode()) < len(render_fleet_markdown(ov).encode())


def test_empty_fleet():
    assert "Fleet health" in render_fleet_markdown({"targets": []})
