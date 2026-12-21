"""Round 25: account_workload, digest_detail, health_check markdown, finding/tools resources."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pymysql
import pytest

from mcp_mysql_ops import advisor, server, tools
from mcp_mysql_ops.collectors.queries import histogram_percentiles
from mcp_mysql_ops.report import escape_cell, render_health_markdown
from mcp_mysql_ops.rules import catalog

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

ROOT = Path(__file__).resolve().parent.parent
PS_ON = ("@@performance_schema", [{"v": 1}])
DIGEST = "a" * 64


def _ev(user, host, name, n, secs, **kw):
    row = {
        "user": user,
        "host": host,
        "event_name": f"statement/sql/{name}",
        "executions": n,
        "total_latency_s": secs,
        "rows_examined": 0,
        "rows_sent": 0,
        "errors": 0,
        "warnings": 0,
        "no_index_used": 0,
        "tmp_disk_tables": 0,
    }
    row.update(kw)
    return row


WORKLOAD_ROWS = [
    _ev(
        "app",
        "10.0.0.1",
        "select",
        900,
        90.0,
        rows_examined=90000,
        rows_sent=900,
        no_index_used=600,
    ),
    _ev("app", "10.0.0.1", "update", 100, 5.0, errors=80),
    _ev("batch", "%", "select", 200, 5.0),
    _ev(None, None, "select", 5, 1.0),
]


# --- account_workload ------------------------------------------------------------------------


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB118])
def test_account_workload_aggregates(info):
    s = FakeSession(info, [PS_ON, ("account_by_event_name", WORKLOAD_ROWS)])
    out = tools.account_workload(s, 20)
    assert out["available"] is True
    assert out["accounts_total"] == 2
    app = out["accounts"][0]
    assert (app["user"], app["host"], app["executions"]) == ("app", "10.0.0.1", 1000)
    assert app["total_latency_s"] == 95.0
    assert app["rows_examined_per_sent"] == 100.0
    assert app["error_pct"] == 8.0
    assert app["no_index_pct"] == 60.0
    assert app["top_statement"]["type"] == "select"
    assert app["latency_share_pct"] == 95.0
    one = tools.account_workload(s, 1)
    assert [a["user"] for a in one["accounts"]] == ["app"]


def test_account_workload_rules():
    s = FakeSession(MYSQL84, [PS_ON, ("account_by_event_name", WORKLOAD_ROWS)])
    aw = tools.account_workload(s, 20)
    ids = {f["id"] for f in advisor.account_workload_findings(aw, [])}
    assert ids == {"account_latency_dominant", "account_error_rate_high", "account_no_index_high"}
    for code in ids:
        assert catalog.explain(code)


def test_account_workload_degrades():
    off = FakeSession(MYSQL84, [("@@performance_schema", [{"v": 0}])])
    assert tools.account_workload(off)["available"] is False
    denied = FakeSession(
        MYSQL84, [PS_ON, ("account_by_event_name", pymysql.err.OperationalError(1142, "denied"))]
    )
    out = tools.account_workload(denied)
    assert out["available"] is False and "privilege" in out["reason"]
    missing = FakeSession(
        MYSQL57, [PS_ON, ("account_by_event_name", pymysql.err.ProgrammingError(1146, "no table"))]
    )
    assert tools.account_workload(missing)["available"] is False
    empty = FakeSession(MARIADB118, [PS_ON, ("account_by_event_name", [])])
    out = tools.account_workload(empty)
    assert out["available"] is True and out["accounts"] == [] and out["note"]
    assert advisor.account_workload_findings(out, []) == []


def test_health_check_account_workload_section():
    s = FakeSession(
        MYSQL84,
        [
            PS_ON,
            ("account_by_event_name", WORKLOAD_ROWS),
            ("SHOW GLOBAL VARIABLES", []),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
            (".", []),
        ],
    )
    report = tools.health_check(s, sections=["account_workload"])
    assert "account_workload" in report["timings"]
    assert any(f["id"] == "account_error_rate_high" for f in report["findings"])


# --- digest_detail ---------------------------------------------------------------------------

SUMMARY = {
    "db": "app",
    "digest": DIGEST,
    "query": "SELECT * FROM t WHERE a = ?",
    "exec_count": 10,
    "total_latency_s": 5.0,
    "min_latency_s": 0.1,
    "avg_latency_s": 0.5,
    "max_latency_s": 1.0,
    "lock_latency_s": 0.0,
    "errors": 0,
    "warnings": 0,
    "rows_sent": 10,
    "rows_examined": 1000,
    "no_index_used": 10,
    "first_seen": None,
    "last_seen": None,
}
HIST = [
    {"bucket": 1, "timer_high_ps": 1e9, "count": 50},
    {"bucket": 2, "timer_high_ps": 1e10, "count": 45},
    {"bucket": 3, "timer_high_ps": 1e11, "count": 5},
]


def _digest_session(info, sample="SELECT * FROM t WHERE a = 'secret'"):
    return FakeSession(
        info,
        [
            PS_ON,
            ("histogram_by_digest", HIST),
            ("QUERY_SAMPLE_TEXT IS NOT NULL", [{"schema_name": "app", "sample": sample}]),
            ("SQL_TEXT IS NOT NULL", []),
            ("events_statements_summary_by_digest", [SUMMARY]),
        ],
    )


def test_digest_detail_found_mysql84_redacted():
    s = _digest_session(MYSQL84)
    out = tools.digest_detail(s, DIGEST)
    assert out["found"] is True
    assert out["totals"]["exec_count"] == 10
    assert out["per_schema"][0]["db"] == "app"
    assert out["latency"]["available"] is True
    assert out["latency"]["p95_ms"] == 10.0
    assert "secret" not in out["sample"]["sql"] and out["sample"]["redacted"] is True
    assert out["explain"]["tool"] == "explain_digest"
    assert not s.sql_seen(r"^\s*EXPLAIN")


def test_digest_detail_redaction_off():
    s = _digest_session(MYSQL84)
    s.redact_sql = False
    out = tools.digest_detail(s, DIGEST)
    assert "secret" in out["sample"]["sql"] and out["sample"]["redacted"] is False


def test_digest_detail_not_found():
    s = FakeSession(MYSQL84, [PS_ON, ("events_statements_summary_by_digest", [])])
    out = tools.digest_detail(s, DIGEST)
    assert out["found"] is False and out["explain"]["tool"] == "explain_digest"


@pytest.mark.parametrize(
    "bad", ["", "xyz", "A" * 32, "a" * 31, "a" * 65, "a' OR 1=1 --", "a" * 32 + "\n"]
)
def test_digest_detail_invalid_digest_runs_no_sql(bad):
    s = FakeSession(MYSQL84, [])
    with pytest.raises(ValueError):
        tools.digest_detail(s, bad)
    assert s.queries == []


def test_digest_detail_mariadb_has_no_histogram():
    s = _digest_session(MARIADB118)
    out = tools.digest_detail(s, DIGEST)
    assert out["found"] is True
    assert out["latency"]["available"] is False and "8.0" in out["latency"]["reason"]
    assert not s.sql_seen("histogram_by_digest")


def test_histogram_percentiles():
    out = histogram_percentiles(HIST)
    assert out["samples"] == 100
    assert out["p50_ms"] == 1.0
    assert out["p95_ms"] == 10.0
    assert out["p99_ms"] == 100.0
    assert histogram_percentiles([])["p50_ms"] is None


# --- markdown report -------------------------------------------------------------------------


def _result(flavor="mysql", version="8.4.0"):
    return {
        "overall": "critical",
        "server": {"flavor": flavor, "version": version},
        "counts_by_severity": {"critical": 1, "warning": 1, "info": 1},
        "findings": [
            {"id": "i1", "severity": "info", "area": "x", "title": "Info", "detail": "d"},
            {
                "id": "c1",
                "severity": "critical",
                "area": "repl",
                "title": "Lag | bad",
                "detail": "line1\nline2 | pipe",
                "recommendation": "fix it",
            },
            {"id": "w1", "severity": "warning", "area": "cfg", "title": "Cfg", "detail": "dd"},
        ],
        "skipped_checks": [{"check": "slow_log", "reason": "not requested"}],
        "timings": {"status": {"elapsed_ms": 3}},
    }


@pytest.mark.parametrize(("flavor", "version"), [("mysql", "8.4.0"), ("mariadb", "11.8.2")])
def test_markdown_golden(flavor, version):
    md = render_health_markdown(_result(flavor, version))
    assert md.startswith("# Database health report: CRITICAL\n")
    assert f"**Server**: {flavor} {version}" in md
    assert "**Findings**: 1 critical, 1 warning, 1 info" in md
    rows = [
        ln
        for ln in md.splitlines()
        if ln.startswith("| ") and "Severity" not in ln and "---" not in ln
    ]
    assert [r.split(" | ")[0] for r in rows[:3]] == ["| critical", "| warning", "| info"]
    assert "| critical | repl | Lag \\| bad (`c1`) | line1 line2 \\| pipe | fix it |" in md
    assert "- `slow_log`: not requested" in md
    assert "| status | 3 |" in md


def test_markdown_escape_and_truncation():
    assert escape_cell("a|b\nc") == "a\\|b c"
    cut = escape_cell("x" * 50, 10)
    assert cut.endswith("...") and len(cut) == 10
    big = _result()
    big["findings"] = [
        {"id": f"f{i}", "severity": "info", "area": "a", "title": "t" * 50, "detail": "d" * 200}
        for i in range(200)
    ]
    md = render_health_markdown(big, max_bytes=4000)
    assert len(md.encode()) <= 4000
    assert "Truncated:" in md


def test_health_check_format():
    def run(**kw):
        s = FakeSession(
            MYSQL84,
            [
                ("SHOW GLOBAL VARIABLES", []),
                ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
                (".", []),
            ],
        )
        return tools.health_check(s, sections=["status"], **kw)

    plain = run()
    assert "markdown" not in plain
    md = run(format="markdown")
    assert md["markdown"].startswith("# Database health report")
    strip = ("markdown", "timings")
    assert {k: v for k, v in md.items() if k not in strip} == {
        k: v for k, v in plain.items() if k not in strip
    }
    with pytest.raises(ValueError):
        run(format="html")


# --- resources -------------------------------------------------------------------------------


def test_resources_registered_and_documented():
    templates = asyncio.run(server.mcp.list_resource_templates())
    uris = {str(getattr(t, "uri_template", "")) for t in templates}
    assert "mysqlops://finding/{code}" in uris
    resources = asyncio.run(server.mcp.list_resources())
    assert "mysqlops://tools" in {str(r.uri) for r in resources}
    for doc in ("README.md", "docs/tools.md"):
        text = (ROOT / doc).read_text(encoding="utf-8")
        assert "mysqlops://finding/{code}" in text and "mysqlops://tools" in text


def test_finding_resource_matches_explain_and_unknown_lists_matches():
    code = "account_error_rate_high"
    got = json.loads(json.dumps(server.finding_resource(code)))
    assert got == json.loads(json.dumps(catalog.explain(code)))
    with pytest.raises(ValueError) as exc:
        server.finding_resource("account_error_rate")
    assert code in str(exc.value)


def test_tools_resource_lists_enabled_tools():
    raw = server.tools_resource()
    data = json.loads(raw) if isinstance(raw, str) else raw
    names = {t["name"] for t in data} if isinstance(data, list) else set(data)
    assert {"health_check", "digest_detail", "account_workload"} <= names
