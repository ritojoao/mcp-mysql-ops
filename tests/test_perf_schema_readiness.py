"""perf_schema_readiness: instrumentation and consumer coverage review (round 27)."""

from __future__ import annotations

import re

import pymysql

from mcp_mysql_ops import advisor, server, tools
from mcp_mysql_ops.collectors import activity
from mcp_mysql_ops.rules import catalog

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

PS_ON = (r"@@performance_schema", [{"v": 1}])
STATE_CHANGING = re.compile(r"\b(SET|UPDATE|INSERT|DELETE|TRUNCATE|CALL)\b")

ALL_CONSUMERS = [
    "global_instrumentation",
    "thread_instrumentation",
    "statements_digest",
    "events_statements_current",
    "events_statements_history",
    "events_statements_history_long",
    "events_waits_current",
    "events_stages_current",
    "events_transactions_current",
    "events_transactions_history",
    "events_transactions_history_long",
]


def _consumers(off=(), skip=()):
    return [
        {"NAME": n, "ENABLED": "NO" if n in off else "YES"} for n in ALL_CONSUMERS if n not in skip
    ]


def _groups(**over):
    base = {
        "statement": (200, 200),
        "wait_io": (300, 300),
        "metadata_locks": (1, 1),
        "memory": (500, 500),
        "transaction": (1, 1),
        "stage_alter": (7, 7),
    }
    base.update(over)
    return [{"grp": g, "total": t, "enabled": e} for g, (t, e) in base.items() if t is not None]


def _session(info, *, consumers=None, groups=None, digest=None, truncated=0, status=None):
    return FakeSession(
        info,
        [
            PS_ON,
            (r"FROM performance_schema\.setup_consumers", consumers or _consumers()),
            (r"FROM performance_schema\.setup_instruments", groups or _groups()),
            (
                r"^\s*SHOW GLOBAL VARIABLES",
                [
                    {"Variable_name": "performance_schema_max_digest_length", "Value": "1024"},
                    {"Variable_name": "performance_schema_digests_size", "Value": "10000"},
                    {"Variable_name": "innodb_buffer_pool_size", "Value": "1"},
                ],
            ),
            (
                r"COUNT\(\*\) AS n FROM performance_schema\.events_statements_summary_by_digest",
                [{"n": truncated}],
            ),
            (
                r"FROM performance_schema\.events_statements_summary_by_digest",
                [digest or {"digest_rows": 50, "overflow_count": 0, "total_count": 1000}],
            ),
            (
                r"^\s*SHOW GLOBAL STATUS",
                [{"Variable_name": "Uptime", "Value": "5"}] if status is None else status,
            ),
        ],
    )


def _ids(out):
    return {f["id"] for f in advisor.perf_schema_readiness_findings(out, [], None)}


def test_mysql84_all_good():
    out = tools.perf_schema_readiness(_session(MYSQL84))
    assert out["available"] and out["performance_schema"] is True
    assert out["consumers"]["disabled"] == []
    assert all(g["ok"] for g in out["instruments"]["groups"])
    assert out["degraded_tools"] == {}
    assert out["digest"]["max_digest_length"] == 1024
    assert out["digest"]["overflow_pct"] == 0.0 and out["digest"]["truncated_digests"] == 0
    assert out["lost_counters"] == {}
    assert _ids(out) == set()


def test_mysql57_partial_consumers_and_instruments():
    s = _session(
        MYSQL57,
        consumers=_consumers(
            off={"events_statements_history_long", "events_waits_current", "statements_digest"},
            skip={"events_transactions_current", "events_transactions_history_long"},
        ),
        groups=_groups(statement=(180, 150), transaction=(None, None), stage_alter=(7, 0)),
    )
    out = tools.perf_schema_readiness(s)
    names = {c["name"] for c in out["consumers"]["disabled"]}
    assert names == {"events_statements_history_long", "events_waits_current", "statements_digest"}
    deg = out["degraded_tools"]
    assert "top_queries" in deg and "explain_digest" in deg and "session_detail" in deg
    assert any("statements_digest" in w for w in deg["top_queries"])
    stmt = next(g for g in out["instruments"]["groups"] if g["group"] == "statement")
    assert stmt["disabled"] == 30 and stmt["ok"] is False
    assert "transaction" not in {g["group"] for g in out["instruments"]["groups"]}
    assert _ids(out) == {"perf_schema_consumers_disabled", "perf_schema_instruments_disabled"}


def test_mariadb_without_transaction_instrumentation_is_not_flagged():
    s = _session(
        MARIADB118,
        consumers=_consumers(skip={c for c in ALL_CONSUMERS if "transactions" in c}),
        groups=_groups(transaction=(None, None), stage_alter=(None, None)),
    )
    out = tools.perf_schema_readiness(s)
    assert out["consumers"]["disabled"] == [] and out["degraded_tools"] == {}
    assert _ids(out) == set()


def test_mariadb_performance_schema_off():
    s = FakeSession(MARIADB118, [(r"@@performance_schema", [{"v": 0}])])
    out = tools.perf_schema_readiness(s)
    assert out["available"] is True and out["performance_schema"] is False
    assert "top_queries" in out["degraded_tools"] and "note" in out
    assert len(s.queries) == 1  # nothing else is read
    assert _ids(out) == set()  # perf_schema_off in health_check already covers it


def test_digest_overflow_truncation_and_lost_counters():
    s = _session(
        MYSQL84,
        digest={"digest_rows": 10000, "overflow_count": 400, "total_count": 4000},
        truncated=12,
        status=[
            {"Variable_name": "Performance_schema_digest_lost", "Value": "55"},
            {"Variable_name": "Performance_schema_table_handles_lost", "Value": "3"},
            {"Variable_name": "Performance_schema_thread_classes_lost", "Value": "0"},
            {"Variable_name": "Performance_schema_foo", "Value": "9"},
        ],
    )
    out = tools.perf_schema_readiness(s)
    assert out["digest"]["overflow_pct"] == 10.0
    assert out["digest"]["truncated_digests"] == 12
    assert out["lost_counters"] == {
        "Performance_schema_digest_lost": 55,
        "Performance_schema_table_handles_lost": 3,
    }
    assert "top_queries" in out["degraded_tools"]
    probe = [a for q, a in s.queries if "LENGTH(DIGEST_TEXT)" in q]
    assert probe == [[1024 - activity.DIGEST_TRUNCATION_SLACK]]
    assert _ids(out) == {
        "perf_schema_digest_overflow",
        "perf_schema_digest_truncated",
        "perf_schema_lost_counters",
    }


def test_small_overflow_below_threshold_is_quiet():
    out = tools.perf_schema_readiness(
        _session(MYSQL84, digest={"digest_rows": 5, "overflow_count": 1, "total_count": 5000})
    )
    assert "perf_schema_digest_overflow" not in _ids(out)


def test_missing_privilege_degrades_per_check():
    denied = pymysql.err.OperationalError(1142, "SELECT command denied")
    s = FakeSession(
        MYSQL84,
        [
            PS_ON,
            (r"setup_consumers", denied),
            (r"setup_instruments", denied),
            (r"summary_by_digest", denied),
            (r"^\s*SHOW GLOBAL VARIABLES", []),
            (r"^\s*SHOW GLOBAL STATUS", []),
        ],
    )
    out = tools.perf_schema_readiness(s)
    assert out["available"] is True
    checks = {c["check"] for c in out["skipped_checks"]}
    assert {"consumers", "instruments", "digest"} <= checks
    skipped: list[dict[str, str]] = []
    assert advisor.perf_schema_readiness_findings(out, skipped, None) == []
    assert any(c["check"].startswith("perf_schema_readiness.") for c in skipped)


def test_findings_are_text_only_and_in_the_catalog():
    s = _session(
        MYSQL84,
        consumers=_consumers(off={"statements_digest", "events_transactions_current"}),
        groups=_groups(memory=(500, 0), wait_io=(300, 100)),
        digest={"digest_rows": 1, "overflow_count": 90, "total_count": 100},
        truncated=2,
        status=[{"Variable_name": "Performance_schema_digest_lost", "Value": "1"}],
    )
    out = tools.perf_schema_readiness(s)
    findings = advisor.perf_schema_readiness_findings(out, [], MYSQL84)
    assert len(findings) == 5
    for f in findings:
        assert f["id"] in catalog.CATALOG
        assert catalog.CATALOG[f["id"]]["default_severity"] == f["severity"], f["id"]
        for text in (f["title"], f["detail"], f["recommendation"]):
            assert not STATE_CHANGING.search(text), (f["id"], text)
        assert catalog.explain(f["id"])
    assert not any(STATE_CHANGING.search(q) for q, _ in s.queries)


def test_health_check_section():
    s = _session(
        MYSQL84,
        consumers=_consumers(off={"statements_digest"}),
        digest={"digest_rows": 1, "overflow_count": 90, "total_count": 100},
    )
    s.responses.append((re.compile(r".", re.S), []))
    report = tools.health_check(s, sections=["perf_schema_readiness"])
    assert "perf_schema_readiness" in report["timings"]
    ids = {f["id"] for f in report["findings"]}
    assert {"perf_schema_consumers_disabled", "perf_schema_digest_overflow"} <= ids


def test_tool_names_in_maps_are_registered():
    registered = set(server.tool_names())
    mentioned = set(activity._all_perf_schema_tools())
    assert mentioned <= registered, mentioned - registered
    assert "perf_schema_readiness" in registered
