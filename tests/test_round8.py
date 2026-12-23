"""Round 8: workload_sample, digest delta math, quantile column choice."""

from __future__ import annotations

from mcp_mysql_ops import tools
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

MS = 10**9  # one millisecond in picoseconds


def row(digest, calls, timer_ms, ex=0, sent=0, noidx=0, tmp=0, **kw):
    return {
        "schema": "app",
        "digest": digest,
        "query": f"SELECT {digest}",
        "calls": calls,
        "timer_ps": timer_ms * MS,
        "rows_examined": ex,
        "rows_sent": sent,
        "no_index_used": noidx,
        "tmp_disk": tmp,
        **kw,
    }


def test_delta_basic_and_ranking():
    first = [row("a", 10, 100, 1000, 10), row("b", 10, 10)]
    second = [row("a", 30, 300, 5000, 50, noidx=4), row("b", 20, 400, tmp=2)]
    res = tools.compute_digest_deltas(first, second, 10.0)
    assert [d["digest"] for d in res["digests"]] == ["b", "a"]  # b added 390 ms, a 200 ms
    a = res["digests"][1]
    assert a["calls"] == 20 and a["calls_per_s"] == 2.0
    assert a["avg_latency_ms"] == 10.0
    assert a["rows_examined_per_s"] == 400.0 and a["rows_sent_per_s"] == 4.0
    assert a["no_index_used_delta"] == 4
    assert res["digests"][0]["tmp_disk_tables_delta"] == 2


def test_delta_new_digest_counts_from_zero():
    res = tools.compute_digest_deltas([], [row("n", 5, 50)], 5.0)
    assert res["new_digests"] == 1
    assert res["digests"][0]["calls"] == 5 and res["digests"][0]["calls_per_s"] == 1.0


def test_delta_reset_digest_flagged_and_dropped():
    res = tools.compute_digest_deltas([row("r", 100, 1000)], [row("r", 3, 30), row("ok", 1, 1)], 1)
    assert [d["digest"] for d in res["digests"]] == ["ok"]
    assert res["reset_digests"][0]["digest"] == "r"
    assert "truncated" in res["reset_digests"][0]["reason"]


def test_delta_zero_elapsed_has_no_rates_and_no_division_error():
    res = tools.compute_digest_deltas([row("a", 1, 1)], [row("a", 3, 9, 10, 2)], 0)
    d = res["digests"][0]
    assert d["calls"] == 2 and d["calls_per_s"] is None
    assert d["rows_examined_per_s"] is None and d["avg_latency_ms"] == 4.0


def test_delta_idle_digest_left_out_and_quantiles_converted():
    res = tools.compute_digest_deltas(
        [row("idle", 5, 5), row("q", 1, 1)],
        [row("idle", 5, 5), row("q", 2, 3, p95_ps=7 * MS, p99_ps=9 * MS)],
        1,
    )
    assert [d["digest"] for d in res["digests"]] == ["q"]
    assert res["digests"][0]["p95_ms"] == 7.0 and res["digests"][0]["p99_ms"] == 9.0


def _ps_session(info, snaps):
    it = iter(snaps)
    return FakeSession(
        info,
        [
            ("@@performance_schema", [{"x": 1}]),
            ("events_statements_summary_by_digest", lambda sql, args: next(it)),
        ],
    )


def test_workload_sample_mysql84_selects_quantiles():
    s = _ps_session(
        MYSQL84,
        [[row("a", 1, 1)], [row("a", 11, 101, p95_ps=5 * MS, p99_ps=8 * MS)]],
    )
    out = tools.workload_sample(s, 5, 10, sleep=lambda _: None, clock=iter([0.0, 5.0]).__next__)
    assert all("QUANTILE_95" in q and "QUANTILE_99" in q for q in s.sql_seen("by_digest"))
    d = out["digests"][0]
    assert d["calls_per_s"] == 2.0 and d["p95_ms"] == 5.0 and d["p99_ms"] == 8.0
    assert out["interval_seconds"] == 5


def test_workload_sample_mariadb_and_57_omit_quantiles_with_note():
    for info in (MARIADB118, MYSQL57):
        s = _ps_session(info, [[row("a", 1, 1)], [row("a", 2, 3)]])
        out = tools.workload_sample(s, 1, 10, sleep=lambda _: None, clock=iter([0.0, 1.0]).__next__)
        assert not any("QUANTILE" in q for q in s.sql_seen("by_digest"))
        assert "p95_ms" not in out["digests"][0]
        assert "MySQL 8.0" in out["quantiles_note"]


def test_workload_sample_clamps_interval_and_redacts():
    slept = []
    s = _ps_session(MYSQL84, [[], [row("a", 1, 1, query="SELECT 'secret'")]])
    out = tools.workload_sample(s, 999, 5000, sleep=slept.append, clock=iter([0.0, 60.0]).__next__)
    assert slept == [60] and out["interval_seconds"] == 60
    assert "secret" not in out["digests"][0]["query"]


def test_workload_sample_perf_schema_off():
    s = FakeSession(MYSQL84, [("@@performance_schema", [{"x": 0}])])
    assert tools.workload_sample(s, 1, sleep=lambda _: None)["available"] is False


def test_top_queries_quantile_columns_by_flavor():
    for info, has in ((MYSQL84, True), (MARIADB118, False), (MYSQL57, False)):
        s = FakeSession(
            info,
            [("@@performance_schema", [{"x": 1}]), ("by_digest", [{"digest": "a"}])],
        )
        out = tools.top_queries(s)
        sql = s.sql_seen("by_digest")[0]
        assert ("QUANTILE_95" in sql) is has
        assert ("quantiles_note" in out) is (not has)


# --- ddl_progress -------------------------------------------------------------------------

import pymysql  # noqa: E402

from mcp_mysql_ops import advisor  # noqa: E402

ALTER = "ALTER TABLE `app`.`orders` ADD COLUMN c INT"


def test_ddl_statement_and_target_parsing():
    assert tools.is_ddl_statement("/* x */ alter table t add c int")
    assert tools.is_ddl_statement("CREATE UNIQUE INDEX i ON t (a)")
    assert tools.is_ddl_statement("OPTIMIZE TABLE t")
    assert not tools.is_ddl_statement("ALTER USER u IDENTIFIED BY 'x'")
    assert not tools.is_ddl_statement("SELECT 1")
    assert tools.ddl_target(ALTER) == ("app", "orders")
    assert tools.ddl_target("alter table orders drop c") == (None, "orders")
    assert tools.ddl_target("CREATE INDEX i ON app.t (a)") == ("app", "t")
    assert tools.ddl_target("SELECT 1") == (None, None)


def test_progress_fields():
    assert tools.ddl_progress_fields(50, 200, 100) == (25.0, 300)
    assert tools.ddl_progress_fields(0, 200, 100) == (0.0, None)
    assert tools.ddl_progress_fields(5, 0, 100) == (None, None)


def _pl(pid, time, info, state="altering table"):
    return {"pid": pid, "user": "u", "time": time, "state": state, "info": info}


def _mdl(pid, status, name="orders", schema="app"):
    return {
        "object_schema": schema,
        "object_name": name,
        "lock_type": "SHARED_READ",
        "lock_duration": "TRANSACTION",
        "lock_status": status,
        "pid": pid,
        "time_seconds": 30,
        "query": "SELECT 1",
    }


def _mysql_ddl_session(blocked, stages=None, instruments=None, consumers=None):
    pend = [_mdl(100 + i, "PENDING") for i in range(blocked)] + [_mdl(7, "GRANTED")]
    resp = [
        ("@@performance_schema", [{"x": 1}]),
        ("events_stages_current sg", stages or []),
        ("setup_instruments", instruments or []),
        ("setup_consumers", consumers or []),
        ("performance_schema.metadata_locks", pend),
        (
            "FROM performance_schema.processlist|FROM information_schema.PROCESSLIST",
            [_pl(7, 120, ALTER)],
        ),
    ]
    return FakeSession(MYSQL84, resp)


def test_ddl_progress_mysql8_with_stage_progress_and_queue():
    stage = {
        "pid": 7,
        "stage": "stage/innodb/alter table (read PK and internal sort)",
        "work_completed": 40,
        "work_estimated": 100,
        "elapsed_seconds": 120,
        "statement": ALTER,
    }
    s = _mysql_ddl_session(2, stages=[stage])
    res = tools.ddl_progress(s)
    d = res["ddl"][0]
    assert d["pid"] == 7 and d["percent_done"] == 40.0 and d["eta_seconds"] == 180
    assert d["stage"].startswith("stage/innodb/alter")
    assert d["blocked_sessions"] == 2 and d["blocked_pids"] == [100, 101]
    assert "Nothing is killed" in d["advice"] and "KILL" not in d["advice"]
    assert res["skipped_checks"] == []


def test_ddl_progress_instruments_disabled_listed_not_changed():
    s = _mysql_ddl_session(
        0,
        instruments=[{"NAME": "stage/innodb/alter table (flush)", "ENABLED": "NO"}],
        consumers=[{"NAME": "events_stages_current", "ENABLED": "NO"}],
    )
    res = tools.ddl_progress(s)
    assert res["ddl"][0]["percent_done"] is None
    skipped = {c["check"]: c["reason"] for c in res["skipped_checks"]}
    assert "disabled" in skipped["ddl_progress.instruments"]
    assert "events_stages_current" in skipped["ddl_progress.instruments"]
    assert all(not q.upper().lstrip().startswith(("UPDATE", "SET")) for q, _ in s.queries)


def test_ddl_progress_mariadb_progress_columns():
    row = {
        **_pl(9, 200, ALTER, "copy to tmp table"),
        "stage_no": 2,
        "max_stage": 3,
        "progress": 50.0,
    }
    s = FakeSession(
        MARIADB118,
        [
            ("@@performance_schema", [{"x": 1}]),
            ("performance_schema.metadata_locks", [_mdl(31, "PENDING"), _mdl(9, "GRANTED")]),
            ("information_schema.PROCESSLIST", [row]),
        ],
    )
    res = tools.ddl_progress(s)
    d = res["ddl"][0]
    assert d["stage"] == "2/3" and d["percent_done"] == 50.0 and d["eta_seconds"] == 200
    assert d["blocked_sessions"] == 1
    assert "STAGE" in s.sql_seen("PROCESSLIST")[0]


def test_ddl_progress_ignores_pending_lock_without_connection_id():
    s = FakeSession(
        MARIADB118,
        [
            ("@@performance_schema", [{"x": 1}]),
            (
                "performance_schema.metadata_locks",
                [_mdl(None, "PENDING"), _mdl(31, "PENDING"), _mdl(9, "GRANTED")],
            ),
            ("information_schema.PROCESSLIST", [_pl(9, 200, ALTER, "copy to tmp table")]),
        ],
    )
    d = tools.ddl_progress(s)["ddl"][0]
    assert d["blocked_sessions"] == 1 and d["blocked_pids"] == [31]


def test_ddl_progress_no_ddl_running_is_quiet():
    s = FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"x": 1}]),
            ("processlist", [_pl(1, 5, "SELECT 1", "executing")]),
        ],
    )
    res = tools.ddl_progress(s)
    assert res["ddl"] == [] and res["running_ddl"] == 0 and res["skipped_checks"] == []


def test_ddl_progress_processlist_fallback_counts_waiters_without_mdl_table():
    waiter = _pl(55, 10, "SELECT * FROM orders", "Waiting for table metadata lock")
    s = FakeSession(
        MYSQL57,
        [
            ("@@performance_schema", [{"x": 0}]),
            ("information_schema.PROCESSLIST", [_pl(7, 90, ALTER), waiter]),
        ],
    )
    res = tools.ddl_progress(s)
    assert res["ddl"][0]["blocked_sessions"] == 1
    assert any(c["check"] == "ddl_progress.metadata_locks" for c in res["skipped_checks"])


def test_ddl_progress_mdl_error_is_skipped_not_raised():
    s = FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"x": 1}]),
            ("events_stages_current sg", []),
            ("setup_", []),
            ("metadata_locks", pymysql.err.OperationalError(1142, "denied")),
            ("processlist", [_pl(7, 5, ALTER)]),
        ],
    )
    res = tools.ddl_progress(s)
    assert res["ddl"][0]["blocked_sessions"] == 0
    assert any(c["check"] == "ddl_progress.metadata_locks" for c in res["skipped_checks"])


def _ddl_input(**kw):
    d = {
        "pid": 7,
        "schema": "app",
        "table": "orders",
        "elapsed_seconds": 10,
        "blocked_sessions": 0,
        "percent_done": 12.5,
    }
    d.update(kw)
    return {"available": True, "ddl": [d], "skipped_checks": []}


def test_health_ddl_long_running_warning():
    rep = advisor.evaluate_health({"ddl": _ddl_input(elapsed_seconds=3601)})
    f = [x for x in rep["findings"] if x["id"] == "ddl_long_running"]
    assert f and f[0]["severity"] == "warning"
    assert advisor.evaluate_health({"ddl": _ddl_input(elapsed_seconds=3600)})["findings"] == []


def test_health_ddl_blocking_critical_from_five():
    rep = advisor.evaluate_health({"ddl": _ddl_input(blocked_sessions=5)})
    f = [x for x in rep["findings"] if x["id"] == "ddl_blocking_sessions"]
    assert f and f[0]["severity"] == "critical" and rep["overall"] == "critical"
    assert "KILL" not in str(f[0])
    assert not advisor.evaluate_health({"ddl": _ddl_input(blocked_sessions=4)})["findings"]


def test_health_ddl_unavailable_and_skipped_pass_through():
    rep = advisor.evaluate_health({"ddl": {"available": False, "reason": "nope"}})
    assert {"check": "ddl_progress", "reason": "nope"} in rep["skipped_checks"]
    inp = _ddl_input()
    inp["skipped_checks"] = [{"check": "ddl_progress.instruments", "reason": "off"}]
    rep = advisor.evaluate_health({"ddl": inp})
    assert {"check": "ddl_progress.instruments", "reason": "off"} in rep["skipped_checks"]
