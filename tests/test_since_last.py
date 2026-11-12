"""health_check(since_last=true): changes against the previous run, in process memory only."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import changes, tools

from .fakes import MYSQL84, FakeSession
from .test_tools_fake import status_rows, var_rows


@pytest.fixture(autouse=True)
def _fresh_store():
    changes.reset()
    yield
    changes.reset()


def _run(max_used, reads=10, **kw):
    s = FakeSession(
        MYSQL84,
        [
            (
                "SHOW GLOBAL STATUS",
                status_rows(
                    Max_used_connections=max_used,
                    Innodb_buffer_pool_reads=reads,
                    Innodb_buffer_pool_read_requests=100_000,
                    Uptime=100_000,
                ),
            ),
            ("SHOW GLOBAL VARIABLES", var_rows(max_connections=100)),
            ("INNODB_METRICS", []),
            (".", []),
        ],
    )
    return tools.health_check(s, budget_seconds=0, sections=["status", "variables"], **kw)


def _ids(rows):
    return {r["id"] for r in rows}


def test_first_run_returns_an_empty_changes_block_with_a_note():
    rep = _run(90, since_last=True)
    ch = rep["changes"]
    assert ch["previous_run_at"] is None
    assert ch["new"] == [] and ch["resolved"] == [] and ch["worsened"] == []
    assert "no previous" in ch["note"]


def test_changes_absent_unless_requested_but_run_is_still_remembered():
    assert "changes" not in _run(90)
    rep = _run(90, since_last=True)
    assert rep["changes"]["previous_run_at"] is not None
    assert rep["changes"]["new"] == [] and rep["changes"]["resolved"] == []


def test_new_resolved_and_worsened_are_detected():
    _run(90, since_last=True)  # warning: connection peak
    rep = _run(97, reads=20_000, since_last=True)  # peak is critical, hit ratio is new
    ch = rep["changes"]
    assert "status_connections_peak" in _ids(ch["worsened"])
    worse = next(w for w in ch["worsened"] if w["id"] == "status_connections_peak")
    assert worse["previous_severity"] == "warning" and worse["severity"] == "critical"
    assert "status_buffer_pool_hit_ratio" in _ids(ch["new"])
    assert ch["resolved"] == []
    rep = _run(10, since_last=True)  # both recover
    ch = rep["changes"]
    assert {"status_connections_peak", "status_buffer_pool_hit_ratio"} <= _ids(ch["resolved"])
    assert ch["new"] == [] and ch["worsened"] == []
    assert ch["previous_run_at"]


def test_targets_are_kept_apart_and_the_store_is_bounded():
    _run(90, since_last=True, store_key="a")
    assert _run(90, since_last=True, store_key="b")["changes"]["previous_run_at"] is None
    for i in range(changes.MAX_TARGETS + 3):
        changes.record_and_diff(f"t{i}", [])
    assert len(changes._store) == changes.MAX_TARGETS
    assert changes.record_and_diff("t0", [])["previous_run_at"] is None  # evicted


def test_min_severity_filter_does_not_hide_changes():
    _run(10, since_last=True)
    rep = _run(97, since_last=True, min_severity="critical")
    assert "status_connections_peak" in _ids(rep["changes"]["new"])


def test_numbers_in_a_title_do_not_make_a_new_finding():
    a = {"id": "x", "severity": "info", "title": "Table `t1` is 93% full"}
    b = {"id": "x", "severity": "info", "title": "Table `t1` is 95% full"}
    changes.record_and_diff("n", [a])
    ch = changes.record_and_diff("n", [b])
    assert ch["new"] == [] and ch["resolved"] == []
