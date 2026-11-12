"""Digest regression detection against the in-process baseline (query_review, top_queries)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from mcp_mysql_ops import digest_baseline, tools
from mcp_mysql_ops.rules import catalog

from .fakes import MYSQL84, FakeSession
from .test_new_tools import PS_ON, row

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _clean():
    digest_baseline.reset()
    yield
    digest_baseline.reset()


def r(digest="d1", count=100, timer=1.0, examined=1000, sent=1000, errors=0):
    return row(
        digest=digest,
        db="app",
        exec_count=count,
        total_latency_s=timer,
        rows_examined=examined,
        rows_sent=sent,
        errors=errors,
    )


def test_first_call_has_no_baseline():
    b = digest_baseline.compare_and_store("k", [r()], now=T0)
    assert b["status"] == "no_baseline" and b["regressed"] == [] and b["findings"] == []


def test_regression_detected():
    digest_baseline.compare_and_store("k", [r(count=100, timer=1.0)], now=T0)
    # next 100 executions took 3 s: avg 30 ms vs 10 ms before
    b = digest_baseline.compare_and_store(
        "k", [r(count=200, timer=4.0)], now=T0 + timedelta(seconds=60)
    )
    assert b["status"] == "compared" and b["interval_seconds"] == 60
    (x,) = b["regressed"]
    assert x["latency_ratio"] == 3.0 and x["executions"] == 100
    assert [f["id"] for f in b["findings"]] == ["query_latency_regressed"]


def test_no_regression_when_stable_or_few_executions():
    digest_baseline.compare_and_store("k", [r(count=100, timer=1.0), r("d2", 100, 1.0)], now=T0)
    b = digest_baseline.compare_and_store(
        "k",
        [r(count=200, timer=2.1), r("d2", 110, 5.0)],  # d2: only 10 new executions
        now=T0 + timedelta(seconds=5),
    )
    assert b["status"] == "compared" and b["regressed"] == [] and b["findings"] == []


def test_reset_discards_baseline():
    digest_baseline.compare_and_store("k", [r(count=500, timer=5.0)], now=T0)
    b = digest_baseline.compare_and_store("k", [r(count=30, timer=9.0)], now=T0)
    assert b["status"] == "reset" and b["regressed"] == []
    # the post-reset snapshot is the baseline now
    b = digest_baseline.compare_and_store("k", [r(count=130, timer=9.2)], now=T0)
    assert b["status"] == "compared" and b["regressed"] == []


def test_new_digests_reported():
    digest_baseline.compare_and_store("k", [r("d1")], now=T0)
    b = digest_baseline.compare_and_store("k", [r("d1"), r("d9", count=7)], now=T0)
    assert b["new_digests_count"] == 1 and b["new_digests"][0]["digest"] == "d9"


def test_lru_bound():
    for i in range(digest_baseline.MAX_KEYS + 5):
        digest_baseline.compare_and_store(f"k{i}", [r()], now=T0)
    assert len(digest_baseline._store) == digest_baseline.MAX_KEYS


def _session(rows):
    return FakeSession(MYSQL84, [PS_ON, ("events_statements_summary_by_digest", rows)])


def test_query_review_opt_in_only():
    res = tools.query_review(_session([r()]))
    assert "regression" not in res
    assert digest_baseline._store == {}


def test_query_review_and_top_queries_track_with_store_key():
    for fn in (tools.query_review, tools.top_queries):
        digest_baseline.reset()
        first = fn(_session([r(count=100, timer=1.0)]), store_key="t")
        assert first["regression"]["status"] == "no_baseline"
        second = fn(_session([r(count=200, timer=4.0)]), store_key="t")
        assert second["regression"]["status"] == "compared"
        assert second["regression"]["regressed"][0]["latency_ratio"] == 3.0
    digest_baseline.reset()
    tools.query_review(_session([r(count=100, timer=1.0)]), store_key="t")
    res = tools.query_review(_session([r(count=200, timer=4.0)]), store_key="t")
    assert any(f["id"] == "query_latency_regressed" for f in res["findings"])


def test_catalog_entry_and_readonly():
    assert "query_latency_regressed" in catalog.CATALOG
    s = _session([r()])
    tools.query_review(s, store_key="t")
    assert all(q[0].lstrip().upper().startswith(("SELECT", "SHOW")) for q in s.queries)
