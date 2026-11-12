"""query_review: full joins, sort-merge link to sort_buffer_size, workload mix by statement type."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.db import ServerInfo
from mcp_mysql_ops.rules import catalog

from .fakes import MYSQL57, MYSQL84, FakeSession
from .test_new_tools import PS_ON, row

MARIADB106 = ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB")


def _rules(r):
    return {f["rule"]: f for f in advisor.review_digests([r])}


@pytest.mark.parametrize(
    "kw, fires",
    [
        ({"exec_count": 50, "full_joins": 26}, True),
        ({"exec_count": 50, "full_joins": 25}, False),  # exactly half is not above
        ({"exec_count": 49, "full_joins": 49}, False),  # too few executions
    ],
)
def test_full_join_edges(kw, fires):
    assert ("full_joins" in _rules(row(**kw))) is fires


def test_full_join_finding_is_cataloged_and_missing_counter_is_zero():
    f = _rules(row(exec_count=100, full_joins=100))["full_joins"]
    assert f["id"] == "query_full_joins" and f["id"] in catalog.CATALOG
    assert "full_joins" not in _rules(row(exec_count=100))


def test_sort_merge_detail_points_at_sort_buffer_size():
    f = _rules(row(exec_count=200, sort_merge_passes=20))["sort_merge_passes"]
    assert "sort_buffer_size" in f["detail"] and "config_review" in f["detail"]
    assert "0.10 per execution" in f["detail"]


def test_workload_mix_ratio_and_types():
    rows = [
        row(query="SELECT 1", exec_count=900, total_latency_s=9.0),
        row(query="WITH x AS (SELECT 1) SELECT * FROM x", exec_count=100, total_latency_s=1.0),
        row(query="INSERT INTO t VALUES (?)", exec_count=100, total_latency_s=2.0),
        row(query="UPDATE t SET a = ?", exec_count=50, total_latency_s=1.0),
        row(query="DELETE FROM t", exec_count=50, total_latency_s=1.0),
        row(query="SET autocommit = ?", exec_count=300, total_latency_s=0.1),
        row(query="select 1", exec_count=99, db="mysql"),
    ]
    mix = advisor.workload_mix(rows)
    by = mix["by_statement_type"]
    assert by["select"]["executions"] == 1000 and by["insert"]["executions"] == 100
    assert by["other"]["executions"] == 300
    assert (mix["reads"], mix["writes"], mix["read_write_ratio"]) == (1000, 200, 5.0)
    assert next(iter(by)) == "select"
    assert abs(sum(v["share"] for v in by.values()) - 1) < 0.01


def test_workload_mix_without_writes_has_no_ratio():
    mix = advisor.workload_mix([row(query="SELECT 1", exec_count=5)])
    assert mix["read_write_ratio"] is None and mix["writes"] == 0
    assert advisor.workload_mix([])["by_statement_type"] == {}


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB106], ids=["5.7", "8.4", "10.6"])
def test_query_review_tool_selects_counter_and_returns_mix(info):
    s = FakeSession(
        info,
        [
            PS_ON,
            (
                "events_statements_summary_by_digest",
                [
                    row(exec_count=100, full_joins=100),
                    row(query="INSERT INTO t VALUES (?)", exec_count=10),
                ],
            ),
        ],
    )
    res = tools.query_review(s)
    sql = s.queries[-1][0]
    assert "SUM_SELECT_FULL_JOIN AS full_joins" in sql
    assert "full_joins" in [f["rule"] for f in res["findings"]]
    assert res["workload_mix"]["read_write_ratio"] == 10.0
    assert "full_joins" in res["thresholds"]
