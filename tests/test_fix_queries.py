"""Fixes in the query tools: baseline key, plan redaction, sample limit, histogram percentiles,
digest findings, disabled indexes, equality column order and recommendations."""

from __future__ import annotations

import json
import re

import pytest

from mcp_mysql_ops import advisor, digest_baseline, tools
from mcp_mysql_ops.compat import ServerInfo

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

PS_ON = ("@@performance_schema", [{"v": 1}])
DIGEST = "a" * 64


def _row(**kw):
    row = {"db": "app", "digest": DIGEST, "query": "SELECT * FROM t WHERE a = ?", "exec_count": 1}
    row.update(kw)
    return row


def _idx(*cols, **kw):
    return {"unique": False, "type": "BTREE", "cols": [(c, None) for c in cols], **kw}


# --- top_queries baseline ----------------------------------------------------------------


def test_top_queries_baseline_is_kept_per_schema():
    digest_baseline.reset()
    s = FakeSession(
        MYSQL84,
        [PS_ON, ("events_statements_summary_by_digest", [_row(total_latency_s=1.0)])],
    )

    def status(schema):
        out = tools.top_queries(s, schema=schema, store_key="fix-54")
        return out["regression"]["status"]

    assert status("a") == "no_baseline"
    assert status("b") == "no_baseline"
    assert status(None) == "no_baseline"
    assert status("a") == "compared"


# --- explain_digest ----------------------------------------------------------------------


@pytest.mark.parametrize("key", ["sort_key", "expression"])
def test_redact_plan_covers_expression_keys(key):
    plan = {"filesort": {key: "field(t.email,'a@b.com'), t.`id`"}}
    out = tools._redact_plan(plan)
    assert "a@b.com" not in json.dumps(out) and "field" in out["filesort"][key]


def _explain_session(sample, variables):
    rows = [{"Variable_name": k, "Value": v} for k, v in variables.items()]
    return FakeSession(
        MYSQL84,
        [
            PS_ON,
            ("QUERY_SAMPLE_TEXT", [{"schema_name": "app", "sample": sample}]),
            ("LEFT\\(DIGEST_TEXT", [{"t": "SELECT * FROM t WHERE a IN (...)"}]),
            ("SHOW GLOBAL VARIABLES", rows),
            ("EXPLAIN FORMAT=JSON", [{"EXPLAIN": "{}"}]),
        ],
    )


_LONG = "SELECT * FROM t WHERE a IN (" + "1," * 750 + "1)"
_LENGTHS = {"max_digest_length": "1024", "performance_schema_max_digest_length": "1024"}


def test_sample_limit_is_the_sql_text_length_not_the_digest_length():
    variables = {**_LENGTHS, "performance_schema_max_sql_text_length": "4096"}
    assert tools.explain_digest(_explain_session(_LONG, variables), DIGEST)["available"] is True


def test_truncated_sample_reason_names_the_variable():
    variables = {**_LENGTHS, "performance_schema_max_sql_text_length": "1024"}
    out = tools.explain_digest(_explain_session(_LONG, variables), DIGEST)
    assert out["available"] is False
    assert "performance_schema_max_sql_text_length" in out["reason"]
    assert "restart" in out["reason"] and "again" in out["reason"]


def test_sample_limit_falls_back_to_the_digest_lengths():
    out = tools.explain_digest(_explain_session(_LONG, _LENGTHS), DIGEST)
    assert out["available"] is False and "1024 byte limit" in out["reason"]


# --- digest_detail -----------------------------------------------------------------------


def _detail(histogram):
    s = FakeSession(
        MYSQL84,
        [
            PS_ON,
            ("histogram_by_digest", histogram),
            ("QUERY_SAMPLE_TEXT", []),
            ("SQL_TEXT IS NOT NULL", []),
            ("events_statements_summary_by_digest", [_row(total_latency_s=0.000001)]),
        ],
    )
    return tools.digest_detail(s, DIGEST), s


def test_digest_detail_adds_up_the_histogram_of_all_schemas_in_sql():
    _, s = _detail([])
    (sql,) = s.sql_seen("histogram_by_digest")
    assert "SUM(COUNT_BUCKET)" in sql and "MAX(BUCKET_TIMER_HIGH)" in sql
    assert re.search(r"GROUP BY BUCKET_NUMBER\s+ORDER BY BUCKET_NUMBER", sql)


def test_digest_detail_has_no_dominant_statement_finding():
    out, _ = _detail([])
    assert out["findings"] == []


# --- index_advice: invisible and ignored indexes -----------------------------------------

_PLAN = {
    "query_block": {
        "table": {
            "table_name": "t",
            "access_type": "ALL",
            "attached_condition": "t.a = ? and t.b = ?",
        }
    }
}


def _advise(indexes):
    return advisor.index_advice_for_plan(
        DIGEST,
        "app",
        "SELECT * FROM t WHERE a = ? AND b = ?",
        _PLAN,
        lambda s, t: indexes,
    )


@pytest.mark.parametrize(
    "info,column,value,state",
    [
        (MYSQL84, "IS_VISIBLE", "NO", "INVISIBLE"),
        (MARIADB118, "IGNORED", "YES", "IGNORED"),
    ],
)
def test_disabled_index_is_read_and_reported(info, column, value, state):
    stats = [
        {
            "TABLE_SCHEMA": "app",
            "TABLE_NAME": "t",
            "INDEX_NAME": "ix",
            "NON_UNIQUE": 1,
            "SEQ_IN_INDEX": n,
            "COLUMN_NAME": c,
            "INDEX_TYPE": "BTREE",
            column: value,
        }
        for n, c in enumerate(("a", "b"), 1)
    ]
    s = FakeSession(info, [("information_schema.STATISTICS", stats)])
    indexes = tools._table_indexes(s, "app", "t")
    assert column in s.queries[0][0]
    out = _advise(indexes)
    assert out["advice"] == []
    (found,) = out["already_indexed"]
    assert found["existing_index"] == "ix" and found["existing_index_state"] == state
    assert state in found["rationale"] and "does not use it" in found["rationale"]


@pytest.mark.parametrize("info", [MYSQL57, ServerInfo("mariadb", (10, 5, 20), "10.5.20-MariaDB")])
def test_servers_without_the_column_do_not_select_it(info):
    s = FakeSession(info, [("information_schema.STATISTICS", [])])
    assert tools._table_indexes(s, "app", "t") == {}
    assert "IS_VISIBLE" not in s.queries[0][0] and "IGNORED" not in s.queries[0][0]


def test_disabled_index_is_not_partial_coverage():
    out = _advise({"ix_a": _idx("a", disabled="INVISIBLE")})
    assert "ix_a" not in out["advice"][0]["rationale"]


def test_usable_index_wins_over_a_disabled_one():
    out = _advise({"ix_0": _idx("a", "b", disabled="IGNORED"), "ix_1": _idx("a", "b")})
    assert out["already_indexed"][0]["existing_index"] == "ix_1"
    assert "existing_index_state" not in out["already_indexed"][0]


# --- index_advice: equality column order -------------------------------------------------


def test_equality_columns_match_an_index_in_any_order():
    out = _advise({"ix_ba": _idx("b", "a")})
    assert out["advice"] == []
    (found,) = out["already_indexed"]
    assert found["existing_index"] == "ix_ba" and "ix_ba (b, a)" in found["rationale"]


def test_range_column_still_has_to_follow_the_equality_columns():
    assert advisor._index_covering(["a", "b", "c"], {"ix": _idx("b", "a", "c")}, 2) == ("ix", None)
    assert advisor._index_covering(["a", "b", "c"], {"ix": _idx("c", "a", "b")}, 2) == (None, None)
    assert advisor._index_covering(["a", "b"], {"ix": _idx("b", "a")}, 1) == (None, None)


# --- query_review recommendations --------------------------------------------------------


def _recommendations(query, **kw):
    row = _row(query=query, exec_count=100, **kw)
    return {f["rule"]: f["recommendation"] for f in advisor.review_digests([row])}


@pytest.mark.parametrize(
    "query",
    [
        "UPDATE `t` SET `a` = ?",
        "DELETE FROM `t` WHERE `a` = ?",
        "INSERT INTO `t` VALUES (...)",
        "SELECT * FROM `t` WHERE `a` = ? FOR UPDATE",
        "WITH `c` AS ( SELECT ? ) DELETE FROM `t`",
    ],
)
def test_statements_explain_digest_refuses_point_to_digest_detail(query):
    text = _recommendations(query, no_index_used=100)["no_index_used"]
    assert f"digest_detail('{DIGEST}')" in text and "outside this server" in text
    assert "Run explain_digest" not in text


@pytest.mark.parametrize(
    "query",
    [
        "SELECT `update` , `into` FROM `t`",
        "WITH `c` AS ( SELECT ? ) SELECT * FROM `c`",
        "( SELECT ? ) UNION ( SELECT ? )",
    ],
)
def test_selects_keep_the_explain_digest_recommendation(query):
    text = _recommendations(query, no_index_used=100)["no_index_used"]
    assert text == f"Run explain_digest('{DIGEST}') to see the plan."


def test_errors_rule_points_to_the_logs():
    text = _recommendations("SELECT ?", errors=50)["errors"]
    assert "digest_detail" in text and "error log" in text and "explain_digest" not in text
