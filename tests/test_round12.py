"""Round 12: column-level schema findings."""

from __future__ import annotations

import pymysql

from mcp_mysql_ops import advisor, tools
from tests.fakes import MYSQL84, FakeSession


def fk_row(**over):
    row = {
        "child_schema": "shop",
        "child_table": "orders",
        "child_column": "customer_id",
        "constraint_name": "fk_orders_customer",
        "parent_schema": "shop",
        "parent_table": "customers",
        "parent_column": "id",
        "child_data_type": "int",
        "child_column_type": "int",
        "child_length": None,
        "child_collation": None,
        "parent_data_type": "int",
        "parent_column_type": "int",
        "parent_length": None,
        "parent_collation": None,
    }
    row.update(over)
    return row


def col_row(name, charset, collation, table_collation="utf8mb4_0900_ai_ci"):
    return {
        "TABLE_SCHEMA": "shop",
        "TABLE_NAME": "customers",
        "COLUMN_NAME": name,
        "COLUMN_TYPE": "varchar(40)",
        "CHARACTER_SET_NAME": charset,
        "COLLATION_NAME": collation,
        "TABLE_COLLATION": table_collation,
    }


def test_signed_vs_unsigned_int_fk_is_flagged():
    rows = [fk_row(parent_column_type="int unsigned"), fk_row(constraint_name="same")]
    items = advisor.fk_type_mismatch_items(rows)
    assert len(items) == 1
    assert items[0]["differences"] == ["signedness"]
    assert items[0]["child"] == "shop.orders.customer_id"
    assert items[0]["parent"] == "shop.customers.id"


def test_int_display_width_is_not_a_mismatch():
    row = fk_row(child_column_type="int(11)", parent_column_type="int")
    assert advisor.fk_type_mismatch_items([row]) == []


def test_collation_and_length_and_type_differences():
    row = fk_row(
        child_data_type="varchar",
        child_column_type="varchar(20)",
        child_length=20,
        child_collation="utf8mb4_0900_ai_ci",
        parent_data_type="char",
        parent_column_type="char(30)",
        parent_length=30,
        parent_collation="utf8mb4_general_ci",
    )
    (item,) = advisor.fk_type_mismatch_items([row])
    assert item["differences"] == ["data_type", "length", "collation"]


def test_fk_section_shape_and_limit():
    rows = [fk_row(child_table=f"t{i}", parent_column_type="int unsigned") for i in range(5)]
    sec = advisor.fk_type_mismatch_section(rows, 2)
    assert sec["count"] == 5 and sec["truncated"] is True and len(sec["items"]) == 2
    assert sec["severity"] == "warning"


def test_collation_drift_and_utf8mb3_sections():
    rows = [
        col_row("name", "utf8mb4", "utf8mb4_general_ci"),
        col_row("legacy", "utf8mb3", "utf8mb3_general_ci"),
        col_row("fine", "utf8mb4", "utf8mb4_0900_ai_ci"),
    ]
    out = advisor.column_collation_sections(rows, 10)
    drift = out["column_collation_drift"]
    assert [i["column_name"] for i in drift["items"]] == ["name", "legacy"]
    assert drift["severity"] == "info"
    mb3 = out["utf8mb3_columns"]
    assert [i["column_name"] for i in mb3["items"]] == ["legacy"]
    assert mb3["count"] == 1 and mb3["truncated"] is False and mb3["severity"] == "info"


def test_fk_finding_is_warning_and_unavailable_is_skipped():
    sec = advisor.fk_type_mismatch_section([fk_row(parent_column_type="int unsigned")], 10)
    skipped: list = []
    (finding,) = advisor.fk_mismatch_findings(sec, skipped)
    assert finding["id"] == "fk_type_mismatch" and finding["severity"] == "warning"
    assert skipped == []
    out = advisor.fk_mismatch_findings({"available": False, "reason": "nope"}, skipped)
    assert out == [] and skipped == [{"check": "schema_columns", "reason": "nope"}]


def test_collector_uses_bind_parameters_and_schema_filter():
    s = FakeSession(MYSQL84, [("KEY_COLUMN_USAGE", [fk_row(parent_column_type="int unsigned")])])
    skipped: list = []
    sec = tools.fk_type_mismatch_report(s, "shop", 50, skipped)
    sql, args = s.queries[0]
    assert "shop" not in sql and args[-1] == "shop" and "k.TABLE_SCHEMA = %s" in sql
    assert sec["count"] == 1 and skipped == []


def test_collector_is_fail_soft():
    err = pymysql.err.OperationalError(1142, "SELECT command denied")
    s = FakeSession(MYSQL84, [("information_schema", err)])
    skipped: list = []
    sec = tools.fk_type_mismatch_report(s, None, 50, skipped)
    assert sec["available"] is False
    out = tools.column_collation_report(s, None, 50, skipped)
    assert out["utf8mb3_columns"]["available"] is False
    assert {c["check"] for c in skipped} == {
        "fk_type_mismatch",
        "column_collation_drift",
        "utf8mb3_columns",
    }


def test_health_check_reports_fk_mismatch():
    s = FakeSession(
        MYSQL84,
        [
            ("KEY_COLUMN_USAGE", [fk_row(parent_column_type="int unsigned")]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
            ("SHOW GLOBAL VARIABLES", []),
            (".", pymysql.err.OperationalError(1227, "denied")),
        ],
    )
    report = tools.health_check(s, sections=["status", "variables", "schema_columns"])
    assert any(f["id"] == "fk_type_mismatch" for f in report["findings"])
    assert "schema_columns" in report["timings"]


# --- response budget ------------------------------------------------------------

import json as _json  # noqa: E402
from contextlib import contextmanager as _cm  # noqa: E402

import pytest  # noqa: E402

from mcp_mysql_ops import budget, server  # noqa: E402
from mcp_mysql_ops.db import Settings  # noqa: E402
from tests.fakes import (  # noqa: E402
    MYSQL84 as _M84,  # noqa: E402
    FakeSession as _Fake,  # noqa: E402
)


def _big():
    return {
        "a": {"items": [{"k": "x" * 50} for _ in range(400)]},
        "b": {"rows": [{"k": "y" * 50} for _ in range(200)]},
        "c": [{"k": "z" * 50} for _ in range(100)],
    }


def test_budget_identity_when_small():
    data = {"items": [1, 2, 3]}
    assert budget.trim_to_budget(data, 256) is data


def test_budget_zero_disables():
    data = _big()
    assert budget.trim_to_budget(data, 0) is data


def test_budget_halves_longest_lists_first():
    data = _big()
    out = budget.trim_to_budget(data, 20)
    assert budget.json_size(out) <= 20 * 1024 + 1024  # budget plus the small marker
    assert len(data["a"]["items"]) == 400  # input untouched
    assert out["a"]["truncated"] is True
    assert len(out["a"]["items"]) < 400
    meta = out["response_truncated"]
    assert meta["limit_kb"] == 20 and "a.items" in meta["trimmed_paths"]
    assert meta["items_kept"]["a.items"]["of"] == 400


def test_budget_keeps_finding_order():
    findings = [
        {"id": f"f{i}", "severity": "critical" if i < 3 else "info", "d": "x" * 200}
        for i in range(300)
    ]
    out = budget.trim_to_budget({"findings": findings}, 8)
    kept = out["findings"]
    assert 1 <= len(kept) < 300
    assert [f["id"] for f in kept] == [f"f{i}" for i in range(len(kept))]
    assert out["truncated"] is True


def test_budget_env_parsing():
    assert budget.response_budget_kb({}) == 256
    assert budget.response_budget_kb({"MCP_MAX_RESPONSE_KB": "0"}) == 0
    assert budget.response_budget_kb({"MCP_MAX_RESPONSE_KB": "64"}) == 64
    for bad in ("abc", "-1"):
        with pytest.raises(ValueError, match="MCP_MAX_RESPONSE_KB"):
            budget.response_budget_kb({"MCP_MAX_RESPONSE_KB": bad})


def test_server_run_truncates_large_variables(monkeypatch):
    rows = [{"Variable_name": f"v{i}", "Value": "x" * 100} for i in range(3000)]

    @_cm
    def fake_open(_s):
        yield _Fake(_M84, [(".", rows)])

    monkeypatch.setattr(server, "open_session", fake_open)
    monkeypatch.setenv("MCP_MAX_RESPONSE_KB", "1")
    server.set_settings(Settings())
    try:
        out = server.run(lambda s: {"variables": s.all("SELECT 1"), "count": 3000})
    finally:
        server.set_settings(None)
    assert out["response_truncated"]["limit_kb"] == 1
    assert len(out["variables"]) < 3000 and out["truncated"] is True
    assert len(_json.dumps(out)) < 3000 * 100
