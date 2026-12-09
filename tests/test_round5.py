"""deadlock_analysis and index_advice: parsers on real captures, fake-session tool tests."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools

from .fakes import MARIADB118, MYSQL84, FakeSession

FIX = Path(__file__).parent / "fixtures"
PROCESS_DENIED = pymysql.err.OperationalError(1227, "Access denied; you need the PROCESS privilege")


def deadlock_text(flavor: str) -> str:
    return (FIX / f"deadlock_{flavor}.txt").read_text(encoding="utf-8")


# --- parse_deadlock ----------------------------------------------------------------------


@pytest.mark.parametrize("flavor,victim", [("mysql84", "1853"), ("mariadb118", "44")])
def test_parse_deadlock_real_captures(flavor, victim):
    r = tools.parse_deadlock(deadlock_text(flavor))
    assert r["found"] is True and "parse_error" not in r
    assert r["tables"] == ["opsdb.dl_cap"]
    assert r["indexes"] == ["opsdb.dl_cap.PRIMARY"]
    assert r["victim"]["trx_id"] == victim
    assert len(r["transactions"]) == 2
    for tx in r["transactions"]:
        assert tx["user_at_host"].startswith("root@")
        assert tx["query"].startswith("UPDATE opsdb.dl_cap")
        assert tx["holds"] and tx["waits_for"]["waiting"] is True
        assert tx["waits_for"]["index"] == "PRIMARY"
    flagged = [tx["trx_id"] for tx in r["transactions"] if tx["victim"]]
    assert flagged == [victim]


def test_parse_deadlock_garbage_gives_parse_error_and_raw():
    r = tools.parse_deadlock("this is not a deadlock report")
    assert r["found"] is True
    assert "parse_error" in r and r["raw"] == "this is not a deadlock report"


def test_parse_deadlock_absent():
    assert tools.parse_deadlock(None) == {"found": False}
    assert tools.parse_deadlock("") == {"found": False}


@pytest.mark.parametrize(
    "suffix,kind",
    [
        ("lock_mode X locks gap before rec", "gap"),
        ("lock_mode X locks gap before rec insert intention", "insert-intention"),
        ("lock_mode X", "next-key"),
    ],
)
def test_parse_deadlock_lock_granularities(suffix, kind):
    text = deadlock_text("mysql84").replace("lock_mode X locks rec but not gap", suffix)
    r = tools.parse_deadlock(text)
    assert r["found"] is True and "parse_error" not in r
    kinds = {lk["granularity"] for tx in r["transactions"] for lk in tx["holds"]}
    assert kind in kinds


def test_parse_deadlock_truncates_long_query_to_1kb():
    long_sql = "UPDATE opsdb.dl_cap SET v = '" + "x" * 3000 + "' WHERE id = 2"
    text = deadlock_text("mysql84").replace("UPDATE opsdb.dl_cap SET v = 2 WHERE id = 2", long_sql)
    tx = tools.parse_deadlock(text)["transactions"][0]
    assert len(tx["query"].encode()) <= 1024 + 3
    assert tx["query_truncated"] is True


def test_deadlock_age_seconds():
    now = datetime(2026, 11, 12, 8, 0, 0)
    assert tools.deadlock_age_seconds("2026-11-12 07:30:00", now) == 1800
    assert tools.deadlock_age_seconds(None, now) is None
    assert tools.deadlock_age_seconds("junk", now) is None


# --- deadlock_analysis (fake session) -----------------------------------------------------


def dl_session(info, flavor, now="2026-11-12 07:20:00"):
    return FakeSession(
        info,
        [
            ("SHOW ENGINE INNODB STATUS", [{"Status": deadlock_text(flavor)}]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Innodb_deadlocks", "Value": "3"}]),
            (
                "SHOW GLOBAL VARIABLES",
                [{"Variable_name": "innodb_print_all_deadlocks", "Value": "OFF"}],
            ),
            ("SELECT NOW", [{"NOW()": datetime.fromisoformat(now)}]),
            ("INNODB_METRICS", [{"COUNT": 4}]),
        ],
    )


@pytest.mark.parametrize("info,flavor", [(MYSQL84, "mysql84"), (MARIADB118, "mariadb118")])
def test_deadlock_analysis_reports_counter_and_age(info, flavor):
    r = tools.deadlock_analysis(dl_session(info, flavor))
    assert r["available"] is True
    assert r["deadlock_count"] == 3
    assert r["innodb_print_all_deadlocks"] == "OFF"
    assert r["latest"]["found"] is True
    assert r["age_seconds"] is not None and r["age_seconds"] >= 0


@pytest.mark.parametrize("info,flavor", [(MYSQL84, "mysql9"), (MARIADB118, "mariadb118")])
def test_deadlock_analysis_without_deadlock_section_is_not_found(info, flavor):
    # Real SHOW ENGINE INNODB STATUS of a fresh server (no deadlock yet), trimmed.
    text = (FIX / f"nodeadlock_{flavor}.txt").read_text(encoding="utf-8")
    assert "LATEST DETECTED DEADLOCK" not in text
    s = FakeSession(
        info,
        [
            ("SHOW ENGINE INNODB STATUS", [{"Status": text}]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Innodb_deadlocks", "Value": "0"}]),
            (
                "SHOW GLOBAL VARIABLES",
                [{"Variable_name": "innodb_print_all_deadlocks", "Value": "OFF"}],
            ),
            ("SELECT NOW", [{"NOW()": datetime.fromisoformat("2026-12-09 12:52:29")}]),
            ("INNODB_METRICS", [{"COUNT": 0}]),
        ],
    )
    r = tools.deadlock_analysis(s)
    assert r["latest"] == {"found": False}


def test_deadlock_analysis_denied_is_unavailable():
    s = FakeSession(MYSQL84, [("SHOW ENGINE INNODB STATUS", PROCESS_DENIED)])
    r = tools.deadlock_analysis(s)
    assert r["available"] is False and "PROCESS" in r["reason"]


def test_deadlock_analysis_only_runs_read_statements():
    s = dl_session(MYSQL84, "mysql84")
    tools.deadlock_analysis(s)
    assert all(q.lstrip().upper().startswith(("SHOW", "SELECT")) for q, _ in s.queries)


# --- health_check integration of the deadlock ---------------------------------------------


def _health_inputs(age):
    return {
        "deadlock": {
            "available": True,
            "deadlock_count": 2,
            "latest": tools.parse_deadlock(deadlock_text("mysql84")),
            "age_seconds": age,
        }
    }


def test_health_warns_on_deadlock_under_one_hour_and_names_tables_and_index():
    findings = advisor.evaluate_health(_health_inputs(600))["findings"]
    hit = [f for f in findings if f["id"] == "recent_deadlock"]
    assert len(hit) == 1 and hit[0]["severity"] == "warning"
    assert "opsdb.dl_cap" in hit[0]["detail"] and "PRIMARY" in hit[0]["detail"]


def test_health_ignores_deadlock_older_than_one_hour():
    findings = advisor.evaluate_health(_health_inputs(7200))["findings"]
    assert not [f for f in findings if f["id"] == "recent_deadlock"]


def test_health_skips_when_deadlock_check_unavailable():
    report = advisor.evaluate_health({"deadlock": {"available": False, "reason": "PROCESS needed"}})
    assert any(c["check"] == "deadlock" for c in report["skipped_checks"])


# --- index advice: pure functions on real EXPLAIN JSON ------------------------------------


def load_explain(name):
    return json.loads((FIX / f"explain_{name}.json").read_text(encoding="utf-8"))


def advise(name, indexes=None):
    d = load_explain(name)
    return advisor.index_advice_for_plan(
        "d" * 32, "opsdb", d["sql"], d["plan"], lambda sch, tbl: (indexes or {}).get(tbl, {})
    )


FLAVORS = ["mysql84", "mariadb118"]


@pytest.mark.parametrize("flavor", FLAVORS)
def test_index_advice_single_table_equality(flavor):
    r = advise(f"{flavor}_single")
    assert len(r["advice"]) == 1
    a = r["advice"][0]
    assert a["table"] == "ia_t" and a["schema"] == "opsdb" and a["access_type"] == "ALL"
    assert a["suggested_columns"] == ["a"] and a["rows_estimate"] == 1500
    assert "verify with EXPLAIN" in a["caveat"]
    assert a["advisory_ddl"].startswith("-- advisory")


@pytest.mark.parametrize("flavor", FLAVORS)
def test_index_advice_join_suggests_join_column_of_scanned_table(flavor):
    r = advise(f"{flavor}_join")
    cols = {(a["table"], tuple(a["suggested_columns"])) for a in r["advice"]}
    assert ("ia_u", ("t_id",)) in cols


@pytest.mark.parametrize("flavor", FLAVORS)
def test_index_advice_equality_then_range_then_order_by(flavor):
    r = advise(f"{flavor}_range_order")
    assert r["advice"][0]["suggested_columns"] == ["a", "b", "c"]
    assert "filesort" in r["advice"][0]["rationale"]


@pytest.mark.parametrize("flavor", FLAVORS)
def test_index_advice_indexed_plan_is_not_a_scan(flavor):
    r = advise(f"{flavor}_indexed")
    assert r["advice"] == [] and r["skipped"]


def _idx(*cols):
    return {
        "unique": False,
        "type": "BTREE",
        "cols": [(c, None) for c in cols],
        "nullable": [True] * len(cols),
    }


@pytest.mark.parametrize("flavor", FLAVORS)
def test_index_advice_skips_when_existing_index_has_the_prefix(flavor):
    r = advise(f"{flavor}_single", {"ia_t": {"idx_a": _idx("a")}})
    assert r["advice"] == []
    assert r["already_indexed"][0]["existing_index"] == "idx_a"


def test_index_advice_longer_existing_index_with_same_prefix_counts():
    assert advise("mysql84_single", {"ia_t": {"idx_ab": _idx("a", "b")}})["already_indexed"]


def test_index_advice_shorter_existing_index_does_not_hide_advice():
    r = advise("mysql84_range_order", {"ia_t": {"idx_a": _idx("a")}})
    assert r["advice"] and "idx_a" in r["advice"][0]["rationale"]


@pytest.mark.parametrize(
    "cond,eq,rng",
    [
        ("(`t`.`a` = 5 and `t`.`b` > 3)", ["a"], ["b"]),
        ("t.a = 5 and t.b between 1 and 9 and t.c in (1,2)", ["a", "c"], ["b"]),
        ("(t.a = 1 or t.b = 2)", [], []),
        ("lower(t.a) = 'x'", [], []),
        ("t.a is null and t.b <> 4", ["a"], []),
        ("t.a = u.x", ["a"], []),
        ("t.name like 'ab%'", [], ["name"]),
        ("t.name like '%ab'", [], []),
    ],
)
def test_condition_columns(cond, eq, rng):
    assert advisor.condition_columns([cond], "t") == {"eq": eq, "range": rng}


def test_parse_order_by():
    sql = "SELECT * FROM t WHERE a = 1 ORDER BY x DESC, y LIMIT 5"
    assert advisor.parse_order_by(sql) == [(None, "x"), (None, "y")]
    assert advisor.parse_order_by("SELECT * FROM t ORDER BY lower(x)") == []
    assert advisor.parse_order_by("SELECT * FROM t") == []


def test_index_advice_never_emits_runnable_ddl():
    a = advise("mysql84_range_order")["advice"][0]
    assert a["advisory_ddl"].startswith("--")


# --- index_advice tool (fake session) -----------------------------------------------------

DIGEST = "a" * 64
PS_ON = ("@@performance_schema", [{"v": 1}])


def advice_session(sample="SELECT * FROM opsdb.ia_t WHERE a = 5", stats=()):
    plan = load_explain("mysql84_single")["plan"]
    return FakeSession(
        MYSQL84,
        [
            PS_ON,
            ("COLUMN_STATISTICS|mysql.column_stats", []),
            (
                "SUM_NO_INDEX_USED > 0",
                [
                    {
                        "db": "opsdb",
                        "digest": DIGEST,
                        "query": "SELECT * FROM ia_t WHERE a = ?",
                        "exec_count": 7,
                    }
                ],
            ),
            ("QUERY_SAMPLE_TEXT", [{"schema_name": "opsdb", "sample": sample}]),
            ("LEFT\\(DIGEST_TEXT", [{"t": "SELECT * FROM ia_t WHERE a = ?"}]),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "max_digest_length", "Value": "1024"}]),
            ("EXPLAIN FORMAT=JSON", [{"EXPLAIN": json.dumps(plan)}]),
            ("information_schema.STATISTICS", list(stats)),
        ],
    )


def test_index_advice_tool_suggests_column_and_runs_only_gate_statements():
    s = advice_session()
    r = tools.index_advice(s)
    assert r["available"] is True and r["digests_examined"] == 1
    assert r["advice"][0]["suggested_columns"] == ["a"]
    assert r["advice"][0]["exec_count"] == 7
    explains = s.sql_seen(r"^\s*EXPLAIN")
    assert explains and all(q.startswith("EXPLAIN FORMAT=JSON SELECT") for q in explains)
    assert not s.sql_seen("ANALYZE")


def test_index_advice_tool_lists_rejected_sample_as_skipped():
    s = advice_session(sample="DELETE FROM opsdb.ia_t WHERE a = 5")
    r = tools.index_advice(s)
    assert r["advice"] == []
    assert r["skipped"][0]["digest"] == DIGEST
    assert "cannot be explained safely" in r["skipped"][0]["reason"]
    assert not s.sql_seen(r"^\s*EXPLAIN")


def test_index_advice_tool_existing_index_goes_to_already_indexed():
    stats = [
        {
            "TABLE_SCHEMA": "opsdb",
            "TABLE_NAME": "ia_t",
            "INDEX_NAME": "idx_a",
            "NON_UNIQUE": 1,
            "SEQ_IN_INDEX": 1,
            "COLUMN_NAME": "a",
            "SUB_PART": None,
            "NULLABLE": "YES",
            "INDEX_TYPE": "BTREE",
        }
    ]
    r = tools.index_advice(advice_session(stats=stats))
    assert r["advice"] == [] and r["already_indexed"][0]["existing_index"] == "idx_a"


def test_index_advice_limit_is_clamped():
    s = advice_session()
    tools.index_advice(s, limit=1000)
    args = [a for q, a in s.queries if "SUM_NO_INDEX_USED" in q][0]
    assert args[-1] == tools.INDEX_ADVICE_MAX
    s = advice_session()
    tools.index_advice(s, limit=0)
    assert [a for q, a in s.queries if "SUM_NO_INDEX_USED" in q][0][-1] == 1


def test_index_advice_without_performance_schema():
    s = FakeSession(MYSQL84, [("@@performance_schema", [{"v": 0}])])
    assert tools.index_advice(s)["available"] is False


def test_condition_columns_string_literal_in_parens():
    cond = "(`opsdb`.`t`.`colx` = 'v7')"
    assert advisor.condition_columns([cond], "t") == {"eq": ["colx"], "range": []}
    cond = "((`s`.`t`.`a` = 'x)y') and (`s`.`t`.`b` > 'q('))"
    assert advisor.condition_columns([cond], "t") == {"eq": ["a"], "range": ["b"]}
