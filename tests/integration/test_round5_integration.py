from __future__ import annotations

import threading

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

from .conftest import root_connect

pytestmark = pytest.mark.integration


def test_deadlock_analysis_sees_a_real_deadlock(root, monitor_settings):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.dl_it")
        c.execute("CREATE TABLE opsdb.dl_it (id INT PRIMARY KEY, v INT) ENGINE=InnoDB")
        c.execute("INSERT INTO opsdb.dl_it VALUES (1, 0), (2, 0)")
    a = root_connect(autocommit=False)
    b = root_connect(autocommit=False)
    errors: list[Exception] = []
    try:
        ca, cb = a.cursor(), b.cursor()
        ca.execute("UPDATE opsdb.dl_it SET v = 1 WHERE id = 1")
        cb.execute("UPDATE opsdb.dl_it SET v = 1 WHERE id = 2")

        def second() -> None:
            try:
                ca.execute("UPDATE opsdb.dl_it SET v = 2 WHERE id = 2")
            except pymysql.err.MySQLError as exc:
                errors.append(exc)

        t = threading.Thread(target=second)
        t.start()
        # give the first session time to start waiting on row 2
        t.join(timeout=1.5)
        try:
            cb.execute("UPDATE opsdb.dl_it SET v = 2 WHERE id = 1")
        except pymysql.err.MySQLError as exc:
            errors.append(exc)
        b.rollback()
        t.join(timeout=15)
        a.rollback()
    finally:
        a.close()
        b.close()
    assert any(e.args and e.args[0] == 1213 for e in errors), errors
    try:
        with open_session(monitor_settings) as s:
            res = tools.deadlock_analysis(s)
            health = tools.health_check(s)
    finally:
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.dl_it")
    assert res["available"] is True, res
    latest = res["latest"]
    assert latest["found"] is True and "parse_error" not in latest, latest
    assert "opsdb.dl_it" in latest["tables"]
    assert len(latest["transactions"]) == 2
    assert latest["victim"]["trx_id"]
    assert res["deadlock_count"] is None or res["deadlock_count"] >= 1
    assert res["age_seconds"] is not None and res["age_seconds"] < 3600
    recent = [f for f in health["findings"] if f["id"] == "recent_deadlock"]
    assert recent and "opsdb.dl_it" in recent[0]["detail"], health["findings"]


def test_index_advice_suggests_unindexed_filter_column(root, monitor_settings):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.ia_seed")
        c.execute(
            "CREATE TABLE opsdb.ia_seed (id INT PRIMARY KEY AUTO_INCREMENT, "
            "colx VARCHAR(20), pad VARCHAR(50)) ENGINE=InnoDB"
        )
        c.executemany(
            "INSERT INTO opsdb.ia_seed (colx, pad) VALUES (%s, 'x')",
            [(f"v{i % 50}",) for i in range(600)],
        )
    try:
        with root.cursor() as c:  # throwaway container: start the digest ranking clean
            c.execute("TRUNCATE TABLE performance_schema.events_statements_summary_by_digest")
        for _ in range(5):
            with root.cursor() as c:
                c.execute("SELECT * FROM opsdb.ia_seed WHERE colx = 'v7'")
                c.fetchall()
        with open_session(monitor_settings) as s:
            res = tools.index_advice(s, limit=25)
    finally:
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.ia_seed")
    assert res["available"] is True, res
    hits = [a for a in res["advice"] if a["table"] == "ia_seed"]
    assert hits, res["skipped"]
    assert hits[0]["suggested_columns"] == ["colx"]
    assert hits[0]["access_type"] == "ALL"
    assert "verify with EXPLAIN" in hits[0]["caveat"]


def test_schema_review_storage_sections(monitor_settings):
    with open_session(monitor_settings) as s:
        res = tools.schema_review(s, schema="opsdb")
    frag = res["tablespace_fragmentation"]
    assert frag["available"] is True and frag["items"] == [], frag  # scratch tables are tiny
    assert frag["thresholds"]["min_free_bytes"] == 1024**3
    stale = res["stale_statistics"]
    assert stale["available"] is True, stale
    assert stale["thresholds"]["age_days"] == 30
    assert stale["items"] == [], stale  # statistics were just written
