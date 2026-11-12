"""Round 8 integration: read-only guard on a live session, workload_sample, ddl_progress.

Not run in the round 8 session: less than 5 GiB was free on C: (Docker disk budget).
"""

from __future__ import annotations

import threading
import time

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import ReadOnlyViolation, open_session

from .conftest import root_connect

pytestmark = pytest.mark.integration


def test_session_guard_blocks_writes_and_sets_lock_wait_timeout(monitor_settings):
    with open_session(monitor_settings) as s:
        with pytest.raises(ReadOnlyViolation):
            s.all("KILL 1")
        with pytest.raises(ReadOnlyViolation):
            s.scalar("SELECT 1; SELECT 2")
        assert int(s.scalar("SELECT @@session.lock_wait_timeout")) == 5
        assert s.scalar("SELECT 1") == 1


def test_workload_sample_sees_a_running_workload(root, monitor_settings):
    stop = threading.Event()

    def load() -> None:
        conn = root_connect()
        try:
            with conn.cursor() as c:
                while not stop.is_set():
                    c.execute("SELECT COUNT(*) FROM opsdb.orders WHERE amount > 5")
                    c.fetchall()
        finally:
            conn.close()

    t = threading.Thread(target=load)
    t.start()
    try:
        with open_session(monitor_settings) as s:
            res = tools.workload_sample(s, interval_seconds=2, limit=50, schema=None)
            modern = not s.info.is_mariadb and s.info.at_least(8, 0, 0)
    finally:
        stop.set()
        t.join(10)
    if not res.get("available"):
        pytest.skip(res.get("reason", "performance_schema off"))
    assert res["digests"], res
    top = next((d for d in res["digests"] if "orders" in (d["query"] or "")), None)
    assert top is not None and top["calls"] > 0 and top["calls_per_s"] > 0
    assert top["avg_latency_ms"] >= 0
    if modern:
        assert "p95_ms" in top and "p99_ms" in top
    else:
        assert "p95_ms" not in top and "quantiles_note" in res


def test_ddl_progress_sees_alter_and_the_queue_behind_it(root, monitor_settings):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.ddl_probe")
        c.execute("CREATE TABLE opsdb.ddl_probe (id INT PRIMARY KEY, v INT) ENGINE=InnoDB")
        c.execute("INSERT INTO opsdb.ddl_probe VALUES (1, 1)")
    holder = root_connect(autocommit=False)
    threads: list[threading.Thread] = []

    def run(sql: str) -> None:
        conn = root_connect()
        try:
            with conn.cursor() as c:
                c.execute(sql)
                c.fetchall()
        except pymysql.err.MySQLError:
            pass
        finally:
            conn.close()

    try:
        hc = holder.cursor()
        hc.execute("SELECT * FROM opsdb.ddl_probe")  # shared metadata lock held until commit
        hc.fetchall()
        threads.append(
            threading.Thread(target=run, args=("ALTER TABLE opsdb.ddl_probe ADD COLUMN w INT",))
        )
        threads[0].start()
        time.sleep(1.5)
        threads.append(threading.Thread(target=run, args=("SELECT * FROM opsdb.ddl_probe",)))
        threads[1].start()
        time.sleep(1.5)
        with open_session(monitor_settings) as s:
            res = tools.ddl_progress(s)
        ours = [d for d in res["ddl"] if d["table"] == "ddl_probe"]
        assert ours, res
        with open_session(monitor_settings) as s:
            # MySQL 5.7 ships the metadata-lock instrument disabled, so the queue is invisible
            queue_visible = s.info.is_mariadb or s.info.at_least(8, 0)
        if queue_visible:
            assert ours[0]["blocked_sessions"] >= 1, ours[0]
        assert ours[0]["elapsed_seconds"] >= 1
    finally:
        holder.commit()
        holder.close()
        for t in threads:
            t.join(30)
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.ddl_probe")
