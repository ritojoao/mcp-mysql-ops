"""Round 6 integration: blocking tree, session_detail, replication, table_detail, partitions."""

from __future__ import annotations

import threading
import time

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

from .conftest import root_connect

pytestmark = pytest.mark.integration


def test_blocking_tree_flags_idle_in_transaction_root_and_session_detail(root, monitor_settings):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.bt_it")
        c.execute("CREATE TABLE opsdb.bt_it (id INT PRIMARY KEY, v INT) ENGINE=InnoDB")
        c.execute("INSERT INTO opsdb.bt_it VALUES (1, 0)")
    holder = root_connect(autocommit=False)
    waiter = root_connect(autocommit=False)
    errors: list[Exception] = []
    try:
        hc = holder.cursor()
        hc.execute("SELECT CONNECTION_ID() AS id")
        holder_pid = hc.fetchone()["id"]
        hc.execute("SELECT * FROM opsdb.bt_it WHERE id = 1 FOR UPDATE")  # then it goes idle

        def blocked() -> None:
            try:
                waiter.cursor().execute("UPDATE opsdb.bt_it SET v = 1 WHERE id = 1")
            except pymysql.err.MySQLError as exc:
                errors.append(exc)

        t = threading.Thread(target=blocked)
        t.start()
        time.sleep(2.5)  # let the sleeping holder accumulate idle time and the waiter queue up
        with open_session(monitor_settings) as s:
            res = tools.lock_waits(s)
            detail = tools.session_detail(s, holder_pid)
            missing = tools.session_detail(s, 2_000_000_000)
            health = tools.health_check(s)
        roots = res["blocking_tree"]["roots"]
        assert [r["pid"] for r in roots] == [holder_pid], res["blocking_tree"]
        assert roots[0]["idle_in_trx"] is True, roots[0]
        assert roots[0]["waiter_count"] == 1 and "suggested_action" in roots[0]
        ids = {f["id"] for f in health["findings"]}
        assert "idle_transaction_blocking" in ids, ids
        assert detail["found"] is True and detail["processlist"]["command"] == "Sleep"
        assert detail["transaction"]["open"] is True
        assert "locks_held" in detail and "metadata_locks" in detail
        assert missing == {"found": False, "pid": 2_000_000_000}
    finally:
        holder.rollback()  # releases the lock so the waiter finishes
        holder.close()
        t.join(timeout=10)
        waiter.rollback()
        waiter.close()
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.bt_it")
    assert not errors, errors


def test_config_review_role_on_source_and_standalone_no_false_positives(monitor_settings):
    with open_session(monitor_settings) as s:
        res = tools.config_review(s)
    assert set(res["role"]) == {"replica", "source", "standalone"}
    assert res["role"]["replica"] is False
    assert "skipped_checks" in res
    replication = [f for f in res["findings"] if f["area"] == "replication"]
    if res["role"]["standalone"]:
        assert replication == [], replication
    assert not any(f["id"] == "replica_not_read_only" for f in replication)


def test_config_review_detects_replica_role(replica_settings):
    if replica_settings is None:
        pytest.skip("MYSQL_TEST_REPLICA_PORT not set")
    with open_session(replica_settings) as s:
        res = tools.config_review(s)
    assert res["role"]["replica"] is True, res["role"]
    assert "replica_not_read_only" in {f["id"] for f in res["findings"]}  # the test replica is rw


def test_table_detail_on_fixture_table(monitor_settings):
    with open_session(monitor_settings) as s:
        d = tools.table_detail(s, "opsdb", "orders")
        missing = tools.table_detail(s, "opsdb", "nope`; DROP TABLE orders; --")
    assert d["found"] is True and d["engine"] == "InnoDB"
    names = {i["name"] for i in d["indexes"]["indexes"]}
    assert {"PRIMARY", "idx_customer", "idx_never_used"} <= names
    ai = next(c for c in d["columns"] if c["name"] == "id")
    assert ai["auto_increment_usage_pct"] is not None
    for i in d["indexes"]["indexes"]:
        if i["name"] == "PRIMARY":
            assert i.get("unused_candidate", False) is False
    assert d["partitions"] == {"partitioned": False}
    assert d["foreign_keys"]["outgoing"] == [] and d["triggers"]["count"] == 0
    assert missing["found"] is False


def test_schema_review_partition_finding(root, monitor_settings):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.part_it")
        c.execute(
            """CREATE TABLE opsdb.part_it (id INT NOT NULL, d DATE NOT NULL) ENGINE=InnoDB
               PARTITION BY RANGE COLUMNS (d) (
                   PARTITION p0 VALUES LESS THAN ('2020-01-01'),
                   PARTITION p1 VALUES LESS THAN ('2021-01-01'))"""
        )
    try:
        with open_session(monitor_settings) as s:
            part = tools.schema_review(s, schema="opsdb")["partitions"]
            detail = tools.table_detail(s, "opsdb", "part_it")
    finally:
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.part_it")
    assert part["available"] is True, part
    hit = [i for i in part["items"] if i["table_name"] == "part_it"]
    assert [i["issue"] for i in hit] == ["range_without_maxvalue"], part
    assert "2021-01-01" in hit[0]["last_bound"]
    assert detail["partitions"]["partitioned"] is True and detail["partitions"]["partitions"] == 2
    names = [p["name"] for p in detail["partitions"]["partition_list"]]
    assert names == ["p0", "p1"]
    gap = detail["partitions"]["next_range_boundary_gap"]
    assert gap["exhausted"] is True and gap["boundary_kind"] == "date", gap
    assert any(i["issue"] == "range_window_exhausted" for i in detail["partitions"]["findings"])


def test_table_detail_reads_index_usage_and_lock_waits(monitor_settings):
    """READS is a reserved word on MySQL 8.4; an unquoted alias made both sections unreadable."""
    with open_session(monitor_settings) as s:
        d = tools.table_detail(s, "opsdb", "orders")
    assert not d["indexes"].get("notes"), d["indexes"].get("notes")
    assert d["lock_waits"].get("available") is True, d["lock_waits"]
    assert "reads" in d["lock_waits"], d["lock_waits"]
