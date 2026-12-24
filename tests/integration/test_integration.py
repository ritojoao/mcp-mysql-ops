from __future__ import annotations

import json
import threading
import time

import pymysql
import pytest
from fastmcp import Client

from mcp_mysql_ops import server, tools
from mcp_mysql_ops.db import ReadOnlyViolation, Settings, open_session

from .conftest import HOST, PORT, root_connect

pytestmark = pytest.mark.integration


def wait_for(predicate, timeout: float = 15, step: float = 0.3):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() > deadline:
            return value
        time.sleep(step)


def test_server_info(monitor_settings):
    with open_session(monitor_settings) as s:
        info = tools.server_info(s)
    assert info["flavor"] in ("mysql", "mariadb")
    assert info["uptime_seconds"] > 0
    assert info["user_data"]["tables"] >= 1


def test_session_is_read_only(root_settings):
    # root has UPDATE privilege, so failure proves the session itself is read-only
    with open_session(root_settings) as s:
        # Round 8 added a client-side guard that refuses the statement before it is sent.
        with pytest.raises(ReadOnlyViolation):
            s.all("UPDATE opsdb.orders SET amount = 0 WHERE id = 1")
        # The original server-side proof is kept: bypassing the guard must still fail on the server.
        with pytest.raises(pymysql.err.MySQLError):
            with s.conn.cursor() as cur:
                cur.execute("UPDATE opsdb.orders SET amount = 0 WHERE id = 1")


def test_status_and_variables(monitor_settings):
    with open_session(monitor_settings) as s:
        st = tools.server_status(s, pattern="Innodb_row_lock%")
        var = tools.variables(s)
        var_pattern = tools.variables(s, pattern="innodb_buffer_pool%")
    assert st["connections"]["max_connections"] > 0
    assert isinstance(st["findings"], list)
    assert "max_connections" in var["variables"]
    assert "innodb_buffer_pool_size" in var_pattern["variables"]


def test_processlist_sees_running_query(monitor_settings):
    conn = root_connect()
    t = threading.Thread(target=lambda: conn.cursor().execute("SELECT SLEEP(4)"))
    t.start()
    try:

        def find():
            with open_session(monitor_settings) as s:
                rows = tools.processlist(s)["sessions"]
            # processlist redacts literals (round 2), so SLEEP(4) is reported as SLEEP(?)
            return [r for r in rows if r["query"] and "SLEEP(" in r["query"]]

        assert wait_for(find, timeout=3)
        with open_session(monitor_settings) as s:
            summary = tools.connection_summary(s)
        assert summary["threads_connected"] >= 2
    finally:
        t.join()
        conn.close()


def test_row_lock_wait_and_long_transaction(monitor_settings):
    holder = root_connect(autocommit=False)
    waiter = root_connect()
    with waiter.cursor() as c:
        c.execute("SET SESSION innodb_lock_wait_timeout = 8")
    with holder.cursor() as c:
        c.execute("BEGIN")
        c.execute("SELECT * FROM opsdb.orders WHERE id = 1 FOR UPDATE")

    def blocked_update():
        try:
            waiter.cursor().execute("UPDATE opsdb.orders SET amount = amount + 1 WHERE id = 1")
        except pymysql.err.MySQLError:
            pass

    t = threading.Thread(target=blocked_update)
    t.start()
    try:

        def find():
            with open_session(monitor_settings) as s:
                waits = tools.lock_waits(s)["row_lock_waits"]
            return waits if isinstance(waits, list) and waits else None

        waits = wait_for(find, timeout=6)
        assert waits, "expected a row lock wait"
        assert waits[0]["blocking_pid"] == holder.thread_id()
        assert waits[0]["waiting_pid"] == waiter.thread_id()

        with open_session(monitor_settings) as s:
            trx = tools.long_transactions(s, min_seconds=0)
        assert any(r["pid"] == holder.thread_id() for r in trx["transactions"])
    finally:
        holder.rollback()
        t.join()
        holder.close()
        waiter.close()


def test_metadata_lock_wait(monitor_settings):
    with open_session(monitor_settings) as s:
        if not tools._perf_schema_on(s):
            pytest.skip("performance_schema OFF")
    holder = root_connect(autocommit=False)
    alter = root_connect()
    with alter.cursor() as c:
        c.execute("SET SESSION lock_wait_timeout = 8")
    with holder.cursor() as c:
        c.execute("BEGIN")
        c.execute("SELECT COUNT(*) FROM opsdb.orders")

    def run_alter():
        try:
            alter.cursor().execute("ALTER TABLE opsdb.orders COMMENT = 'mdl test'")
        except pymysql.err.MySQLError:
            pass

    t = threading.Thread(target=run_alter)
    t.start()
    try:

        def find():
            with open_session(monitor_settings) as s:
                mdl = tools.lock_waits(s)["metadata_lock_waits"]
            if not isinstance(mdl, list):
                return mdl  # unavailable dict: stop waiting
            return [m for m in mdl if m["object_name"] == "orders"] or None

        mdl = wait_for(find, timeout=6)
        if isinstance(mdl, dict):
            pytest.skip(mdl["reason"])
        statuses = {m["lock_status"] for m in mdl}
        assert "PENDING" in statuses and "GRANTED" in statuses
    finally:
        holder.rollback()
        t.join()
        holder.close()
        alter.close()


def test_top_queries(monitor_settings):
    conn = root_connect(database="opsdb")  # digests are keyed by the default schema
    with conn.cursor() as c:
        for _ in range(5):
            c.execute("SELECT customer, SUM(amount) FROM orders GROUP BY customer")
    conn.close()
    with open_session(monitor_settings) as s:
        if not tools._perf_schema_on(s):
            assert tools.top_queries(s)["available"] is False
            return
        out = tools.top_queries(s, order_by="exec_count", limit=50, schema="opsdb")
    assert out["available"]
    assert any("orders" in (q["query"] or "") and q["exec_count"] >= 5 for q in out["queries"])


def test_storage(monitor_settings):
    with open_session(monitor_settings) as s:
        tables = tools.table_sizes(s, schema="opsdb", fresh_stats=True)
        idx = tools.index_sizes(s, schema="opsdb")
        unused = tools.unused_indexes(s, schema="opsdb")
    names = [t["table_name"] for t in tables["tables"]]
    assert "orders" in names
    assert tables["tables"][0]["total_bytes"] > 0
    assert idx["available"], idx
    assert {"PRIMARY", "idx_customer"} <= {i["index_name"] for i in idx["indexes"]}
    if unused.get("available"):
        # ANALYZE/stat sampling may read any index, so only the shape is checked here
        assert isinstance(unused["indexes"], list)
        assert "PRIMARY" not in {i["index_name"] for i in unused["indexes"]}


def test_innodb_status(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.innodb_status(s, sections=["transactions"])
    assert "TRANSACTIONS" in out["sections_available"]
    assert list(out["sections"]) == ["TRANSACTIONS"]
    assert out["history_list_length"] is not None


def test_users_hide_secrets(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.users(s)
    dumped = json.dumps(out, default=str).lower()
    assert "authentication_string" not in dumped
    assert "monitor-test-only" not in dumped
    accounts = {(u["User"], u["Host"]) for u in out["accounts"]}
    assert ("mcp_monitor", "%") in accounts


def test_replication_on_source(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.replication_status(s)
    assert "errors" not in out, out.get("errors")
    assert out["replica"]["is_replica"] is False
    assert out["binlog"]["status"] is not None
    assert "connected_replicas" in out


def test_replication_on_replica(replica_settings):
    if replica_settings is None:
        pytest.skip("MYSQL_TEST_REPLICA_PORT not set")

    def healthy():
        with open_session(replica_settings) as s:
            out = tools.replication_status(s)
        ch = out.get("replica", {}).get("channels") or []
        return out if ch and ch[0]["health"] == "running" else None

    out = wait_for(healthy, timeout=30, step=1)
    assert out, "replica never reached running state"
    ch = out["replica"]["channels"][0]
    assert ch["Replica_IO_Running"] == "Yes"
    assert ch["Replica_SQL_Running"] == "Yes"
    assert ch["lag_seconds"] is not None
    if out["flavor"] == "mariadb":
        assert out["replica"]["statement"] == "SHOW ALL REPLICAS STATUS"
        assert len(out["replica"]["channels"]) >= 1
        assert "Connection_name" in ch and "channel" in ch
    elif tuple(int(x) for x in out["version"].split(".")) < (8, 0, 0):
        assert "appliers" not in out  # MySQL 5.7 has no multi-threaded applier tables to report
    else:
        appliers = out["appliers"]
        assert appliers["available"] is True, appliers
        assert appliers["channels"], appliers
        assert all(not c["has_worker_error"] for c in appliers["channels"]), appliers
        assert appliers["channels"][0]["workers"], appliers


async def test_all_tools_through_mcp(monitor_settings):
    server.set_settings(monitor_settings)
    try:
        async with Client(server.mcp) as client:
            listed = await client.list_tools()
            for t in listed:
                props = t.input_schema.get("properties") or {}
                args = {"schema": "opsdb"} if "schema" in props else {}
                if "digest" in props:
                    args = {"digest": "0" * 64}
                # tools added after round 5 have required arguments; give them valid fixture values
                if "pid" in props:
                    args = {"pid": 1}
                if "table" in props:
                    args = {"schema": "opsdb", "table": "orders"}
                if "interval_seconds" in props:
                    args = {"interval_seconds": 1}
                if "target_a" in props:
                    args = {"target_a": "default", "target_b": "default", "schema": "opsdb"}
                if "code" in props:
                    args = {"code": "config_sync_binlog"}
                if "operation" in props:
                    args = {**args, "operation": "add_index"}
                res = await client.call_tool(t.name, args, raise_on_error=False)
                if t.name == "config_drift":  # one target only: nothing to compare
                    assert res.is_error
                    assert "needs at least two different targets" in res.content[0].text
                    continue
                assert not res.is_error, (t.name, res.content)
                assert res.structured_content is not None or res.content
    finally:
        server.set_settings(None)


def test_health_check_as_monitor(monitor_settings):
    with open_session(monitor_settings) as s:
        rep = tools.health_check(s)
    assert rep["overall"] in ("ok", "warning", "critical")
    assert rep["server"]["flavor"] in ("mysql", "mariadb")
    assert isinstance(rep["findings"], list)
    assert isinstance(rep["skipped_checks"], list)


def test_config_review_runs(monitor_settings):
    with open_session(monitor_settings) as s:
        rep = tools.config_review(s)
    assert rep["checked_rules"]
    assert set(rep["counts_by_severity"]) >= {"critical", "warning", "info"}


def test_schema_review_and_unused_indexes(monitor_settings):
    with open_session(monitor_settings) as s:
        rev = tools.schema_review(s, schema="opsdb")
        unused = tools.unused_indexes(s, schema="opsdb")
    assert any(t["table_name"] == "nopk" for t in rev["tables_without_primary_key"]["items"]), rev
    red = rev["redundant_indexes"]["items"]
    assert any(r["table_name"] == "nopk" and r["reason"] == "duplicate" for r in red), red
    if unused.get("available"):
        names = [i["index_name"] for i in unused["indexes"]]
        assert "uq_email" not in names
        assert "PRIMARY" not in names


def test_explain_digest_names_table(monitor_settings, root):
    with root.cursor() as c:
        c.execute("SELECT COUNT(*) AS n FROM opsdb.orders WHERE customer = 'c7'")
        c.fetchall()
    with open_session(monitor_settings) as s:
        top = tools.top_queries(s, schema="opsdb", limit=50)
        assert top.get("available"), top
        digest = next(
            q["digest"]
            for q in top["queries"]
            if "orders" in (q["query"] or "").lower() and q["query"].upper().startswith("SELECT")
        )
        res = tools.explain_digest(s, digest)
    assert res["available"], res
    assert "orders" in json.dumps(res["plan"])
    assert "c7" not in json.dumps(res["sample_redacted"])


def test_innodb_metrics_as_monitor(monitor_settings):
    with open_session(monitor_settings) as s:
        res = tools.innodb_metrics(s)
    assert "errors" not in res, res.get("errors")
    assert res["buffer_pool"]["pages_total"] > 0
    assert res["redo"]["available"] is True, res["redo"]
    assert res["redo"]["checkpoint_age_bytes"] >= 0
    assert res["redo"]["capacity_bytes"] > 0
    assert res["redo"]["checkpoint_age_pct"] >= 0
    assert res["purge"]["history_list_length"] is not None
    assert set(res["row_locks"]) >= {"waits", "time_ms"}


def test_innodb_metrics_without_process_is_skipped_in_health(root):
    user = "mcp_noproc"
    with root.cursor() as c:
        c.execute(f"DROP USER IF EXISTS '{user}'@'%'")
        c.execute(f"CREATE USER '{user}'@'%' IDENTIFIED BY 'noproc-test-only'")
        c.execute(f"GRANT SELECT ON *.* TO '{user}'@'%'")
    try:
        settings = Settings(host=HOST, port=PORT, user=user, password="noproc-test-only")
        with open_session(settings) as s:
            res = tools.innodb_metrics(s)
            rep = tools.health_check(s)
    finally:
        with root.cursor() as c:
            c.execute(f"DROP USER IF EXISTS '{user}'@'%'")
    assert res["redo"]["available"] is False
    assert any(c["check"] == "innodb.engine_status" for c in rep["skipped_checks"]), rep[
        "skipped_checks"
    ]


def test_io_hotspots_sections_and_limit(monitor_settings):
    with open_session(monitor_settings) as s:
        res = tools.io_hotspots(s, limit=3)
        scoped = tools.io_hotspots(s, schema="opsdb", limit=1000)
    assert res["available"] is True, res
    assert scoped["limit"] == 200
    for section in (
        res["table_io"],
        res["file_io"]["by_event"],
        res["file_io"]["by_instance"],
        res["waits"],
    ):
        assert "available" in section
        if section["available"]:
            assert len(section["rows"]) <= 3
    assert "wait_instruments" in res["diagnostics"] or "setup" in res["diagnostics"]
    assert all(r["table_schema"] == "opsdb" for r in scoped["table_io"].get("rows", []))


def test_error_log_as_monitor(monitor_settings):
    with open_session(monitor_settings) as s:
        res = tools.error_log(s, since_minutes=10080, min_priority="Note", limit=20)
        flavor = s.info.flavor
        has_error_log = s.info.at_least(8, 0, 22)
    if flavor == "mariadb" or not has_error_log:
        assert res["available"] is False
        return
    assert res["available"] is True, res
    assert isinstance(res["entries"], list)
    assert isinstance(res["counts_by_prio"], dict)


def test_memory_usage_as_monitor(monitor_settings):
    with open_session(monitor_settings) as s:
        res = tools.memory_usage(s, limit=5)
    assert res["estimate"] is None or res["estimate"]["total_upper_bound_bytes"] > 0
    if not res["available"]:
        assert res["reason"]
        return
    for name in ("total", "top_events", "by_thread", "by_user"):
        assert "available" in res[name], (name, res[name])
    if res["total"]["available"]:
        assert res["total"]["current_bytes"] >= 0


def test_query_review_finds_full_scan_and_explain_accepts_digest(monitor_settings):
    conn = root_connect(database="opsdb")
    with conn.cursor() as c:
        for _ in range(120):
            c.execute("SELECT * FROM orders WHERE created = '2000-01-01 00:00:00'")
            c.fetchall()
    conn.close()
    with open_session(monitor_settings) as s:
        res = tools.query_review(s, schema="opsdb", limit=50)
        if not res["available"]:
            assert tools.explain_digest(s, "0" * 64)["available"] is False
            return
        hits = [
            f
            for f in res["findings"]
            if f["rule"] == "no_index_used" and "orders" in f["query"].lower()
        ]
        assert hits, res["findings"]
        explained = tools.explain_digest(s, hits[0]["digest"])
    assert explained["available"], explained


def test_status_sample_one_second(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.status_sample(s, interval_seconds=1)
    assert out["interval_seconds"] == 1
    assert 0.9 <= out["elapsed_seconds"] < 5
    assert out["rates_per_second"]["Questions"] is not None
    assert all(v is None or v >= 0 for v in out["rates_per_second"].values())
    assert out["counter_resets"] == []
    assert out["gauges"]["Threads_connected"] >= 1


def test_cluster_status_not_clustered(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.cluster_status(s)
    assert out["type"] == "none", out


def test_access_check_monitor_has_no_excess(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.access_check(s)
    assert out["excess_privileges"] == [], out["excess_privileges"]
    assert "access_excess_privileges" not in {f["id"] for f in out["findings"]}
    assert out["session"]["read_only_transaction"] is True
    assert "errors" not in out, out.get("errors")


def test_access_check_root_is_flagged_high_severity(root_settings):
    with open_session(root_settings) as s:
        out = tools.access_check(s)
    found = {f["id"]: f for f in out["findings"]}
    assert found["access_excess_privileges"]["severity"] == "critical"


def test_replication_status_binlog_files(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.replication_status(s)
    bf = out["binlog_files"]
    assert bf["available"] is True, bf
    assert bf["count"] >= 1 and bf["total_bytes"] > 0
    assert bf["current"]["name"]
