from mcp_mysql_ops.db import Settings, to_jsonable
from mcp_mysql_ops.tools import (
    fmt_bytes,
    normalize_replica_row,
    parse_innodb_log_section,
    parse_innodb_status,
    summarize_status,
)

INNODB_SAMPLE = """
=====================================
2026-11-12 10:00:00 0x7f INNODB MONITOR OUTPUT
=====================================
Per second averages calculated from the last 5 seconds
-----------------
BACKGROUND THREAD
-----------------
srv_master_thread loops: 10 srv_active, 0 srv_shutdown, 100 srv_idle
------------------------
LATEST DETECTED DEADLOCK
------------------------
2026-11-12 09:59:00 0x7f
*** (1) TRANSACTION:
TRANSACTION 1234, ACTIVE 3 sec starting index read
------------
TRANSACTIONS
------------
Trx id counter 5000
Purge done for trx's n:o < 4990 undo n:o < 0 state: running but idle
History list length 42
LIST OF TRANSACTIONS FOR EACH SESSION:
---TRANSACTION 421, not started
0 lock struct(s), heap size 1128, 0 row lock(s)
----------------------
BUFFER POOL AND MEMORY
----------------------
Total large memory allocated 137363456
Buffer pool hit rate 1000 / 1000
----------------------------
END OF INNODB MONITOR OUTPUT
============================
"""


def test_parse_innodb_status_sections():
    sections = parse_innodb_status(INNODB_SAMPLE)
    assert list(sections) == [
        "BACKGROUND THREAD",
        "LATEST DETECTED DEADLOCK",
        "TRANSACTIONS",
        "BUFFER POOL AND MEMORY",
    ]
    assert "History list length 42" in sections["TRANSACTIONS"]
    # ---TRANSACTION lines stay in the body, not treated as headers
    assert "---TRANSACTION 421" in sections["TRANSACTIONS"]
    assert "END OF INNODB MONITOR OUTPUT" not in sections["BUFFER POOL AND MEMORY"]
    assert sections["BUFFER POOL AND MEMORY"].endswith("Buffer pool hit rate 1000 / 1000")


def test_parse_innodb_status_empty():
    assert parse_innodb_status("") == {}


def test_normalize_replica_row_legacy_names():
    row = {
        "Slave_IO_Running": "Yes",
        "Slave_SQL_Running": "Yes",
        "Seconds_Behind_Master": 3,
        "Master_Host": "db1",
        "Last_SQL_Error": "",
    }
    out = normalize_replica_row(row)
    s = out["summary"]
    assert s["Source_Host"] == "db1"
    assert s["health"] == "running"
    assert s["lag_seconds"] == 3
    assert "Replica_IO_Running" in out["raw"]


def test_normalize_replica_row_broken():
    out = normalize_replica_row(
        {"Replica_IO_Running": "No", "Replica_SQL_Running": "Yes", "Seconds_Behind_Source": None}
    )
    assert out["summary"]["health"] == "broken"
    assert out["summary"]["lag_seconds"] is None


def test_normalize_replica_row_connecting_with_sql_stopped_is_broken():
    for io_key, sql_key, lag_key in (
        ("Replica_IO_Running", "Replica_SQL_Running", "Seconds_Behind_Source"),
        ("Slave_IO_Running", "Slave_SQL_Running", "Seconds_Behind_Master"),
    ):
        out = normalize_replica_row({io_key: "Connecting", sql_key: "No", lag_key: None})
        assert out["summary"]["health"] == "broken"
        assert out["summary"]["Replica_SQL_Running"] == "No"


def test_normalize_replica_row_connecting_with_sql_running():
    for io_key, sql_key in (
        ("Replica_IO_Running", "Replica_SQL_Running"),
        ("Slave_IO_Running", "Slave_SQL_Running"),
    ):
        out = normalize_replica_row({io_key: "Connecting", sql_key: "Yes"})
        assert out["summary"]["health"] == "connecting"


def test_summarize_status_findings():
    status = {
        "Uptime": "1000",
        "Questions": "50000",
        "Threads_connected": "90",
        "Max_used_connections": "95",
        "Innodb_buffer_pool_reads": "5000",
        "Innodb_buffer_pool_read_requests": "100000",
        "Created_tmp_tables": "1000",
        "Created_tmp_disk_tables": "600",
        "Select_full_join": "7",
    }
    out = summarize_status(status, {"max_connections": "100"})
    assert out["throughput"]["qps_avg"] == 50.0
    assert out["innodb"]["buffer_pool_hit_ratio_pct"] == 95.0
    assert out["connections"]["peak_utilization_pct"] == 95.0
    text = " ".join(out["findings"])
    assert "max_connections" in text
    assert "hit ratio" in text
    assert "temp tables" in text
    assert "Select_full_join" in text


def test_summarize_status_healthy():
    out = summarize_status(
        {"Uptime": "10", "Innodb_buffer_pool_read_requests": "0"}, {"max_connections": "151"}
    )
    assert out["findings"] == []
    assert out["innodb"]["buffer_pool_hit_ratio_pct"] is None


def test_fmt_bytes():
    assert fmt_bytes(None) is None
    assert fmt_bytes(512) == "512 B"
    assert fmt_bytes(16384) == "16.0 KiB"
    assert fmt_bytes(3 * 1024**3) == "3.0 GiB"


def test_to_jsonable():
    import datetime as dt
    import decimal

    assert to_jsonable(decimal.Decimal("10")) == 10
    assert to_jsonable(decimal.Decimal("1.5")) == 1.5
    assert to_jsonable(dt.datetime(2026, 1, 2, 3, 4, 5)) == "2026-01-02T03:04:05"
    assert to_jsonable(dt.timedelta(seconds=90)) == 90.0
    assert to_jsonable(b"abc") == "abc"


def test_settings_from_env():
    s = Settings.from_env({"MYSQL_HOST": "db", "MYSQL_PORT": "3307", "MYSQL_USER": "mon"})
    assert (s.host, s.port, s.user, s.password, s.database) == ("db", 3307, "mon", "", None)


LOG_57 = """
---
LOG
---
Log sequence number 2637322
Log flushed up to   2637300
Pages flushed up to 2637200
Last checkpoint at  2637100
0 pending log flushes, 0 pending chkp writes
10 log i/o's done, 0.00 log i/o's/second
----------------------
BUFFER POOL AND MEMORY
----------------------
Total large memory allocated 137363456
"""

LOG_84 = """
=====================================
2026-11-12 10:00:00 0x7f INNODB MONITOR OUTPUT
=====================================
-----------
LOG
---
Log sequence number          19538937
Log buffer assigned up to    19538937
Log buffer completed up to   19538937
Log written up to            19538937
Log flushed up to            19538937
Added dirty pages up to      19538937
Pages flushed up to          19000000
Last checkpoint at           18000000
Log minimum file id is       9
Log maximum file id is       9
1532 log i/o's done, 0.00 log i/o's/second
--------------
ROW OPERATIONS
--------------
0 queries inside InnoDB, 0 queries in queue
"""

LOG_MARIADB11 = """
---
LOG
---
Log sequence number 57155
Log flushed up to   57155
Pages flushed up to 57155
Last checkpoint at  57100
0 pending log flushes, 0 pending chkp writes
12 log i/o's done, 0.00 log i/o's/second
----------------------
BUFFER POOL AND MEMORY
----------------------
Total large memory allocated 167772160
"""


def test_parse_log_section_57():
    out = parse_innodb_log_section(LOG_57)
    assert out["lsn"] == 2637322
    assert out["flushed_up_to"] == 2637300
    assert out["pages_flushed_up_to"] == 2637200
    assert out["last_checkpoint_lsn"] == 2637100
    assert out["checkpoint_age_bytes"] == 222
    assert out["pending_log_flushes"] == 0 and out["pending_checkpoint_writes"] == 0
    assert "written_up_to" not in out


def test_parse_log_section_84_from_full_output():
    out = parse_innodb_log_section(LOG_84)
    assert out["lsn"] == 19538937
    assert out["written_up_to"] == 19538937
    assert out["buffer_assigned_up_to"] == 19538937
    assert out["added_dirty_pages_up_to"] == 19538937
    assert out["last_checkpoint_lsn"] == 18000000
    assert out["checkpoint_age_bytes"] == 1538937


def test_parse_log_section_mariadb11():
    out = parse_innodb_log_section(LOG_MARIADB11)
    assert out["lsn"] == 57155 and out["last_checkpoint_lsn"] == 57100
    assert out["checkpoint_age_bytes"] == 55


def test_parse_log_section_missing_or_inconsistent():
    assert parse_innodb_log_section("nothing here") == {}
    assert parse_innodb_log_section("Log sequence number 10") == {
        "lsn": 10
    }  # no checkpoint, no age
    behind = parse_innodb_log_section("Log sequence number 10\nLast checkpoint at  12")
    assert behind["checkpoint_age_bytes"] == 0
