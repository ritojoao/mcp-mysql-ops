"""Regression tests: InnoDB status redaction, deadlock parsing, lock waits, transaction health."""

from __future__ import annotations

import json

import pytest

from mcp_mysql_ops.collectors.innodb import (
    innodb_metrics,
    innodb_status,
    lock_waits,
    parse_deadlock,
    redact_innodb_status,
    temp_tablespace,
    transaction_health,
)
from mcp_mysql_ops.rules.innodb import _lock_findings

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession


def _title(name: str) -> str:
    dashes = "-" * len(name)
    return f"{dashes}\n{name}\n{dashes}\n"


# layouts as printed by live mysql:8.4 and mariadb:11.4; the statement imitates status headers
EVIL = (
    "update t set v='multi\n------------\nTRANSACTIONS\n------------\nleak-secret-1\n"
    "--------\nFILE I/O\n--------\n*** leak-secret-2\nRECORD LOCKS leak-secret-3'"
)
STATUS = (
    "\n=====\n2026-12-24 00:00:00 INNODB MONITOR OUTPUT\n=====\n"
    + _title("LATEST FOREIGN KEY ERROR")
    + "2026-12-24 00:23:22 0xf3c4a415d040 Transaction:\n"
    "TRANSACTION 24, ACTIVE 0 sec inserting\n"
    "MariaDB thread id 6, OS thread handle 268025892032576, query id 10 1.2.3.4 root Update\n"
    "insert into shop.ch values (1,'leak-secret-4')\n"
    "Foreign key constraint fails for table `shop`.`ch`:\n,\n"
    "  CONSTRAINT `ch_ibfk_1` FOREIGN KEY (`t`) REFERENCES `t` (`id`) in parent table, "
    "in index t tuple:\n"
    "DATA TUPLE: 2 fields;\n 0: len 4; hex 6c65616b; asc leak-secret-5;;\n\n"
    "But in parent table `shop`.`t`, in index PRIMARY,\n"
    "the closest match we can find is record:\n"
    "PHYSICAL RECORD: n_fields 1; compact format; info bits 0\n"
    " 0: len 8; hex 696e66; asc leak-secret-6;;\n\n"
    + _title("TRANSACTIONS")
    + "Trx id counter 1829\n"
    "History list length 7\n"
    "---TRANSACTION 1828, ACTIVE 1 sec starting index read\n"
    "MySQL thread id 10, OS thread handle 2467, query id 31 1.2.3.4 root updating\n"
    f"{EVIL}\n"
    "------- TRX HAS BEEN WAITING 1 SEC FOR THIS LOCK TO BE GRANTED:\n"
    "RECORD LOCKS space id 2 page no 4 n bits 72 index PRIMARY of table `shop`.`t` "
    "trx id 1828 lock_mode X locks rec but not gap waiting\n"
    "Record lock, heap no 2 PHYSICAL RECORD: n_fields 4; compact format; info bits 0\n"
    " 0: len 4; hex 6c65616b; asc leak-secret-7;;\n\n"
    + _title("FILE I/O")
    + "Pending flushes (fsync): 0\n"
)


def _status_session(redact: bool = True) -> FakeSession:
    s = FakeSession(MYSQL84, [("INNODB STATUS", [{"Status": STATUS}])])
    s.redact_sql = redact
    return s


def test_innodb_status_redacts_statements_and_record_dumps():
    out = innodb_status(_status_session())
    assert "leak" not in json.dumps(out)
    assert out["sections_available"] == ["LATEST FOREIGN KEY ERROR", "TRANSACTIONS", "FILE I/O"]
    assert out["history_list_length"] == 7
    trx = out["sections"]["TRANSACTIONS"]
    assert "lock_mode X locks rec but not gap waiting" in trx
    assert "Record lock, heap no 2" in trx and "query id 31" in trx
    fk = out["sections"]["LATEST FOREIGN KEY ERROR"]
    assert "CONSTRAINT `ch_ibfk_1`" in fk and "But in parent table `shop`.`t`" in fk
    assert out["sections"]["FILE I/O"] == "Pending flushes (fsync): 0"
    filtered = innodb_status(_status_session(), ["transactions"])
    assert "leak" not in json.dumps(filtered)


def test_innodb_status_keeps_text_when_redaction_is_off():
    assert "leak-secret-4" in json.dumps(innodb_status(_status_session(redact=False)))


def test_innodb_status_reports_unmatched_section_names():
    out = innodb_status(_status_session(), ["TRANSACTIONS", "deadlock", "latest detected deadlock"])
    assert list(out["sections"]) == ["TRANSACTIONS"]
    assert out["unknown_sections"] == ["DEADLOCK"] and out["note"]
    assert out["sections_not_present"] == ["LATEST DETECTED DEADLOCK"]
    assert "unknown_sections" not in innodb_status(_status_session(), ["TRANSACTIONS"])


def _rec(trx: int, mode: str, tail: str = "") -> str:
    return (
        f"RECORD LOCKS space id 2 page no 4 n bits 72 index PRIMARY of table `a`.`t` "
        f"trx id {trx} {mode}{tail}\nRecord lock, heap no 2\n"
    )


def _thread(n: int) -> str:
    return f"MySQL thread id {n}, OS thread handle 1, query id {n} localhost root\nINSERT x\n"


def test_deadlock_parses_shared_record_locks_and_auto_inc():
    text = "2026-12-24 00:00:00 1\n"
    for n, trx in ((1, 101), (2, 102)):
        text += (
            f"*** ({n}) TRANSACTION:\nTRANSACTION {trx}, ACTIVE 1 sec inserting\n{_thread(n)}"
            f"*** ({n}) HOLDS THE LOCK(S):\n{_rec(trx, 'lock mode S', ' locks gap before rec')}"
            f"*** ({n}) WAITING FOR THIS LOCK TO BE GRANTED:\n"
        )
        text += (
            _rec(trx, "lock mode S", " waiting")
            if n == 1
            else f"TABLE LOCK table `a`.`u` trx id {trx} lock mode AUTO-INC waiting\n"
        )
    out = parse_deadlock(text + "*** WE ROLL BACK TRANSACTION (2)\n")
    one, two = out["transactions"]
    assert [h["lock_mode"] for h in one["holds"]] == ["S gap"]
    assert one["waits_for"]["lock_mode"] == "S next-key"
    assert two["waits_for"]["lock_mode"] == "AUTO-INC table"
    assert out["tables"] == ["a.t", "a.u"]


def test_deadlock_unknown_lock_line_does_not_feed_the_previous_lock():
    text = ""
    for n, trx in ((1, 101), (2, 102)):
        text += (
            f"*** ({n}) TRANSACTION:\nTRANSACTION {trx}, ACTIVE 1 sec\n{_thread(n)}"
            f"*** ({n}) HOLDS THE LOCK(S):\n{_rec(trx, 'lock_mode X')}"
            "RECORD LOCKS of an unknown layout\nRecord lock, heap no 9\n"
        )
    out = parse_deadlock(text + "*** WE ROLL BACK TRANSACTION (2)\n")
    assert out["transactions"][0]["holds"][0]["heap_no"] == 2


def _mdl_answer(sql, args):
    rows = [{"lock_status": "GRANTED", "time_seconds": 9}] * 25
    pending = [{"lock_status": "PENDING", "time_seconds": 5}]
    if "AND ml.LOCK_STATUS <> 'PENDING'" in sql:  # holders only
        return rows[: args[0]]
    first = "LOCK_STATUS <> 'PENDING'" in sql
    return (pending + rows if first else rows + pending)[: args[0]]


def test_pending_metadata_lock_survives_the_limit_and_truncation_is_flagged():
    s = FakeSession(
        MYSQL84,
        [
            ("data_lock_waits", []),
            ("@@performance_schema", [{"v": 1}]),
            ("metadata_locks", _mdl_answer),
        ],
    )
    out = lock_waits(s, 20)
    assert out["truncated"] is True
    assert "metadata_lock_waits" in [f["id"] for f in _lock_findings(out, [])]
    assert lock_waits(s, 100)["truncated"] is False


def test_metadata_lock_holder_survives_a_pile_up_of_pending_requests():
    holder = {"lock_status": "GRANTED", "pid": 14, "time_seconds": 90}
    pending = [{"lock_status": "PENDING", "pid": 100 + n, "time_seconds": 5} for n in range(26)]

    def answer(sql, args):
        if "AND ml.LOCK_STATUS <> 'PENDING'" in sql:
            return [holder]
        return [*pending, holder][: args[0]]

    s = FakeSession(
        MYSQL84,
        [("data_lock_waits", []), ("@@performance_schema", [{"v": 1}]), ("metadata_locks", answer)],
    )
    out = lock_waits(s, 20)
    rows = out["metadata_lock_waits"]
    assert len(rows) == 20 and out["truncated"] is True
    assert [r["pid"] for r in rows if r["lock_status"] == "GRANTED"] == [14]


def test_innodb_status_keeps_the_mariadb_waiting_header_after_a_statement():
    status = (
        _title("LATEST DETECTED DEADLOCK")
        + "*** (1) TRANSACTION:\nTRANSACTION 24, ACTIVE 1 sec starting index read\n"
        "MariaDB thread id 6, OS thread handle 2680, query id 10 1.2.3.4 root Updating\n"
        "update t set v='leak-secret-1'\nwhere id = 'leak-secret-2'\n"
        "*** WAITING FOR THIS LOCK TO BE GRANTED:\n"
        "RECORD LOCKS space id 2 page no 4 n bits 72 index PRIMARY of table `shop`.`t` "
        "trx id 24 lock_mode X waiting\n"
    )
    out = redact_innodb_status(status)
    assert "*** WAITING FOR THIS LOCK TO BE GRANTED:\nRECORD LOCKS" in out
    assert "leak" not in out


@pytest.mark.parametrize("info", [MARIADB118, MYSQL57])
def test_information_schema_lock_waits_split_schema_and_table(info):
    row = {
        "waiting_pid": 2,
        "blocking_pid": 1,
        "wait_seconds": 3,
        "waiting_query": None,
        "blocking_query": None,
        "object_name": "`shop`.`orders` /* Partition `p0` */",
    }
    s = FakeSession(
        info,
        [
            ("INNODB_LOCK_WAITS", [row]),
            ("@@performance_schema", [{"v": 0}]),
            ("PROCESSLIST|INNODB_TRX", []),
        ],
    )
    out = lock_waits(s)
    got = out["row_lock_waits"][0]
    assert (got["object_schema"], got["object_name"]) == ("shop", "orders")
    assert out["blocking_tree"]["roots"][0]["tables"] == ["shop.orders"]


def test_row_lock_finding_counts_waiters_not_edges():
    waits = [{"waiting_pid": 51, "blocking_pid": p, "wait_seconds": 1} for p in (48, 49, 50)]
    finding = _lock_findings({"row_lock_waits": waits}, [])[0]
    assert finding["title"].startswith("1 session(s) waiting")


def test_performance_schema_off_does_not_suggest_instrument_updates():
    s = FakeSession(MYSQL84, [("SHOW GLOBAL", [])])
    out = transaction_health(s, {}, None, "OFF")
    assert out["instrumentation"]["reason"] == "performance_schema is OFF"
    assert "restart" in out["instrumentation"]["setting_needed"]
    assert "UPDATE" not in out["instrumentation"]["setting_needed"]
    # innodb_metrics hands the server variable over
    variables = {"performance_schema": "OFF", "innodb_max_dirty_pages_pct": "90"}
    s = FakeSession(MYSQL84, [("INNODB STATUS", []), ("INNODB_METRICS", [])])
    got = innodb_metrics(s, {}, variables)["transactions"]["instrumentation"]
    assert got["reason"] == "performance_schema is OFF"


def test_disconnected_prepared_xa_comes_from_engine_status():
    s = FakeSession(
        MYSQL84,
        [
            ("summary_global", [{"total": 5, "read_write": 3, "read_only": 2}]),
            ("events_transactions_current", []),
        ],
    )
    engine = "---TRANSACTION 1824, ACTIVE (PREPARED) 4000 sec\n"
    prepared = transaction_health(s, {}, engine)["xa_prepared"]
    assert (prepared["count"], prepared["oldest_seconds"]) == (1, 4000)
    assert prepared["source"] == "SHOW ENGINE INNODB STATUS"


def test_mariadb_temp_tablespace_reason_and_path():
    path = "ibtmp1:12M:autoextend"
    out = temp_tablespace(FakeSession(MARIADB118), {"innodb_temp_data_file_path": path})
    assert out["available"] is False and out["file_path"] == path
    assert "no InnoDB temporary" not in out["reason"]
