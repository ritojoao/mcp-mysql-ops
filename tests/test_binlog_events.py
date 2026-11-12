"""binlog_events: bounded event window, validated file, redaction, large transactions."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.rules import catalog

from .fakes import MARIADB118, MYSQL84, FakeSession

FILES = [
    {"Log_name": "binlog.000001", "File_size": 1000},
    {"Log_name": "binlog.000002", "File_size": 5000},
]
UUID = "3e11fa47-71ca-11e1-9e33-c80aa9429562"


def _ev(pos, etype, info="", size=100, server_id=1):
    return {
        "Log_name": "binlog.000002",
        "Pos": pos,
        "Event_type": etype,
        "Server_id": server_id,
        "End_log_pos": pos + size,
        "Info": info,
    }


MYSQL_EVENTS = [
    _ev(4, "Format_desc", "Server ver: 8.4.0, Binlog ver: 4"),
    _ev(126, "Previous_gtids", ""),
    _ev(157, "Gtid", f"SET @@SESSION.GTID_NEXT= '{UUID}:7'"),
    _ev(236, "Query", "BEGIN"),
    _ev(300, "Table_map", "table_id: 90 (app.orders)"),
    _ev(360, "Write_rows", "table_id: 90 flags: STMT_END_F"),
    _ev(420, "Xid", "COMMIT /* xid=15 */"),
    _ev(451, "Gtid", f"SET @@SESSION.GTID_NEXT= '{UUID}:8'"),
    _ev(
        530,
        "Query",
        "use `app`; UPDATE users SET email = 'secret@example.com' WHERE id = 4242",
    ),
]

MARIA_EVENTS = [
    _ev(4, "Format_desc", "10.11.2-MariaDB-log, Binlog ver: 4"),
    _ev(256, "Gtid_list", "[]"),
    _ev(300, "Gtid", "BEGIN GTID 0-1-5"),
    _ev(340, "Annotate_rows", "INSERT INTO t VALUES ('pw-123456')"),
    _ev(400, "Table_map", "table_id: 30 (app.t)"),
    _ev(460, "Write_rows_v1", "table_id: 30 flags: STMT_END_F"),
    _ev(520, "Xid", "COMMIT /* xid=9 */"),
]


def _session(info=MYSQL84, events=MYSQL_EVENTS, files=FILES, events_answer=None):
    return FakeSession(
        info,
        [
            (r"^SHOW BINARY LOGS", files),
            (r"^SHOW BINLOG EVENTS", events if events_answer is None else events_answer),
        ],
    )


def test_defaults_use_the_current_file_and_the_fixed_statement():
    s = _session()
    out = tools.binlog_events(s)
    assert out["available"] is True and out["log_file"] == "binlog.000002"
    assert out["log_file_is_current"] is True and out["file_count"] == 2
    stmts = s.sql_seen(r"^SHOW BINLOG EVENTS")
    assert stmts == ["SHOW BINLOG EVENTS IN 'binlog.000002' FROM 4 LIMIT 50"]
    first = out["events"][0]
    assert set(first) == {
        "event_type",
        "position",
        "server_id",
        "end_log_pos",
        "size_bytes",
        "info",
    }
    assert out["count_by_type"]["Gtid"] == 2 and out["transactions_seen"] == 2
    assert "next_position" not in out


def test_limit_and_position_are_clamped():
    s = _session()
    tools.binlog_events(s, position=-5, limit=10_000)
    assert s.sql_seen(r"^SHOW BINLOG EVENTS") == [
        "SHOW BINLOG EVENTS IN 'binlog.000002' FROM 4 LIMIT 200"
    ]
    s = _session()
    tools.binlog_events(s, "binlog.000001", position=1234, limit=0)
    assert s.sql_seen(r"^SHOW BINLOG EVENTS") == [
        "SHOW BINLOG EVENTS IN 'binlog.000001' FROM 1234 LIMIT 1"
    ]


def test_full_window_reports_the_next_position():
    s = _session(events=MYSQL_EVENTS[:3])
    out = tools.binlog_events(s, limit=3)
    assert out["window_truncated"] is True and out["next_position"] == 157 + 100
    assert "position=257" in out["note"]


def test_query_text_is_redacted_unless_turned_off():
    out = tools.binlog_events(_session())
    text = next(e["info"] for e in out["events"] if "UPDATE" in e["info"])
    assert "secret@example.com" not in text and "4242" not in text and "?" in text
    s = _session()
    s.redact_sql = False
    raw = next(e["info"] for e in tools.binlog_events(s)["events"] if "UPDATE" in e["info"])
    assert "secret@example.com" in raw


def test_mariadb_gtid_names_and_annotate_rows_redaction():
    out = tools.binlog_events(_session(MARIADB118, MARIA_EVENTS))
    assert out["count_by_type"]["Gtid"] == 1 and out["count_by_type"]["Annotate_rows"] == 1
    assert "pw-123456" not in str(out["events"])
    assert out["transactions_seen"] == 1 and out["large_transactions"] == []
    assert out["findings"] == []


def test_large_transaction_by_row_events_is_flagged_with_gtid_and_tables():
    events = [
        _ev(4, "Gtid", f"SET @@SESSION.GTID_NEXT= '{UUID}:9'"),
        _ev(100, "Query", "BEGIN"),
        _ev(200, "Table_map", "table_id: 5 (app.big)"),
        *[_ev(300 + i * 50, "Update_rows", "table_id: 5", size=50) for i in range(120)],
        _ev(9000, "Xid", "COMMIT /* xid=1 */"),
    ]
    out = tools.binlog_events(_session(events=events), limit=200)
    assert len(out["large_transactions"]) == 1
    big = out["large_transactions"][0]
    assert big["gtid"] == f"{UUID}:9" and big["row_events"] == 120
    assert big["tables"] == ["app.big"] and big["complete"] is True
    ids = [f["id"] for f in out["findings"]]
    assert ids == ["binlog_large_transaction"] and ids[0] in catalog.CATALOG


def test_big_query_event_and_big_span_are_flagged_and_cut_transactions_are_incomplete():
    events = [
        _ev(4, "Gtid", "BEGIN GTID 0-1-6"),
        _ev(100, "Query", "INSERT INTO t VALUES (1)", size=300 * 1024),
        _ev(400000, "Write_rows_v1", "table_id: 3", size=9 * 1024 * 1024),
    ]
    out = tools.binlog_events(_session(MARIADB118, events))
    assert out["big_statement_events"][0]["size_bytes"] == 300 * 1024
    big = out["large_transactions"][0]
    assert big["complete"] is False and big["gtid"] == "0-1-6"
    assert any("binary log" in r for r in big["reasons"])


@pytest.mark.parametrize(
    "hostile",
    [
        "binlog.000002'; DROP TABLE x; --",
        "x' OR '1'='1",
        "../../etc/passwd",
        "binlog.000002 FROM 4",
        "`binlog.000002`",
        "binlog.00000%",
        "",
    ],
)
def test_hostile_file_names_never_reach_the_statement(hostile):
    s = _session()
    with pytest.raises(ValueError, match="SHOW BINARY LOGS"):
        tools.binlog_events(s, hostile)
    assert not s.sql_seen(r"^SHOW BINLOG EVENTS")
    assert not [q for q in s.sql_seen(r".") if hostile and hostile in q]


def test_listed_file_with_odd_characters_is_still_refused():
    odd = [{"Log_name": "bin log'.1", "File_size": 1}]
    s = _session(files=odd)
    with pytest.raises(ValueError, match="characters"):
        tools.binlog_events(s, "bin log'.1")
    assert not s.sql_seen(r"^SHOW BINLOG EVENTS")


def test_missing_privilege_degrades_to_a_structured_note():
    denied = pymysql.err.OperationalError(1227, "Access denied; you need REPLICATION SLAVE")
    out = tools.binlog_events(_session(events_answer=denied))
    assert out["available"] is False and "REPLICATION SLAVE" in out["note"]
    out = tools.binlog_events(
        FakeSession(MYSQL84, [(r"^SHOW BINARY LOGS", pymysql.err.OperationalError(1227, "denied"))])
    )
    assert out["available"] is False and "REPLICATION CLIENT" in out["note"]


def test_binary_logging_off_and_bad_position_are_structured():
    off = pymysql.err.OperationalError(1381, "You are not using binary logging")
    out = tools.binlog_events(FakeSession(MYSQL84, [(r"^SHOW BINARY LOGS", off)]))
    assert out["available"] is False and "log_bin" in out["reason"]
    bad = pymysql.err.OperationalError(1220, "Error when executing command SHOW BINLOG EVENTS")
    out = tools.binlog_events(_session(events_answer=bad), position=5)
    assert out["available"] is False and "not the start of an event" in out["note"]
