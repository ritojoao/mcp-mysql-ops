"""Errant GTID detection: pure parsers and replication_status / health_check wiring."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor, tools

from .fakes import MARIADB118, MYSQL84, FakeSession

OWN = "11111111-1111-1111-1111-111111111111"
SRC = "22222222-2222-2222-2222-222222222222"
UP = "33333333-3333-3333-3333-333333333333"
STRANGER = "44444444-4444-4444-4444-444444444444"


# --- parse_gtid_set (pure) ---------------------------------------------------------------


def test_parse_gtid_set_ranges_and_multiple_intervals():
    got = tools.parse_gtid_set(f"{SRC}:1-5:7:10-12,{OWN}:1-3")
    assert got == {SRC: [(1, 5), (7, 7), (10, 12)], OWN: [(1, 3)]}
    assert tools.gtid_count(got[SRC]) == 9


def test_parse_gtid_set_handles_newlines_case_and_merging():
    text = f"{SRC.upper()}:1-3:4-6,\n{OWN}:5:1-2:3"
    got = tools.parse_gtid_set(text)
    assert got[SRC] == [(1, 6)]
    assert got[OWN] == [(1, 3), (5, 5)]


def test_parse_gtid_set_tagged_gtids_of_84():
    got = tools.parse_gtid_set(f"{SRC}:1-3:blue:1-5:7,{OWN}:red:2")
    assert got[SRC] == [(1, 3)]
    assert got[f"{SRC}:blue"] == [(1, 5), (7, 7)]  # a tag is its own sequence
    assert got[f"{OWN}:red"] == [(2, 2)]


def test_parse_gtid_set_empty():
    assert tools.parse_gtid_set("") == {}
    assert tools.parse_gtid_set(None) == {}


@pytest.mark.parametrize("bad", ["nonsense", f"{SRC}", f"{SRC}:5-3", f"{SRC}:1-x"])
def test_parse_gtid_set_rejects_malformed(bad):
    with pytest.raises(ValueError):
        tools.parse_gtid_set(bad)


def test_parse_mariadb_gtid_pos():
    assert tools.parse_mariadb_gtid_pos("0-1-100,1-2-7") == [(0, 1, 100), (1, 2, 7)]
    assert tools.parse_mariadb_gtid_pos("") == []
    with pytest.raises(ValueError):
        tools.parse_mariadb_gtid_pos("0-1")


# --- replication_status through FakeSession ------------------------------------------------

APPLIER_EMPTY = [
    ("replication_connection_status", []),
    ("replication_applier_status_by_coordinator", []),
    ("replication_applier_status_by_worker", []),
]


def _replica_row(source=SRC, retrieved=""):
    return {
        "Replica_IO_Running": "Yes",
        "Replica_SQL_Running": "Yes",
        "Seconds_Behind_Source": 0,
        "Source_Host": "h",
        "Source_UUID": source,
        "Retrieved_Gtid_Set": retrieved,
    }


def _variables(**v):
    rows = [{"Variable_name": k, "Value": val} for k, val in v.items()]
    return ("SHOW GLOBAL VARIABLES", rows)


def _session(info, replica_rows, **variables):
    return FakeSession(
        info,
        [
            ("SHOW (ALL )?(REPLICAS?|SLAVES?) STATUS", replica_rows),
            ("SHOW BINARY LOGS|SHOW BINLOG", []),
            ("SHOW BINARY LOG STATUS|SHOW MASTER STATUS", [{"File": "b.1", "Position": 4}]),
            ("SHOW (REPLICAS|REPLICA HOSTS|SLAVE HOSTS)", []),
            *APPLIER_EMPTY,
            _variables(**variables),
        ],
    )


def test_own_uuid_writes_produce_an_errant_finding():
    s = _session(
        MYSQL84,
        [_replica_row()],
        gtid_mode="ON",
        server_uuid=OWN,
        gtid_executed=f"{OWN}:1-4,{SRC}:1-100",
    )
    res = tools.replication_status(s)
    g = res["gtid"]
    assert g["applicable"] is True and g["method"] == "gtid_executed"
    assert g["source_uuids"] == [SRC] and set(g["executed_uuids"]) == {OWN, SRC}
    assert g["errant_count"] == 4
    assert g["errant"] == [
        {"uuid": OWN, "count": 4, "intervals": "1-4", "reason": "own_server_uuid"}
    ]
    findings = advisor.evaluate_health({"replication": res})["findings"]
    errant = [f for f in findings if f["id"] == "errant_gtid"]
    assert len(errant) == 1 and errant[0]["severity"] == "warning"
    assert OWN in errant[0]["title"] and "4 transaction" in errant[0]["detail"]
    assert "empty" in errant[0]["recommendation"].lower()
    # nothing was executed: only reads
    assert not [q for q, _ in s.queries if q.lstrip().upper().startswith(("SET", "INSERT"))]


def test_unknown_source_uuid_is_errant_but_chained_retrieved_uuid_is_not():
    executed = f"{SRC}:1-10,{UP}:1-5,{STRANGER}:1-2"
    s = _session(
        MYSQL84,
        [_replica_row(retrieved=f"{SRC}:1-10,{UP}:1-5")],
        gtid_mode="ON",
        server_uuid=OWN,
        gtid_executed=executed,
    )
    g = tools.replication_status(s)["gtid"]
    assert [e["uuid"] for e in g["errant"]] == [STRANGER]
    assert g["errant"][0]["reason"] == "unknown_source_uuid" and g["errant_count"] == 2
    assert UP in g["retrieved_uuids"]


def test_clean_replica_has_no_errant_finding():
    s = _session(
        MYSQL84,
        [_replica_row()],
        gtid_mode="ON",
        server_uuid=OWN,
        gtid_executed=f"{SRC}:1-100",
    )
    res = tools.replication_status(s)
    assert res["gtid"]["errant"] == [] and res["gtid"]["errant_count"] == 0
    findings = advisor.evaluate_health({"replication": res})["findings"]
    assert not [f for f in findings if f["id"] == "errant_gtid"]


def test_standalone_server_is_skipped():
    s = _session(
        MYSQL84,
        [],
        gtid_mode="ON",
        server_uuid=OWN,
        gtid_executed=f"{OWN}:1-4",
    )
    res = tools.replication_status(s)
    assert res["gtid"]["applicable"] is False
    findings = advisor.evaluate_health({"replication": res})["findings"]
    assert not [f for f in findings if f["id"] == "errant_gtid"]


def test_gtid_mode_off_is_skipped():
    s = _session(MYSQL84, [_replica_row()], gtid_mode="OFF", server_uuid=OWN)
    g = tools.replication_status(s)["gtid"]
    assert g["applicable"] is False and "gtid_mode" in g["reason"]


def test_mariadb_own_server_id_in_binlog_pos_is_errant():
    row = {"Slave_IO_Running": "Yes", "Slave_SQL_Running": "Yes", "Seconds_Behind_Master": 0}
    s = _session(
        MARIADB118,
        [row],
        server_id="2",
        gtid_slave_pos="0-1-100",
        gtid_binlog_pos="0-1-100,0-2-5",
    )
    res = tools.replication_status(s)
    g = res["gtid"]
    assert g["applicable"] is True and g["method"] == "gtid_binlog_pos_vs_gtid_slave_pos"
    assert g["errant_count"] == 1 and g["errant"][0]["server_id"] == 2
    assert g["errant"][0]["domain_id"] == 0 and g["errant"][0]["last_seq"] == 5
    findings = advisor.evaluate_health({"replication": res})["findings"]
    errant = [f for f in findings if f["id"] == "errant_gtid"]
    assert len(errant) == 1 and "server_id 2" in errant[0]["title"]


def test_mariadb_clean_replica():
    row = {"Slave_IO_Running": "Yes", "Slave_SQL_Running": "Yes", "Seconds_Behind_Master": 0}
    s = _session(
        MARIADB118,
        [row],
        server_id="2",
        gtid_slave_pos="0-1-100",
        gtid_binlog_pos="0-1-100",
    )
    assert tools.replication_status(s)["gtid"]["errant"] == []


def test_unparseable_gtid_set_degrades_to_not_applicable():
    s = _session(
        MYSQL84, [_replica_row()], gtid_mode="ON", server_uuid=OWN, gtid_executed="garbage"
    )
    g = tools.replication_status(s)["gtid"]
    assert g["applicable"] is False and "not parseable" in g["reason"]
