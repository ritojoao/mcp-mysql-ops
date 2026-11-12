"""Real-server fixtures: replay recorded MySQL 8.4 / MariaDB 11.8 traffic through the tools.

The JSON files under tests/fixtures/real/<flavor>/ come from scripts/record-fixtures.sh. When the
directory has none (disk too low to record, or not recorded yet) the fixture tests skip; the
recorder, scrubber and ReplaySession are covered below with a scripted session either way.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import ReadOnlyViolation
from tests import real_fixtures as rf
from tests.fakes import MYSQL84, PROFILES, profile_session

REAL = Path(__file__).parent / "fixtures" / "real"
FILES = sorted(REAL.glob("*/*.json")) if REAL.is_dir() else []

CALLS = {
    "health_check": lambda s: tools.health_check(s, budget_seconds=0),
    "schema_review": lambda s: tools.schema_review(s),
    "binlog_events": lambda s: tools.binlog_events(s),
    "table_detail": lambda s: tools.table_detail(s, "opsdb", "orders"),
    "innodb_metrics": lambda s: tools.innodb_metrics(s),
}


def ids(result):
    return sorted({f["id"] for f in result.get("findings", []) if isinstance(f, dict)})


@pytest.mark.skipif(not FILES, reason="tests/fixtures/real has no recorded fixtures")
@pytest.mark.parametrize("path", FILES, ids=[f"{p.parent.name}/{p.stem}" for p in FILES])
def test_replay_recorded_tool(path):
    doc, info, log = rf.load(path)
    call = CALLS[doc["tool"]]
    first = call(rf.ReplaySession(info, log))  # must not raise
    second = call(rf.ReplaySession(info, log))
    assert ids(first) == ids(second) == doc["expected_finding_ids"]
    assert sorted(first) == doc["top_level_keys"]
    json.dumps(first, default=str)


@pytest.mark.skipif(not FILES, reason="tests/fixtures/real has no recorded fixtures")
@pytest.mark.parametrize("path", FILES, ids=[f"{p.parent.name}/{p.stem}" for p in FILES])
def test_recorded_files_hold_no_secrets_or_hosts(path):
    text = path.read_text(encoding="utf-8")
    for needle in ("root-test-only", "repl-test-only", "prova-mysql-ops"):
        assert needle not in text
    assert not rf._IPV4.search(text.replace("0.0.0.0", ""))


def test_fixture_directory_is_either_empty_or_complete():
    if not FILES:
        pytest.skip("no recorded fixtures yet")
    assert {p.stem for p in FILES} >= set(CALLS)


# --- recorder, scrubber and ReplaySession, always run ------------------------------------------


def _recorded_session():
    base = next(p for p in PROFILES if p.id == "mysql-8.0.36")
    return profile_session(base)


def test_recording_roundtrip_with_a_scripted_server():
    live = _recorded_session()
    rec = rf.RecordingSession(None, live.info, backend=live)
    rec.variables(["version"])
    rec.all("SHOW GLOBAL STATUS")
    log = rec.log
    assert [e["kind"] for e in log] == ["all", "all"]
    replay = rf.ReplaySession(live.info, rf.scrub(log))
    assert replay.variables(["version"]) == live.variables(["version"])
    assert replay.all("SHOW GLOBAL STATUS") == live.all("SHOW GLOBAL STATUS")
    assert replay.all("SHOW GLOBAL STATUS WHERE Variable_name IN ('x')") == []
    assert replay.unrecorded == ["SHOW GLOBAL STATUS WHERE Variable_name IN ('x')"]


def test_replay_is_read_only_and_keeps_errors():
    log = [
        {
            "kind": "all",
            "sql": "SELECT 1 FROM missing_table",
            "args": None,
            "error": {"class": "ProgrammingError", "args": ["1146", "no such table"]},
        }
    ]
    replay = rf.ReplaySession(MYSQL84, log)
    import pymysql

    with pytest.raises(pymysql.err.ProgrammingError):
        replay.all("SELECT  1  FROM missing_table")  # whitespace-insensitive match
    with pytest.raises(ReadOnlyViolation):
        replay.all("DROP TABLE t")


def test_scrub_removes_secrets_hosts_and_literals():
    log = [
        {
            "kind": "all",
            "sql": "SELECT 1",
            "args": ["10.1.2.3"],
            "rows": [
                {"user": "app", "host": "db1.internal", "password": "hunter2"},
                {"query": "SELECT * FROM t WHERE email = 'a@b.c' AND id = 42"},
                {"Variable_name": "hostname", "Value": "abc123"},
                {"Variable_name": "version", "Value": "8.4.0"},
                {"note": "peer 192.168.0.9 on prova-mysql-ops-src"},
            ],
        }
    ]
    row = rf.scrub(log)[0]
    text = json.dumps(row)
    for leak in ("hunter2", "db1.internal", "a@b.c", "42", "abc123", "192.168.0.9", "10.1.2.3"):
        assert leak not in text
    assert "prova-mysql-ops" not in text
    assert row["rows"][3]["Value"] == "8.4.0"


def test_dump_and_load_roundtrip(tmp_path):
    log = [{"kind": "scalar", "sql": "SELECT 1", "args": None, "value": 1}]
    rf.dump(tmp_path / "x.json", "mysql84", MYSQL84, log, tool="demo")
    doc, info, back = rf.load(tmp_path / "x.json")
    assert info == MYSQL84 and back == log and doc["tool"] == "demo"
    assert rf.ReplaySession(info, back).scalar("SELECT 1") == 1


def test_replay_feeds_a_real_tool_and_findings_are_stable(tmp_path):
    """Record a tool through a scripted server, scrub, replay: same findings both times."""
    live = _recorded_session()
    recorder = rf.RecordingSession(None, live.info, backend=live)
    result = tools.health_check(recorder, budget_seconds=0)
    log = rf.scrub(recorder.log)
    path = tmp_path / "health_check.json"
    rf.dump(path, "mysql80", live.info, log, tool="health_check")
    _, info, stored = rf.load(path)
    a = tools.health_check(rf.ReplaySession(info, stored), budget_seconds=0)
    b = tools.health_check(rf.ReplaySession(info, stored), budget_seconds=0)
    assert ids(a) == ids(b)
    assert ids(a) == ids(result)
