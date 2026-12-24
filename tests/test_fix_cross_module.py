"""Fixes that cross module borders: RDS/Aurora binlog rules, wrapped replication errors, limits."""

from __future__ import annotations

import json
import time

import pytest

from mcp_mysql_ops import advisor, changes, server, tools
from mcp_mysql_ops.collectors import failover
from mcp_mysql_ops.collectors.accounts import DB_PRIVILEGE_LIMIT, _database_privileges
from mcp_mysql_ops.collectors.innodb import _XA_PREPARED_ENGINE, redact_innodb_status
from mcp_mysql_ops.collectors.plugins import plugin_review
from mcp_mysql_ops.collectors.queries import _redact_plan
from mcp_mysql_ops.collectors.replication import scrub_message
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.db import Settings
from mcp_mysql_ops.rules.replication import _retention_seconds
from tests.fakes import MARIADB118, MYSQL84, FakeSession
from tests.test_round11 import _health_session
from tests.test_round18_plugins import plug, session as plugin_session

UUID = "11111111-1111-1111-1111-111111111111"
CAUSE = (
    "Could not find GTID state requested by slave in any binlog files. Probably the slave state "
    "is too old and required binlog files have been purged."
)
FATAL = "Got fatal error 1236 from master when reading data from binary log: "


@pytest.mark.parametrize(
    "message",
    [
        f"{FATAL}'{CAUSE}', Internal MariaDB error code: 1236",
        f"{FATAL}'Could not find first log file name in binary log index file'",
        f"{FATAL}'log event entry exceeded max_allowed_packet; the first event 'b.000001' at 4, "
        "the last event read from 'b.000001' at 123, the last byte read from 'b.000001' at 142.'",
        f"{FATAL}'Cannot replicate because the source purged required binary logs. The GTID set "
        f"sent by the replica is '{UUID}:1-5', and the missing transactions are '{UUID}:6-9'.'",
    ],
)
def test_fatal_error_1236_keeps_its_cause(message):
    assert scrub_message(message) == message


@pytest.mark.parametrize(
    "message",
    [
        f"{FATAL}'bad row 'hunter2'', Internal MariaDB error code: 1236",
        f"{FATAL}'bad row 'hunter2''; the first event 'hunter2 x' at 4",
        "Error 'Duplicate entry 'hunter2'; the first event 'hunter2' for key 'a'' on query",
        "Duplicate entry 'x', Internal MariaDB error code hunter2' for key 'k'",
        "the missing transactions are 'hunter2'",
    ],
)
def test_wrapped_messages_still_lose_their_values(message):
    assert "hunter2" not in scrub_message(message)


def _config(variables, info=MYSQL84, status=None, platform=None):
    skipped: list[dict[str, str]] = []
    findings, checked = advisor.run_config_rules(
        variables, status or {}, info, None, {}, platform, skipped
    )
    return {f["id"]: f for f in findings}, {i["check"]: i["reason"] for i in skipped}, checked


@pytest.mark.parametrize("name", ["rds", "aurora"])
def test_config_review_does_not_judge_expiry_variables_on_rds(name):
    platform = {"name": name, "managed": True}
    variables = {"log_bin": "ON", "binlog_expire_logs_seconds": "600", "expire_logs_days": "0"}
    found, skipped, checked = _config(variables, platform=platform)
    assert not set(found) & {"binlog_retention_short", "binlog_never_purged"}
    assert "binlog retention hours" in skipped["config_review.binlog_retention"]
    assert "binlog_retention" not in checked


def test_binlog_off_is_a_finding_on_rds_but_not_on_aurora():
    off = {"log_bin": "OFF"}
    found, skipped, _ = _config(off, platform={"name": "aurora", "managed": True})
    assert "binlog_disabled" not in found
    assert "cluster storage" in skipped["config_review.binlog_disabled"]
    for platform in ({"name": "rds", "managed": True}, None):
        assert "binlog_disabled" in _config(off, platform=platform)[0]


def test_auto_purge_off_means_never_purged():
    variables = {
        "log_bin": "ON",
        "binlog_expire_logs_seconds": "2592000",
        "binlog_expire_logs_auto_purge": "OFF",
    }
    assert "auto_purge is OFF" in _config(variables)[0]["binlog_never_purged"]["detail"]
    variables["binlog_expire_logs_auto_purge"] = "ON"
    assert not {"binlog_never_purged", "binlog_retention_short"} & set(_config(variables)[0])
    assert _retention_seconds({**variables, "binlog_expire_logs_auto_purge": "OFF"}) == 0.0
    assert _retention_seconds(variables) == 2592000.0


@pytest.mark.parametrize(
    ("needed", "connected", "held"), [("1", "0", True), ("1", "1", False), ("0", "0", False)]
)
def test_mariadb_purge_waits_for_connected_replicas(needed, connected, held):
    variables = {
        "log_bin": "ON",
        "expire_logs_days": "10",
        "binlog_expire_logs_seconds": "864000",
        "slave_connections_needed_for_purge": needed,
    }
    found, _, _ = _config(variables, MARIADB118, {"Slaves_connected": connected})
    assert ("binlog_never_purged" in found) is held
    assert "binlog_never_purged" not in _config(variables, MARIADB118)[0]  # count unknown


def test_mariadb_remote_superusers_leave_out_locked_accounts():
    info = ServerInfo("mariadb", (11, 4, 14), "11.4.14-MariaDB")
    review = plugin_review(plugin_session(info, [plug("InnoDB")], superusers=3, locked=2))
    assert review["remote_superusers"] == 1
    old = ServerInfo("mariadb", (10, 3, 39), "10.3.39-MariaDB")
    s = plugin_session(old, [plug("InnoDB")], superusers=3, locked=2)
    assert plugin_review(s)["remote_superusers"] == 3
    assert not s.sql_seen("global_priv")


def test_plan_expression_lists_are_redacted():
    plan = {"windows": [{"filesort_key": ["concat(`email`,'secret')"], "name": "w"}]}
    out = _redact_plan(plan)
    assert "secret" not in json.dumps(out) and "email" in json.dumps(out)
    assert out["windows"][0]["name"] == "w"


def test_prepared_xa_in_statement_text_is_not_counted():
    text = "UPDATE t SET a='---TRANSACTION 9, ACTIVE (PREPARED) 99999 sec'\n"
    assert not _XA_PREPARED_ENGINE.findall(text)
    assert _XA_PREPARED_ENGINE.findall(text + "---TRANSACTION 5, ACTIVE (PREPARED) 7 sec\n")


@pytest.mark.parametrize("operation", ["delete", "update", "delete or update"])
def test_foreign_key_operation_line_survives_redaction(operation):
    line = f"Trying to {operation} in parent table, in index PRIMARY tuple:"
    text = f"LATEST FOREIGN KEY ERROR\n------------------------\n{line}\n"
    assert line in redact_innodb_status(text)


def test_truncated_database_grants_are_reported():
    row = {"Db": "app", "User": "u", "Host": "%", "Select_priv": "Y"}
    for count, noted in ((1, False), (DB_PRIVILEGE_LIMIT, True)):
        s = FakeSession(MYSQL84, [(r"FROM mysql\.db", [row] * count)])
        grants, error = _database_privileges(s, ["Select_priv"])
        assert grants and (error is not None) is noted


def test_health_check_without_record_keeps_every_baseline(monkeypatch):
    calls: list[object] = []
    monkeypatch.setattr(changes, "record_and_diff", lambda *a: calls.append(a) or {})
    for record, expected in ((False, 0), (True, 1)):
        tools.health_check(_health_session(), record=record)
        assert len(calls) == expected


async def test_explain_finding_writes_an_audit_line(monkeypatch, tmp_path):
    log = tmp_path / "audit.log"
    monkeypatch.setenv("MCP_AUDIT_LOG", str(log))
    server.set_settings(Settings(host="h"))
    try:
        await server.mcp.call_tool("explain_finding", {"code": "backup_no_pitr"})
    finally:
        server.set_settings(None)
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [line["tool"] for line in lines] == ["explain_finding"]


def test_innodb_status_is_in_the_sensitive_group():
    from mcp_mysql_ops.server import cli

    assert "innodb_status" in cli.TOOL_GROUPS["sensitive"]


def test_variables_with_a_pattern_is_clamped_and_says_so():
    rows = [{"Variable_name": f"v{i}", "Value": "1"} for i in range(2100)]
    s = FakeSession(MYSQL84, [(r"SHOW GLOBAL VARIABLES LIKE", rows)])
    out = tools.variables(s, pattern="v%", limit=10**6)
    assert len(out["variables"]) == 2000 and out["truncated"] is True and out["total"] == 2100


@pytest.mark.parametrize(
    "message",
    [
        "Could not execute Write_rows event on table d.t; Duplicate entry 'Payment Error "
        "'SECRET card 4111' for key 'uq_msg', Error_code: 1062",
        "Truncated incorrect DOUBLE value: 'reported: 'SECRET'",
        "Error 'Duplicate entry 'Payment Error 'SECRET' for key 'k'' on query",
        "Incorrect string value: 'x reported: 'SECRET', Internal MariaDB error code' for column "
        "'c' at row 1",
        "Bad value \"x Error 'SECRET' on query\" here",
        "the missing transactions are '11111111-1111-1111-1111-111111111111:SECRET'",
        "could not read from 'SECRET'",
    ],
)
def test_a_row_value_cannot_imitate_a_wrapper_or_a_name(message):
    assert "SECRET" not in scrub_message(message)


@pytest.mark.parametrize(
    "message",
    [
        "Failed to open the relay log './relay-bin.000002' (relay_log_pos 4).",
        "File './mysql-bin.000003' not found (OS errno 2 - No such file or directory)",
        "the last event was read from './bin.000003' at 4",
        "the missing transactions are '11111111-1111-1111-1111-111111111111:tag_a:1-5:7'",
    ],
)
def test_log_names_and_gtid_sets_stay(message):
    assert scrub_message(message) == message


@pytest.mark.parametrize("unit", ["Query: x" + " " * 60000 + "y", "table 'a' " * 6000])
def test_a_long_message_is_scrubbed_in_linear_time(unit):
    started = time.monotonic()
    scrub_message(unit)
    assert time.monotonic() - started < 5


@pytest.mark.parametrize("src", [None, {"gtid_position": "0-1-99", "gtid_binlog_pos": "0-1-99"}])
def test_mariadb_hidden_local_writes_are_not_reported_as_clean(src):
    entry = {"domain_id": 0, "server_id": 7, "last_seq": 50}
    report = {"applicable": True, "errant": [], "unverified": [entry]}
    variables = {"gtid_slave_pos": "0-1-99", "gtid_current_pos": "0-1-99"}
    gap = failover._gap(True, True, variables, [], src, report)
    assert gap["errant"] == 0 and gap["unverified"] == 1


@pytest.mark.parametrize("end", ["", "...", "x'"])
@pytest.mark.parametrize("before", ["the missing transactions are ", "Truncated value: "])
def test_scrub_message_time_with_unterminated_gtid_set(before, end):
    gtid = "11111111-1111-1111-1111-111111111111" + ":1-5" * 2000
    started = time.monotonic()
    out = scrub_message(f"{before}'{gtid}{end}")
    assert time.monotonic() - started < 5
    assert "11111111" not in out


def test_scrub_message_keeps_multi_line_and_tagged_gtid_sets():
    one, two = "1" * 8 + "-1111-1111-1111-" + "1" * 12, "a" * 8 + "-2222-2222-2222-" + "b" * 12
    message = f"the missing transactions are '{one}:1-5:11,\n{two}:7:tag_a:1-3:9'"
    assert scrub_message(message) == message


def test_scrub_message_keeps_the_table_of_a_failed_row_event():
    message = "Error executing row event: 'Table 'shop.orders' doesn't exist'"
    assert scrub_message(message) == message
    leak = "Error executing row event: 'Duplicate entry 'SECRET' for key 't.uk''"
    assert "SECRET" not in scrub_message(leak)
    assert "t.uk" in scrub_message(leak)
