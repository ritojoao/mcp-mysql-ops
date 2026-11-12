"""Round 14 integration: stored-object definer audit and config_review rules on a real server."""

from __future__ import annotations

import json

import pymysql
import pytest

from mcp_mysql_ops import server, tools

pytestmark = pytest.mark.integration

SCHEMA = "r14_fixture"


def _version(root) -> str:
    with root.cursor() as c:
        c.execute("SELECT VERSION() AS v")
        return c.fetchone()["v"]


@pytest.fixture
def stored_fixture(root):
    """View and procedure owned by a missing account, a root SQL SECURITY DEFINER routine and an
    enabled event while event_scheduler is OFF. The scheduler is restored afterwards."""
    with root.cursor() as c:
        c.execute("SELECT @@global.event_scheduler AS e")
        scheduler = c.fetchone()["e"]
        try:
            c.execute("SET GLOBAL event_scheduler = OFF")
        except pymysql.err.MySQLError as exc:
            pytest.skip(f"cannot turn event_scheduler off: {exc}")
        c.execute(f"DROP DATABASE IF EXISTS {SCHEMA}")
        c.execute(f"CREATE DATABASE {SCHEMA}")
        c.execute(f"CREATE TABLE {SCHEMA}.t (id INT PRIMARY KEY) ENGINE=InnoDB")
        c.execute(
            f"CREATE DEFINER='ghost'@'%' SQL SECURITY DEFINER VIEW {SCHEMA}.ghost_view "
            f"AS SELECT id FROM {SCHEMA}.t"
        )
        c.execute(f"CREATE DEFINER='ghost'@'%' PROCEDURE {SCHEMA}.ghost_proc() SELECT 1")
        c.execute("SELECT CURRENT_USER() AS u")
        user, _, host = c.fetchone()["u"].rpartition("@")
        c.execute(
            f"CREATE DEFINER='{user}'@'{host}' PROCEDURE {SCHEMA}.root_definer_proc() "
            "SQL SECURITY DEFINER SELECT 1"
        )
        c.execute(
            f"CREATE DEFINER='{user}'@'{host}' EVENT {SCHEMA}.ev_enabled "
            "ON SCHEDULE EVERY 1 DAY DO SELECT 1"
        )
    try:
        yield SCHEMA
    finally:
        with root.cursor() as c:
            c.execute(f"DROP DATABASE IF EXISTS {SCHEMA}")
            try:
                c.execute(f"SET GLOBAL event_scheduler = {scheduler}")
            except pymysql.err.MySQLError:
                pass


def _names(section) -> str:
    return json.dumps(section, default=str)


def test_definer_findings_in_schema_review_and_health_check(root_settings, stored_fixture):
    server.set_settings(root_settings)
    try:
        rep = server.run(tools.schema_review, schema=stored_fixture)
        hc = server.run(tools.health_check, sections=["schema_objects", "variables"])
    finally:
        server.set_settings(None)
    so = rep["stored_objects"]
    assert so["available"] is True
    orphans = _names(so["orphan_definers"])
    assert "ghost_view" in orphans and "ghost_proc" in orphans
    assert "root_definer_proc" in _names(so["superuser_security_definer"])
    assert so["events_enabled_scheduler_off"] is True
    ids = {f["id"] for f in hc["findings"]}
    assert {
        "definer_missing",
        "definer_superuser_sql_security_definer",
        "events_enabled_scheduler_off",
    } <= ids
    assert not any(s["check"] == "schema_objects" for s in hc["skipped_checks"])


def test_config_review_default_container(root_settings, root):
    server.set_settings(root_settings)
    try:
        out = server.run(tools.config_review)
    finally:
        server.set_settings(None)
    ids = {f["id"] for f in out["findings"]}
    version = _version(root)
    with root.cursor() as c:
        c.execute("SELECT @@global.local_infile AS l, @@global.skip_name_resolve AS s")
        row = c.fetchone()
    if int(row["l"]) == 1:
        assert "local_infile_on" in ids
    else:
        assert "local_infile_on" not in ids
    if int(row["s"]) == 0:
        assert "skip_name_resolve_off" in ids
    else:
        assert "skip_name_resolve_off" not in ids
    if "mariadb" not in version.lower():
        assert "query_cache_enabled" not in ids  # removed in MySQL 8.0
    assert out["platform"]["managed"] is False
