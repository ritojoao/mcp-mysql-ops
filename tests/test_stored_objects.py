"""schema_review stored_objects: definer audit (orphans, SUPER definers, events vs scheduler)."""

from __future__ import annotations

import re

import pymysql

from mcp_mysql_ops import advisor, tools
from tests.fakes import MARIADB118, MYSQL84, FakeSession

DENIED = pymysql.err.OperationalError(1142, "SELECT command denied to user for table 'user'")
ACCOUNTS = [
    {"user": "app", "host": "%", "super": "N"},
    {"user": "svc", "host": "10.0.0.%", "super": "N"},
    {"user": "admin", "host": "localhost", "super": "Y"},
    {"user": "root", "host": "localhost", "super": "Y"},
]


def obj(kind, name, definer, security=None, status=None, schema="app"):
    return {
        "object_type": kind,
        "object_schema": schema,
        "object_name": name,
        "definer": definer,
        "security_type": security,
        "status": status,
    }


def rows(kind, items):
    """information_schema rows for one object kind, in the aliases the collector selects."""
    return [
        {
            "object_schema": o["object_schema"],
            "object_name": o["object_name"],
            "definer": o["definer"],
            "security_type": o["security_type"],
            "status": o["status"],
        }
        for o in items
        if o["object_type"] == kind
    ]


def session(objects, accounts=ACCOUNTS, scheduler="ON", info=MYSQL84):
    return FakeSession(
        info,
        [
            ("information_schema\\.VIEWS", rows("view", objects)),
            ("information_schema\\.ROUTINES", rows("routine", objects)),
            ("information_schema\\.TRIGGERS", rows("trigger", objects)),
            ("information_schema\\.EVENTS", rows("event", objects)),
            ("FROM mysql\\.user", accounts),
            (
                "SHOW GLOBAL VARIABLES",
                [{"Variable_name": "event_scheduler", "Value": scheduler}],
            ),
        ],
    )


def with_status(s):
    s.responses.append(
        (re.compile("SHOW GLOBAL STATUS"), [{"Variable_name": "Uptime", "Value": "9"}])
    )
    return s


def report(s, schema=None):
    skipped: list[dict[str, str]] = []
    return tools.stored_objects_report(s, schema, 200, skipped), skipped


def test_orphan_trigger_is_critical_and_view_is_warning():
    s = session(
        [
            obj("trigger", "trg_audit", "gone@%"),
            obj("view", "v_orders", "gone@%", "DEFINER"),
            obj("view", "v_ok", "app@%", "INVOKER"),
        ]
    )
    rep, skipped = report(s)
    sev = {i["name"]: i["severity"] for i in rep["orphan_definers"]["items"]}
    assert sev == {"trg_audit": "critical", "v_orders": "warning"}
    findings = advisor.stored_object_findings(rep, skipped)
    f = next(x for x in findings if x["id"] == "definer_missing")
    assert f["severity"] == "critical"
    assert "trg_audit" in f["detail"]
    assert skipped == []


def test_orphan_view_alone_is_warning():
    rep, _ = report(session([obj("view", "v", "gone@%", "DEFINER")]))
    f = advisor.stored_object_findings(rep, [])[0]
    assert f["id"] == "definer_missing" and f["severity"] == "warning"


def test_orphan_event_critical_only_when_enabled():
    rep, _ = report(
        session(
            [
                obj("event", "on", "gone@%", status="ENABLED"),
                obj("event", "off", "gone@%", status="DISABLED"),
            ]
        )
    )
    sev = {i["name"]: i["severity"] for i in rep["orphan_definers"]["items"]}
    assert sev == {"on": "critical", "off": "warning"}


def test_wildcard_and_exact_hosts_match():
    rep, _ = report(
        session(
            [
                obj("view", "v1", "app@10.1.2.3", "INVOKER"),  # account app@%
                obj("view", "v2", "svc@10.0.0.7", "INVOKER"),  # account svc@10.0.0.%
                obj("view", "v3", "admin@localhost", "INVOKER"),  # exact
                obj("view", "v4", "svc@10.9.9.9", "INVOKER"),  # no match
                obj("view", "v5", "nobody@localhost", "INVOKER"),
            ]
        )
    )
    assert {i["name"] for i in rep["orphan_definers"]["items"]} == {"v4", "v5"}
    account, how = advisor.find_account("app@10.1.2.3", ACCOUNTS)
    assert account["user"] == "app" and how == "wildcard"
    assert advisor.find_account("admin@localhost", ACCOUNTS)[1] == "exact"
    assert (
        advisor.find_account("ADMIN@LOCALHOST", ACCOUNTS)[1] == "missing"
    )  # user is case-sensitive
    assert advisor.find_account("admin@LocalHost", ACCOUNTS)[1] == "exact"  # host is not


def test_system_accounts_are_skipped():
    rep, _ = report(
        session(
            [
                obj("view", "sysv", "mysql.sys@localhost", "DEFINER", schema="app"),
                obj("trigger", "t", "mysql.session@localhost"),
                obj("view", "mdb", "mariadb.sys@localhost", "DEFINER"),
            ]
        )
    )
    assert rep["objects_checked"] == 0
    assert rep["orphan_definers"]["count"] == 0


def test_superuser_sql_security_definer():
    rep, _ = report(
        session(
            [
                obj("routine", "p_reset", "admin@localhost", "DEFINER"),
                obj("view", "v_all", "root@localhost", "DEFINER"),
                obj("routine", "p_safe", "admin@localhost", "INVOKER"),
                obj("routine", "p_app", "app@%", "DEFINER"),
            ]
        )
    )
    sev = {i["name"]: i["severity"] for i in rep["superuser_security_definer"]["items"]}
    assert sev == {"p_reset": "warning", "v_all": "info"}
    f = advisor.stored_object_findings(rep, [])
    assert [x["id"] for x in f] == ["definer_superuser_sql_security_definer"]
    assert f[0]["severity"] == "warning"


def test_only_view_with_superuser_definer_is_info():
    rep, _ = report(session([obj("view", "v", "root@localhost", "DEFINER")]))
    assert advisor.stored_object_findings(rep, [])[0]["severity"] == "info"


def test_events_enabled_with_scheduler_off():
    objs = [obj("event", "purge", "app@%", status="ENABLED")]
    rep, _ = report(session(objs, scheduler="OFF"))
    ids = [x["id"] for x in advisor.stored_object_findings(rep, [])]
    assert ids == ["events_enabled_scheduler_off"]
    rep, _ = report(session(objs, scheduler="ON"))
    assert advisor.stored_object_findings(rep, []) == []
    rep, _ = report(session([obj("event", "e", "app@%", status="DISABLED")], scheduler="OFF"))
    assert advisor.stored_object_findings(rep, []) == []


def test_missing_mysql_user_privilege_is_fail_soft():
    s = session([obj("trigger", "t", "gone@%")], accounts=DENIED, scheduler="OFF")
    rep, skipped = report(s)
    assert rep["definers_verified"] is False
    assert rep["orphan_definers"]["count"] == 0
    assert any(x["check"] == "schema_objects.definers" for x in skipped)
    assert advisor.stored_object_findings(rep, []) == []


def test_missing_mysql_user_still_checks_events_vs_scheduler():
    s = session(
        [obj("event", "e", "app@%", status="ENABLED")],
        accounts=DENIED,
        scheduler="OFF",
    )
    rep, _ = report(s)
    assert [x["id"] for x in advisor.stored_object_findings(rep, [])] == [
        "events_enabled_scheduler_off"
    ]


def test_all_catalogs_unreadable_is_unavailable():
    denied = pymysql.err.OperationalError(1142, "denied")
    s = FakeSession(MYSQL84, [("information_schema", denied)])
    rep, skipped = report(s)
    assert rep["available"] is False
    skipped2: list[dict[str, str]] = []
    assert advisor.stored_object_findings(rep, skipped2) == []
    assert skipped2 and skipped2[0]["check"] == "schema_objects"


def test_mariadb_role_definers_and_is_role_column():
    accounts = [
        {"user": "app", "host": "%", "super": "N", "is_role": "N"},
        {"user": "dba_role", "host": "", "super": "Y", "is_role": "Y"},
    ]
    s = session(
        [
            obj("view", "v_role", "dba_role", "DEFINER"),
            obj("view", "v_gone_role", "old_role", "DEFINER"),
            obj("view", "v_user", "app@%", "DEFINER"),
        ],
        accounts=accounts,
        info=MARIADB118,
    )
    rep, _ = report(s)
    assert [i["name"] for i in rep["orphan_definers"]["items"]] == ["v_gone_role"]
    assert [i["name"] for i in rep["superuser_security_definer"]["items"]] == ["v_role"]
    assert any("is_role" in q for q in s.sql_seen("FROM mysql\\.user"))


def test_mysql_user_query_has_no_is_role_on_mysql():
    s = session([obj("view", "v", "app@%", "INVOKER")])
    report(s)
    assert not any("is_role" in q for q in s.sql_seen("FROM mysql\\.user"))


def test_schema_filter_is_bound_and_system_schemas_excluded():
    s = session([])
    report(s, schema="app")
    for sql, args in s.queries:
        if "information_schema" in sql:
            assert "NOT IN (%s,%s,%s,%s)" in sql and "= %s" in sql
            assert args == ["mysql", "information_schema", "performance_schema", "sys", "app"]
            assert "app" not in sql


def test_limit_truncates_but_counts():
    objs = [obj("view", f"v{i}", "gone@%", "DEFINER") for i in range(5)]
    rep = advisor.review_stored_objects(objs, ACCOUNTS, "ON", limit=2)
    assert rep["orphan_definers"]["count"] == 5
    assert rep["orphan_definers"]["truncated"] is True
    assert len(rep["orphan_definers"]["items"]) == 2


def test_schema_review_exposes_stored_objects_section():
    s = FakeSession(
        MYSQL84,
        [
            ("information_schema\\.VIEWS", rows("view", [obj("view", "v", "gone@%", "DEFINER")])),
            ("information_schema\\.(ROUTINES|TRIGGERS|EVENTS)", []),
            ("FROM mysql\\.user", ACCOUNTS),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "event_scheduler", "Value": "ON"}]),
            ("information_schema\\.(TABLES|STATISTICS|COLUMNS|KEY_COLUMN|PARTITIONS)", []),
            ("NOT EXISTS", []),
            ("COLUMN_STATISTICS|mysql.column_stats|INNODB_|innodb_table_stats", []),
            ("SELECT NOW", [{"NOW()": None}]),
        ],
    )
    out = tools.schema_review(s)
    assert out["stored_objects"]["orphan_definers"]["count"] == 1


def test_health_check_section_filter_and_findings():
    assert "schema_objects" in tools.HEALTH_SECTIONS
    objs = [obj("trigger", "t", "gone@%")]
    s = with_status(session(objs, scheduler="ON"))
    report_ = tools.health_check(s, sections=["schema_objects"])
    assert "schema_objects" in report_["timings"]
    assert any(f["id"] == "definer_missing" for f in report_["findings"])
    other = tools.health_check(with_status(session(objs)), sections=["status"])
    assert {"check": "schema_objects", "reason": "not requested"} in other["skipped_checks"]
    assert not other["findings"] or all(f["id"] != "definer_missing" for f in other["findings"])
