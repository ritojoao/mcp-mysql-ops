"""access_check expands the active roles of the monitoring account (MySQL 8.0+, MariaDB)."""

from __future__ import annotations

import re

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors.roles import (
    default_roles_of,
    expand_roles,
    quote_account,
    roles_reachable,
    split_current_user,
)

from .fakes import MARIADB118, MYSQL84, FakeSession

PLAIN = ["GRANT USAGE ON *.* TO `svc`@`%`", "GRANT `mon_role`@`%` TO `svc`@`%`"]
BASE = [
    "GRANT SELECT, REPLICATION CLIENT ON *.* TO `svc`@`%`",
    "GRANT SELECT ON `performance_schema`.* TO `svc`@`%`",
    "GRANT SELECT ON `mysql`.`user` TO `svc`@`%`",
    "GRANT `mon_role`@`%` TO `svc`@`%`",
]
EDGES = [{"FROM_USER": "mon_role", "FROM_HOST": "%", "TO_USER": "svc", "TO_HOST": "%"}]
DEFAULTS = [{"USER": "svc", "HOST": "%", "DEFAULT_ROLE_USER": "mon_role", "DEFAULT_ROLE_HOST": "%"}]
DENIED = pymysql.err.OperationalError(1142, "SELECT command denied for table 'role_edges'")


def _rows(lines):
    return [{"Grants for svc@%": g} for g in lines]


def _session(info, *, using, edges, defaults, plain=PLAIN, activate_all="OFF"):
    def grants(sql, args):
        return _rows(using) if "USING" in sql.upper() else _rows(plain)

    return FakeSession(
        info,
        [
            (r"^SELECT CURRENT_USER", [{"u": "svc@%"}]),
            ("SHOW GRANTS", grants),
            ("mysql.role_edges", edges),
            ("mysql.default_roles", defaults),
            (
                "SHOW GLOBAL VARIABLES",
                [{"Variable_name": "activate_all_roles_on_login", "Value": activate_all}],
            ),
            ("@@performance_schema", [{"v": 0}]),
            ("@@session.", [{"v": 1}]),
        ],
    )


def _ids(out):
    return {f["id"] for f in out["findings"]}


def test_default_role_with_insert_is_critical_excess():
    using = [*BASE, "GRANT INSERT ON *.* TO `mon_role`@`%`"]
    s = _session(MYSQL84, using=using, edges=EDGES, defaults=DEFAULTS)
    out = tools.access_check(s)
    f = next(f for f in out["findings"] if f["id"] == "access_excess_privileges")
    assert f["severity"] == "critical"
    assert out["roles_expanded"]["default_roles"] == ["'mon_role'@'%'"]
    (using_sql,) = s.sql_seen("USING")
    assert using_sql == "SHOW GRANTS FOR CURRENT_USER() USING `mon_role`@`%`"
    assert "not expanded" not in str(out)


def test_role_carrying_process_clears_missing_grant():
    before = tools.access_check(_session(MYSQL84, using=BASE, edges=EDGES, defaults=DEFAULTS))
    assert any(m["grant"] == "PROCESS" for m in before["missing_grants"])
    using = [*BASE, "GRANT PROCESS ON *.* TO `mon_role`@`%`"]
    out = tools.access_check(_session(MYSQL84, using=using, edges=EDGES, defaults=DEFAULTS))
    assert not any(m["grant"] == "PROCESS" for m in out["missing_grants"])


def test_role_cycle_terminates():
    edges = [
        {"FROM_USER": "a", "FROM_HOST": "%", "TO_USER": "svc", "TO_HOST": "%"},
        {"FROM_USER": "b", "FROM_HOST": "%", "TO_USER": "a", "TO_HOST": "%"},
        {"FROM_USER": "a", "FROM_HOST": "%", "TO_USER": "b", "TO_HOST": "%"},
    ]
    defaults = [{"USER": "svc", "HOST": "%", "DEFAULT_ROLE_USER": "a", "DEFAULT_ROLE_HOST": "%"}]
    s = _session(
        MYSQL84,
        using=BASE,
        edges=edges,
        defaults=defaults,
        plain=["GRANT USAGE ON *.* TO `svc`@`%`", "GRANT `a`@`%` TO `svc`@`%`"],
    )
    out = tools.access_check(s)
    assert out["roles_expanded"]["effective_roles"] == ["'a'@'%'", "'b'@'%'"]
    cyc = [(("b", "%"), ("a", "%")), (("a", "%"), ("b", "%"))]
    assert roles_reachable([("a", "%")], cyc) == [("a", "%"), ("b", "%")]
    assert expand_roles(cyc) == {("a", "%"): [("b", "%")], ("b", "%"): [("a", "%")]}


def test_role_edges_denied_keeps_old_behaviour_and_records_skip():
    s = _session(MYSQL84, using=[], edges=DENIED, defaults=[])
    out = tools.access_check(s)
    assert out["roles"] == ["mon_role"] and "roles_expanded" not in out
    (skip,) = out["skipped_checks"]
    assert skip["check"] == "access_check.role_expansion" and "role_edges" in skip["reason"]
    assert not s.sql_seen("USING")
    assert out["grant_statements"] == PLAIN


def test_no_default_role_means_inactive_and_no_using_query():
    s = _session(MYSQL84, using=[], edges=EDGES, defaults=[])
    out = tools.access_check(s)
    assert out["roles_expanded"]["inactive_roles"] == ["'mon_role'@'%'"]
    assert not s.sql_seen("USING")


def test_activate_all_roles_on_login_uses_every_granted_role():
    s = _session(MYSQL84, using=BASE, edges=EDGES, defaults=[], activate_all="ON")
    out = tools.access_check(s)
    assert out["roles_expanded"]["default_roles"] == ["'mon_role'@'%'"]
    assert s.sql_seen("USING")


def test_using_statement_failure_is_fail_soft():
    s = _session(
        MYSQL84,
        using=[],
        edges=EDGES,
        defaults=DEFAULTS,
    )
    s.responses.insert(
        0, (re.compile("USING", re.I), pymysql.err.OperationalError(3530, "not granted"))
    )
    out = tools.access_check(s)
    assert out["skipped_checks"][0]["check"] == "access_check.role_expansion"
    assert out["grant_statements"] == PLAIN


def test_account_without_roles_sends_no_role_queries():
    s = FakeSession(
        MYSQL84,
        [
            (r"^SELECT CURRENT_USER", [{"u": "svc@%"}]),
            ("SHOW GRANTS", _rows(["GRANT SELECT ON *.* TO `svc`@`%`"])),
            ("@@performance_schema", [{"v": 0}]),
            ("@@session.", [{"v": 1}]),
        ],
    )
    out = tools.access_check(s)
    assert "skipped_checks" not in out and not s.sql_seen("role_edges")


def test_quoting_and_helpers():
    assert quote_account("we`ird", "%") == "`we``ird`@`%`"
    with pytest.raises(ValueError):
        quote_account("bad\nname", "%")
    with pytest.raises(ValueError):
        quote_account("", "%")
    assert split_current_user("svc@%") == ("svc", "%")
    assert split_current_user("a@b@host") == ("a@b", "host")
    assert split_current_user(None) is None
    edges = [(("r", "%"), ("svc", "%"))]
    assert default_roles_of(("svc", "%"), edges, set()) == ([], [("r", "%")])


def test_mariadb_current_role_grants_are_merged():
    s = FakeSession(
        MARIADB118,
        [
            (r"^SELECT CURRENT_USER", [{"u": "svc@%"}]),
            ("CURRENT_ROLE", [{"r": "mon"}]),
            ("SHOW GRANTS FOR `mon`", _rows(["GRANT INSERT ON *.* TO `mon`"])),
            ("SHOW GRANTS", _rows(["GRANT USAGE ON *.* TO `svc`@`%`", "GRANT `mon` TO `svc`@`%`"])),
            ("@@performance_schema", [{"v": 0}]),
            ("@@session.", [{"v": 1}]),
        ],
    )
    out = tools.access_check(s)
    assert out["roles_expanded"] == {"current_role": "mon"}
    assert "access_excess_privileges" in _ids(out)


def test_mariadb_no_current_role_and_unreadable_role():
    base = [
        (r"^SELECT CURRENT_USER", [{"u": "svc@%"}]),
        ("SHOW GRANTS FOR", pymysql.err.OperationalError(1044, "denied")),
        ("SHOW GRANTS", _rows(["GRANT `mon` TO `svc`@`%`"])),
        ("@@performance_schema", [{"v": 0}]),
        ("@@session.", [{"v": 1}]),
    ]
    none = FakeSession(MARIADB118, [("CURRENT_ROLE", [{"r": None}]), *base])
    assert tools.access_check(none)["roles_expanded"] == {"current_role": None}
    denied = FakeSession(MARIADB118, [("CURRENT_ROLE", [{"r": "mon"}]), *base])
    out = tools.access_check(denied)
    assert out["skipped_checks"][0]["check"] == "access_check.role_expansion"


def test_health_check_carries_access_skips():
    skip = {"check": "access_check.role_expansion", "reason": "x"}
    report = advisor.evaluate_health({"access": {"findings": [], "skipped_checks": [skip]}})
    assert skip in report["skipped_checks"]
