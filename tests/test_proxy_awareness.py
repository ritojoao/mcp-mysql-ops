"""ProxySQL / MaxScale / MySQL Router awareness in client_activity and failover_readiness."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.collectors import failover
from mcp_mysql_ops.rules import catalog
from mcp_mysql_ops.rules.accounts import client_findings

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession
from .test_failover_readiness import _res

PROXY = "10.0.0.50"


def _acct(user, host, cur, total=100):
    return {"user": user, "host": host, "current_connections": cur, "total_connections": total}


def _host(ip, errors, blocked=0):
    return {
        "ip": ip,
        "host": None,
        "host_validated": 1,
        "connect_errors": errors,
        "host_blocked_errors": blocked,
        "authentication_errors": 0,
        "first_error_seen": None,
        "last_error_seen": None,
    }


def _attr(host, value, attr="program_name", user="app"):
    return {"user": user, "host": host, "attr": attr, "value": value}


def _session(info, accounts, hosts=(), attrs=(), attr_error=None):
    return FakeSession(
        info,
        [
            ("@@performance_schema", [{"v": "1"}]),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "max_connect_errors", "Value": "100"}]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Connections", "Value": "10"}]),
            ("performance_schema.accounts", list(accounts)),
            ("performance_schema.host_cache", list(hosts)),
            ("performance_schema.status_by_account", []),
            ("session_connect_attrs", attr_error if attr_error else list(attrs)),
        ],
    )


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB118], ids=["5.7", "8.4", "mariadb"])
def test_proxy_detected_from_connect_attrs(info):
    s = _session(
        info,
        [_acct("app", PROXY, 40), _acct("bi", "10.0.0.9", 10)],
        [_host(PROXY, 100, blocked=3)],
        [_attr(PROXY, "proxysql"), _attr(PROXY, "ProxySQL-2.6", "_client_name")],
    )
    res = tools.client_activity(s)
    p = res["proxy_in_path"]
    assert p["detected"] is True
    assert p["proxies"][0]["name"] == "ProxySQL" and p["proxies"][0]["host"] == PROXY
    assert p["proxies"][0]["current_connections"] == 40 and p["proxies"][0]["share_pct"] == 80.0
    assert res["accounts"][0]["via_proxy"] == "ProxySQL" and "via_proxy" not in res["accounts"][1]
    assert (
        res["hosts"][0]["proxy"] == "ProxySQL" and "not the real client" in res["hosts"][0]["hint"]
    )
    assert "proxy_in_path" not in {c["check"] for c in res["skipped_checks"]}
    findings = client_findings(res, [])
    by_id = {f["id"]: f for f in findings}
    assert "client_proxy_in_path" in by_id and by_id["client_proxy_in_path"]["severity"] == "info"
    blocked = by_id["client_host_blocked"]
    assert (
        "ProxySQL proxy" in blocked["detail"] and "proxy, not the real client" in blocked["detail"]
    )
    dom = by_id["client_account_dominant"]
    assert "via ProxySQL" in dom["title"]


def test_proxy_detected_from_account_names_without_attrs():
    s = _session(
        MYSQL84,
        [_acct("maxscale_mon", "10.1.1.1", 2), _acct("app", "10.1.1.1", 5), _acct("x", "h", 1)],
    )
    p = tools.client_activity(s)["proxy_in_path"]
    assert p["detected"] and p["proxies"][0]["name"] == "MaxScale"
    assert p["proxies"][0]["evidence"] == ["account user name"]


def test_router_and_haproxy_host_names():
    s = _session(
        MYSQL84,
        [_acct("app", "mysqlrouter-1.lan", 5), _acct("app", "haproxy.lan", 5)],
    )
    names = {p["name"] for p in tools.client_activity(s)["proxy_in_path"]["proxies"]}
    assert names == {"MySQL Router", "HAProxy"}


def test_no_proxy_means_no_signal_and_unchanged_findings():
    s = _session(MYSQL84, [_acct("app", "10.0.0.5", 20)], [_host("10.0.0.5", 100, blocked=1)])
    res = tools.client_activity(s)
    assert res["proxy_in_path"] == {"detected": False, "proxies": []}
    assert "proxy" not in res["hosts"][0]
    ids = {f["id"] for f in client_findings(res, [])}
    assert "client_proxy_in_path" not in ids and "client_host_blocked" in ids


@pytest.mark.parametrize(
    "err",
    [
        pymysql.err.OperationalError(1142, "SELECT command denied"),
        pymysql.err.ProgrammingError(1146, "no table"),
    ],
)
def test_connect_attrs_unreadable_is_fail_soft(err):
    s = _session(MARIADB118, [_acct("app", "h", 1)], attr_error=err)
    res = tools.client_activity(s)
    assert res["proxy_in_path"]["detected"] is False
    skipped = {c["check"]: c["reason"] for c in res["skipped_checks"]}
    assert "session_connect_attrs not readable" in skipped["proxy_in_path"]
    assert res["accounts"][0]["user"] == "app"


def test_performance_schema_off_reports_no_proxy_signal():
    s = FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"v": "0"}]),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "max_connect_errors", "Value": "100"}]),
            ("SHOW GLOBAL STATUS", []),
        ],
    )
    res = tools.client_activity(s)
    assert res["proxy_in_path"]["detected"] is False and not s.sql_seen("session_connect_attrs")


def test_session_connect_attrs_query_is_a_plain_select():
    s = _session(MYSQL84, [], attrs=[])
    tools.client_activity(s)
    (sql,) = s.sql_seen("session_connect_attrs")
    assert sql.lstrip().upper().startswith("SELECT")


def test_new_codes_are_in_the_catalog():
    for code in ("client_proxy_in_path", "failover_proxy_in_path"):
        assert catalog.known_code(code)
        assert catalog.explain(code)["default_severity"] == "info"


# --- failover_readiness --------------------------------------------------------------------


@pytest.fixture
def _patch(monkeypatch):
    monkeypatch.setattr(failover, "_processlist_table", lambda s: "information_schema.PROCESSLIST")


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB118], ids=["5.7", "8.4", "mariadb"])
def test_failover_notes_the_proxy(monkeypatch, _patch, info):
    res = _res()
    monkeypatch.setattr(failover, "replication_status", lambda s, include_raw=False: res)
    s = FakeSession(info, [("session_connect_attrs", [_attr(PROXY, "mysqlrouter")])])
    out = tools.failover_readiness(s)
    assert (
        out["proxy_in_path"]["detected"]
        and out["proxy_in_path"]["proxies"][0]["name"] == "MySQL Router"
    )
    assert "must also update the proxy" in out["note"]
    assert "failover_proxy_in_path" in {f["id"] for f in out["findings"]}


def test_failover_without_proxy_has_no_proxy_finding(monkeypatch, _patch):
    res = _res()
    monkeypatch.setattr(failover, "replication_status", lambda s, include_raw=False: res)
    out = tools.failover_readiness(FakeSession(MYSQL84, []))
    assert out["proxy_in_path"] == {"detected": False, "proxies": []}
    assert "failover_proxy_in_path" not in {f["id"] for f in out["findings"]}
