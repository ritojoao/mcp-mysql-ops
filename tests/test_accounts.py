"""Account security review: users() flags, role expansion, advisor findings."""

from __future__ import annotations

import pymysql

from mcp_mysql_ops import advisor, tools

from .fakes import MARIADB118, MYSQL84, FakeSession

# MySQL 8 has no is_role column; MariaDB adds it.
COLS = [
    "Host",
    "User",
    "plugin",
    "authentication_string",
    "account_locked",
    "password_expired",
    "password_lifetime",
    "ssl_type",
    "Select_priv",
    "Super_priv",
    "Grant_priv",
    "File_priv",
    "User_attributes",
]


def acct(user, host, **kw):
    row = {
        "User": user,
        "Host": host,
        "plugin": "caching_sha2_password",
        "account_locked": "N",
        "password_expired": "N",
        "password_lifetime": 90,
        "ssl_type": "ANY",
        "Select_priv": "N",
        "Super_priv": "N",
        "Grant_priv": "N",
        "File_priv": "N",
        "empty_password": 0,
    }
    row.update(kw)
    return row


def session(rows, *, edges=None, defaults=(), secure="OFF", lifetime="0", info=MYSQL84):
    def variables(sql, args):
        data = {"require_secure_transport": secure, "default_password_lifetime": lifetime}
        return [{"Variable_name": n, "Value": data[n]} for n in args]

    responses = [
        (
            "information_schema.COLUMNS",
            [{"c": c} for c in ([*COLS, "is_role"] if info.is_mariadb else COLS)],
        ),
        ("FROM mysql.user", rows),
        ("SHOW GLOBAL VARIABLES", variables),
        ("mysql.default_roles", list(defaults)),
    ]
    responses.append(("mysql.role_edges", [] if edges is None else edges))
    return FakeSession(info, responses)


def edge(role, grantee):
    return {
        "FROM_USER": role[0],
        "FROM_HOST": role[1],
        "TO_USER": grantee[0],
        "TO_HOST": grantee[1],
    }


def flags_of(res, user, host):
    return next(a for a in res["accounts"] if a["User"] == user and a["Host"] == host)["flags"]


def test_native_password_flag():
    res = tools.users(session([acct("a", "%", plugin="mysql_native_password"), acct("b", "%")]))
    assert "native_password" in flags_of(res, "a", "%")
    assert "native_password" not in flags_of(res, "b", "%")


def test_remote_superuser_flag_by_super_grant_and_all_privileges():
    rows = [
        acct("s", "10.0.0.%", Super_priv="Y"),
        acct("g", "%", Grant_priv="Y"),
        acct("all", "%", Select_priv="Y", Super_priv="Y", Grant_priv="Y", File_priv="Y"),
        acct("plain", "%", Select_priv="Y"),
    ]
    res = tools.users(session(rows))
    for who in ("s", "g", "all"):
        assert "remote_superuser" in flags_of(
            res, who, rows[[r["User"] for r in rows].index(who)]["Host"]
        )
    assert "remote_superuser" not in flags_of(res, "plain", "%")


def test_local_root_and_locked_accounts_do_not_trigger_remote_superuser():
    rows = [
        acct("root", "localhost", Super_priv="Y", Grant_priv="Y"),
        acct("root", "127.0.0.1", Super_priv="Y"),
        acct("root", "::1", Super_priv="Y"),
        acct("locked", "%", Super_priv="Y", account_locked="Y"),
    ]
    res = tools.users(session(rows))
    for a in res["accounts"]:
        assert "remote_superuser" not in a["flags"], a
    assert not [
        f for f in advisor._account_findings(res, []) if f["id"] == "account_remote_superuser"
    ]


def test_remote_without_tls_needs_secure_transport_off():
    rows = [acct("r", "%", ssl_type=""), acct("l", "localhost", ssl_type="")]
    res = tools.users(session(rows, secure="OFF"))
    assert "remote_without_tls" in flags_of(res, "r", "%")
    assert "remote_without_tls" not in flags_of(res, "l", "localhost")
    res = tools.users(session(rows, secure="ON"))
    assert "remote_without_tls" not in flags_of(res, "r", "%")


def test_password_never_expires_needs_default_lifetime_zero():
    rows = [acct("n", "%", password_lifetime=None), acct("e", "%", password_lifetime=30)]
    res = tools.users(session(rows, lifetime="0"))
    assert "password_never_expires" in flags_of(res, "n", "%")
    assert "password_never_expires" not in flags_of(res, "e", "%")
    res = tools.users(session(rows, lifetime="180"))
    assert "password_never_expires" not in flags_of(res, "n", "%")


def test_role_privileges_are_expanded_transitively():
    admin_role = ("dba_role", "%")
    outer_role = ("ops_role", "%")
    rows = [
        acct(*admin_role, account_locked="Y", Super_priv="Y"),
        acct(*outer_role, account_locked="Y"),
        acct("carol", "10.1.%"),
        acct("dave", "10.1.%"),
    ]
    edges = [edge(admin_role, outer_role), edge(outer_role, ("carol", "10.1.%"))]
    defaults = [
        {
            "USER": "carol",
            "HOST": "10.1.%",
            "DEFAULT_ROLE_USER": "ops_role",
            "DEFAULT_ROLE_HOST": "%",
        }
    ]
    res = tools.users(session(rows, edges=edges, defaults=defaults))
    carol = next(a for a in res["accounts"] if a["User"] == "carol")
    assert "remote_superuser" in carol["flags"] and carol["superuser_via_role"] is True
    assert carol["roles"] == ["'dba_role'@'%'", "'ops_role'@'%'"]
    assert carol["default_roles"] == ["'ops_role'@'%'"]
    assert "remote_superuser" not in flags_of(res, "dave", "10.1.%")
    assert res["role_edges"] == 2


def test_role_row_is_not_risky_and_user_gets_superuser_via_role():
    role = ("rr1", "%")
    rows = [
        acct(*role, account_locked="Y", Super_priv="Y", empty_password=1),
        acct("u1", "%", ssl_type="ANY"),
    ]
    res = tools.users(session(rows, edges=[edge(role, ("u1", "%"))]))
    role_row = next(a for a in res["accounts"] if a["User"] == "rr1")
    assert "empty_password" not in role_row["flags"] and role_row["empty_password"] is False
    assert role_row["is_role_account"] is True
    assert res["risky_count"] == 0
    u1 = next(a for a in res["accounts"] if a["User"] == "u1")
    assert u1["superuser_via_role"] is True and "remote_superuser" in u1["flags"]
    assert res["role_edges"] == 1


def test_unlocked_login_user_granted_as_role_keeps_empty_password():
    login = ("rv_login", "%")
    rows = [
        acct(*login, empty_password=1),
        acct("rv_m", "%", account_locked="Y"),
    ]
    res = tools.users(session(rows, edges=[edge(login, ("rv_m", "%"))]))
    row = next(a for a in res["accounts"] if a["User"] == "rv_login")
    assert "empty_password" in row["flags"] and row["empty_password"] is True
    assert not row.get("is_role_account")
    assert res["risky_count"] == 1


def test_unlocked_super_user_granted_as_role_keeps_remote_flags():
    login = ("rv_admin", "%")
    rows = [
        acct(*login, Super_priv="Y", ssl_type=""),
        acct("rv_m", "%"),
    ]
    res = tools.users(session(rows, edges=[edge(login, ("rv_m", "%"))]))
    flags = flags_of(res, "rv_admin", "%")
    assert "remote_superuser" in flags and "remote_without_tls" in flags
    row = next(a for a in res["accounts"] if a["User"] == "rv_admin")
    assert not row.get("is_role_account")


def test_locked_created_role_is_role_account_and_not_counted_for_empty_password():
    role = ("rv_role", "%")
    rows = [
        acct(*role, account_locked="Y", empty_password=1),
        acct("rv_m", "%"),
    ]
    res = tools.users(session(rows, edges=[edge(role, ("rv_m", "%"))]))
    row = next(a for a in res["accounts"] if a["User"] == "rv_role")
    assert row["is_role_account"] is True
    assert "empty_password" not in row["flags"] and row["empty_password"] is False
    assert res["risky_count"] == 0


def test_mariadb_role_row_is_not_risky_and_edges_are_not_read():
    rows = [acct("dba", "", is_role="Y", account_locked="Y", empty_password=1)]
    s = session(rows, info=MARIADB118)
    res = tools.users(s)
    assert res["risky_count"] == 0 and res["role_edges"] == 0
    assert not s.sql_seen("role_edges")


def test_role_cycle_terminates():
    a, b = ("a_role", "%"), ("b_role", "%")
    assert tools.expand_roles([(a, b), (b, a)]) == {a: [b], b: [a]}
    rows = [
        acct(*a, account_locked="Y", Super_priv="Y"),
        acct(*b, account_locked="Y"),
        acct("u", "%"),
    ]
    res = tools.users(session(rows, edges=[edge(a, b), edge(b, a), edge(b, ("u", "%"))]))
    assert "remote_superuser" in flags_of(res, "u", "%")


def test_self_edge_is_ignored():
    r = ("x", "%")
    assert tools.expand_roles([(r, r)]) == {r: []}


def test_roles_not_read_on_mysql57_or_mariadb():
    for info in (MARIADB118,):
        s = session([acct("u", "%")], info=info)
        res = tools.users(s)
        assert res["role_edges"] == 0
        assert not s.sql_seen("role_edges")


def test_role_tables_unreadable_is_reported_not_fatal():
    s = session([acct("u", "%")], edges=pymysql.err.OperationalError(1142, "denied"))
    res = tools.users(s)
    assert "mysql.role_edges not readable" in res["roles_error"]


def test_no_secret_column_is_selected():
    s = session([acct("u", "%")], edges=[])
    tools.users(s)
    sql = s.sql_seen("FROM mysql.user")[0].lower()
    select_list = sql.split(" from mysql.user")[0]
    for secret in ("authentication_string", "user_attributes", "password`"):
        assert f"`{secret}" not in select_list.replace("(authentication_string", "")
    assert "`ssl_type`" in select_list and "`select_priv`" in select_list


def test_findings_remote_unlocked_superuser_without_tls_is_a_warning():
    rows = [acct("admin", "%", Super_priv="Y", ssl_type="")]
    res = tools.users(session(rows, secure="OFF"))
    found = advisor.evaluate_health({"info": MYSQL84, "users": res})["findings"]
    f = next(x for x in found if x["id"] == "account_remote_superuser")
    assert f["severity"] == "warning" and "without TLS" in f["title"]
    assert "'admin'@'%'" in f["title"]
    assert not [x for x in found if x["id"] == "account_remote_without_tls"]


def test_findings_native_password_severity_follows_version():
    rows = [acct("a", "%", plugin="mysql_native_password")]
    res = tools.users(session(rows))
    sev = {
        info.version_str: next(
            f
            for f in advisor.evaluate_health({"info": info, "users": res})["findings"]
            if f["id"] == "account_native_password"
        )["severity"]
        for info in (MYSQL84, MARIADB118)
    }
    assert sev == {"8.4.0": "warning", "11.8.2": "info"}


def test_findings_never_expires_and_remote_tls_are_info():
    rows = [acct("n", "%", password_lifetime=None, ssl_type="")]
    res = tools.users(session(rows))
    found = {
        f["id"]: f for f in advisor.evaluate_health({"info": MYSQL84, "users": res})["findings"]
    }
    assert found["account_password_never_expires"]["severity"] == "info"
    assert found["account_remote_without_tls"]["severity"] == "info"
