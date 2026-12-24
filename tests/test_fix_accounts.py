"""Accounts, grants and TLS posture: regression tests."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors.tls import loopback_only
from mcp_mysql_ops.compat import ServerInfo

from .fakes import MARIADB118, MYSQL84, FakeSession

MARIADB_COLS = ["Host", "User", "plugin", "authentication_string", "ssl_type", "is_role"]
MYSQL_COLS = ["Host", "User", "plugin", "authentication_string", "account_locked", "ssl_type"]
PRIVS = ["Select_priv", "Insert_priv", "Delete_priv", "Drop_priv", "Super_priv"]
DB_PRIVS = ["Select_priv", "Insert_priv", "Drop_priv"]
DENIED = pymysql.err.OperationalError(1142, "SELECT command denied")


def acct(user, host="%", **kw):
    row = {"User": user, "Host": host, "plugin": "ed25519", "ssl_type": "ANY", "empty_password": 0}
    row.update(dict.fromkeys(PRIVS, "N"))
    row.update(kw)
    return row


def db_row(user, db, host="%", **kw):
    return {"Db": db, "User": user, "Host": host, **dict.fromkeys(DB_PRIVS, "N"), **kw}


def session(rows, *, info=MYSQL84, db=(), db_visible=True, locks=(), secure="OFF"):
    cols = MARIADB_COLS if info.is_mariadb else MYSQL_COLS
    columns = [{"t": "user", "c": c} for c in [*cols, *PRIVS]]
    if db_visible:
        columns += [{"t": "db", "c": c} for c in ["Host", "Db", "User", *DB_PRIVS]]

    def variables(sql, args):
        data = {"require_secure_transport": secure, "default_password_lifetime": "0"}
        return [{"Variable_name": n, "Value": data[n]} for n in args]

    return FakeSession(
        info,
        [
            ("information_schema.COLUMNS", columns),
            ("FROM mysql.global_priv", locks if isinstance(locks, Exception) else list(locks)),
            ("FROM mysql.user", rows),
            ("FROM mysql.db ", list(db)),
            ("SHOW GLOBAL VARIABLES", variables),
            ("mysql.role_edges", []),
            ("mysql.default_roles", []),
        ],
    )


def by_user(res):
    return {a["User"]: a for a in res["accounts"]}


def health(res, info):
    return advisor.evaluate_health({"info": info, "users": res})


# -- database-level and global write privileges


def test_database_and_global_write_privileges_are_reported():
    rows = [acct("app"), acct("writer", Drop_priv="Y"), acct("reader"), acct("wild")]
    rows += [acct("exact"), acct("mysql.sys", "localhost"), acct("rdsadmin", Drop_priv="Y")]
    db = [
        db_row("app", "mysql", Insert_priv="Y"),
        db_row("reader", "shop", Insert_priv="Y"),
        db_row("wild", "my%", Drop_priv="Y"),
        db_row("exact", "%", Drop_priv="Y"),
        db_row("exact", "mysql", Select_priv="Y"),
        db_row("mysql.sys", "mysql", host="localhost", Insert_priv="Y"),
    ]
    got = by_user(tools.users(session(rows, db=db)))
    assert "write_on_mysql_schema" in got["app"]["flags"]
    assert got["app"]["schema_privileges"] == [{"schema": "mysql", "privileges": ["Insert"]}]
    assert "global_write_privileges" in got["writer"]["flags"]
    assert "write_on_mysql_schema" not in got["reader"]["flags"]
    assert "write_on_mysql_schema" in got["wild"]["flags"]
    assert "write_on_mysql_schema" not in got["exact"]["flags"]
    for noisy in ("mysql.sys", "rdsadmin"):
        assert got[noisy]["schema_privileges"] == []
        assert not {"write_on_mysql_schema", "global_write_privileges"} & set(got[noisy]["flags"])


@pytest.mark.parametrize("visible", [False, True])
def test_unreadable_mysql_db_is_reported_not_fatal(visible):
    s = session([acct("app")], db_visible=visible)
    if visible:  # the columns are visible but the read itself fails
        s.responses = [
            (p, DENIED if p.pattern == "FROM mysql.db " else answer) for p, answer in s.responses
        ]
    res = tools.users(s)
    assert "mysql.db not readable" in res["schema_privileges_error"]
    assert "schema_privileges" not in res["accounts"][0]


# -- MariaDB lock state


def test_mariadb_locked_accounts_come_from_global_priv():
    rows = [
        acct("mariadb.sys", "localhost", empty_password=1),
        acct("locked", empty_password=1, Super_priv="Y"),
        acct("open", empty_password=1),
    ]
    locks = [
        {"User": "mariadb.sys", "Host": "localhost", "locked": "1"},
        {"User": "locked", "Host": "%", "locked": "1"},
        {"User": "open", "Host": "%", "locked": None},
    ]
    s = session(rows, info=MARIADB118, locks=locks)
    res = tools.users(s)
    got = by_user(res)
    assert got["mariadb.sys"]["account_locked"] == "Y" and got["open"]["account_locked"] == "N"
    assert res["risky_count"] == 1
    titles = [f["title"] for f in health(res, MARIADB118)["findings"]]
    assert "Account 'open'@'%' has no password" in titles
    assert not [t for t in titles if "'locked'" in t or "mariadb.sys" in t]
    sql = s.sql_seen("global_priv")[0]
    assert "JSON_VALUE(Priv, '$.account_locked')" in sql and sql.count("Priv") == 1


def test_mariadb_without_global_priv_still_treats_mariadb_sys_as_locked():
    rows = [acct("mariadb.sys", "localhost", empty_password=1)]
    res = tools.users(session(rows, info=MARIADB118, locks=DENIED))
    assert res["risky_count"] == 0
    out = health(res, MARIADB118)
    assert not [f for f in out["findings"] if f["id"] == "account_empty_password"]
    assert "users.account_lock" in [c["check"] for c in out["skipped_checks"]]


def test_risky_count_ignores_locked_accounts():
    res = tools.users(session([acct("locked", account_locked="Y", empty_password=1)]))
    assert res["risky_count"] == 0
    assert "empty_password" in res["accounts"][0]["flags"]


# -- TLS


def test_mariadb_remote_without_tls_is_flagged():
    res = tools.users(session([acct("u", ssl_type="")], info=MARIADB118))
    assert "remote_without_tls" in res["accounts"][0]["flags"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("127.0.0.1,::1", True),
        (" localhost , 127.0.0.1", True),
        ("127.0.0.1,10.0.0.5", False),
        ("*", False),
        ("", False),
        (None, False),
    ],
)
def test_loopback_only_accepts_address_lists(value, expected):
    assert loopback_only(value) is expected


# -- findings


def test_roles_error_is_a_skipped_check():
    out = health({"accounts": [], "roles_error": "mysql.role_edges not readable: x"}, MYSQL84)
    skipped = {c["check"]: c["reason"] for c in out["skipped_checks"]}
    assert "mysql.role_edges not readable" in skipped["users.roles"]


def test_native_password_advice_follows_the_flavor():
    res = tools.users(session([acct("a", plugin="mysql_native_password")]))
    text = {}
    for info in (MYSQL84, MARIADB118):
        f = next(f for f in health(res, info)["findings"] if f["id"] == "account_native_password")
        text[info.flavor] = str(f)
    assert "caching_sha2_password" in text["mysql"] and "8.4" in text["mysql"]
    assert "ed25519" in text["mariadb"]
    assert "caching_sha2" not in text["mariadb"] and "MySQL 8" not in text["mariadb"]


# -- application schema visibility

README_GRANTS = [
    "GRANT PROCESS, REPLICATION CLIENT ON *.* TO `m`@`%`",
    "GRANT SELECT ON `performance_schema`.* TO `m`@`%`",
    "GRANT SELECT ON `mysql`.`user` TO `m`@`%`",
    "GRANT SELECT ON `sys`.* TO `m`@`%`",
]


def missing(*extra, info: ServerInfo = MYSQL84):
    grants = advisor.parse_grants([*README_GRANTS, *extra])["grants"]
    return {m["grant"]: m["degrades"] for m in advisor.assess_grants(grants, info)["missing"]}


def test_no_application_schema_grant_is_missing():
    assert "table_sizes" in missing()["SELECT ON <app_schema>.*"]
    assert "SELECT ON <app_schema>.*" in missing("GRANT USAGE ON `app`.* TO `m`@`%`")


@pytest.mark.parametrize(
    "grant",
    [
        "GRANT SELECT ON `app`.* TO `m`@`%`",
        "GRANT SELECT ON `app`.`orders` TO `m`@`%`",
        "GRANT SELECT ON *.* TO `m`@`%`",
    ],
)
def test_application_schema_grant_satisfies(grant):
    assert missing(grant) == {}
