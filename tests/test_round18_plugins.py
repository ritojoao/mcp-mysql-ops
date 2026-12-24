"""Round 18: plugin_review collector and the plugin rules inside config_review."""

from __future__ import annotations

import pymysql

from mcp_mysql_ops.collectors.plugins import plugin_review
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.rules import catalog
from tests.fakes import FakeSession

MYSQL57 = ServerInfo("mysql", (5, 7, 44), "5.7.44")
MYSQL84 = ServerInfo("mysql", (8, 4, 0), "8.4.0")
MARIADB106 = ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB")

PLUGIN_CODES = {
    "audit_plugin_missing",
    "password_validation_missing",
    "plugin_deprecated",
    "plugin_not_active",
}


def plug(name, status="ACTIVE", library=None):
    return {"name": name, "status": status, "type": "X", "library": library}


def probe(have):
    """Answer the zero-row column probe like the server: unknown column raises 1054."""

    def answer(sql, args):
        col = sql.split()[1]
        return [] if col in have else pymysql.err.OperationalError(1054, f"Unknown column '{col}'")

    return answer


def session(info, plugins, components=None, superusers=0, user_error=None, user_cols=(), locked=0):
    responses = [
        (r"information_schema\.PLUGINS", plugins),
        (r"mysql\.component", components if components is not None else []),
        (r"LIMIT 0", probe(user_cols)),
        (r"FROM mysql\.global_priv", [{"n": locked}]),
        (
            r"FROM mysql\.user",
            user_error or [{"n": superusers}],
        ),
        (r"SELECT @@", [{}]),
    ]
    return FakeSession(info, responses)


def found(info, plugins, **kw):
    s = session(info, plugins, **kw)
    return {f["id"]: f for f in _findings(s)}, s


def _findings(s):
    from mcp_mysql_ops import advisor

    inv = plugin_review(s)
    return advisor.review_config({}, {}, s.info, 10**8, None, None, None, inv)


def test_mysql57_no_validation_no_audit_with_remote_superusers():
    out, _ = found(MYSQL57, [plug("InnoDB"), plug("MyISAM")], superusers=1)
    assert {"audit_plugin_missing", "password_validation_missing"} <= set(out)
    assert out["audit_plugin_missing"]["severity"] == "info"
    assert "plugin_deprecated" not in out and "plugin_not_active" not in out


def test_mysql57_validate_password_plugin_and_audit_present():
    plugins = [
        plug("InnoDB"),
        plug("validate_password", library="validate_password.so"),
        plug("audit_log", library="audit_log.so"),
    ]
    out, _ = found(MYSQL57, plugins, superusers=2)
    assert not PLUGIN_CODES & set(out)


def test_mysql84_native_password_active_and_components():
    plugins = [plug("InnoDB"), plug("mysql_native_password")]
    out, _ = found(MYSQL84, plugins, components=[], superusers=3)
    assert out["plugin_deprecated"]["detail"].startswith("mysql_native_password")
    assert out["audit_plugin_missing"]["severity"] == "warning"
    assert "password_validation_missing" in out


def test_mysql84_validate_password_component_counts():
    comps = [
        {"urn": "file://component_validate_password"},
        {"urn": "file://component_audit_log_filter"},
    ]
    out, _ = found(MYSQL84, [plug("InnoDB")], components=comps, superusers=5)
    assert not PLUGIN_CODES & set(out)


def test_mysql84_components_unreadable_skips_component_dependent_rules():
    s = session(MYSQL84, [plug("InnoDB")], components=pymysql.err.OperationalError(1142, "denied"))
    inv = plugin_review(s)
    assert inv["components"] is None and "components" in inv["errors"]
    from mcp_mysql_ops import advisor

    out = {f["id"] for f in advisor.review_config({}, {}, MYSQL84, 10**8, None, None, None, inv)}
    assert "password_validation_missing" not in out
    assert "audit_plugin_missing" not in out


def test_mariadb106_shapes():
    plugins = [
        plug("InnoDB"),
        plug("mysql_old_password"),
        plug("QUERY_CACHE_INFO"),
        plug("server_audit", "DISABLED", "server_audit.so"),
    ]
    out, _ = found(MARIADB106, plugins, superusers=1)
    assert "mysql_old_password" in out["plugin_deprecated"]["detail"]
    assert "QUERY_CACHE_INFO" in out["plugin_deprecated"]["detail"]
    assert "server_audit (DISABLED)" in out["plugin_not_active"]["detail"]
    assert "audit_plugin_missing" in out  # the only audit plugin is not ACTIVE
    assert "simple_password_check" in out["password_validation_missing"]["recommendation"]


def test_mariadb_password_check_plugin_quiet():
    plugins = [plug("InnoDB"), plug("simple_password_check", library="simple_password_check.so")]
    out, _ = found(MARIADB106, plugins)
    assert "password_validation_missing" not in out


def test_builtin_disabled_plugin_is_not_flagged():
    out, _ = found(MARIADB106, [plug("InnoDB"), plug("FEDERATED", "DISABLED")])
    assert "plugin_not_active" not in out


def test_no_remote_superusers_no_audit_finding():
    out, _ = found(MYSQL57, [plug("InnoDB")], superusers=0)
    assert "audit_plugin_missing" not in out


def _count_sql(s):
    return next(q for q, _ in s.queries if q.startswith("SELECT COUNT"))


def test_locked_accounts_and_roles_are_excluded_when_columns_exist():
    s = session(MYSQL84, [plug("InnoDB")], user_cols=["account_locked"])
    plugin_review(s)
    sql = _count_sql(s)
    assert "account_locked <> 'Y'" in sql and "is_role" not in sql  # MySQL 8 has no is_role
    s = session(MARIADB106, [plug("InnoDB")], user_cols=["account_locked", "is_role"])
    plugin_review(s)
    sql = _count_sql(s)
    assert "account_locked <> 'Y'" in sql and "is_role <> 'Y'" in sql


def test_only_locked_superuser_gives_zero_and_no_audit_finding():
    # the server applies the filter; the fake answers 1 without it and 0 with it
    def count(sql, args):
        return [{"n": 0 if "account_locked <> 'Y'" in sql else 1}]

    s = FakeSession(
        MYSQL84,
        [
            (r"information_schema\.PLUGINS", [plug("InnoDB")]),
            (r"mysql\.component", []),
            (r"LIMIT 0", probe(["account_locked"])),
            (r"FROM mysql\.user", count),
            (r"SELECT @@", [{}]),
        ],
    )
    inv = plugin_review(s)
    assert inv["remote_superusers"] == 0
    assert "audit_plugin_missing" not in {f["id"] for f in _findings(s)}


def test_old_server_without_columns_keeps_plain_query():
    s = session(MYSQL57, [plug("InnoDB")], superusers=2)
    assert plugin_review(s)["remote_superusers"] == 2
    sql = _count_sql(s)
    assert "account_locked" not in sql and "is_role" not in sql


def test_collector_fails_soft():
    s = FakeSession(
        MYSQL84,
        [
            (r"information_schema\.PLUGINS", pymysql.err.OperationalError(1227, "denied")),
            (r"mysql\.component", pymysql.err.OperationalError(1142, "denied")),
            (r"LIMIT 0", pymysql.err.OperationalError(1142, "denied")),
            (r"FROM mysql\.user", pymysql.err.OperationalError(1142, "denied")),
        ],
    )
    inv = plugin_review(s)
    assert inv["available"] is False and inv["plugins"] == []
    assert set(inv["errors"]) == {"plugins", "components", "remote_superusers"}
    from mcp_mysql_ops import advisor

    out = {f["id"] for f in advisor.review_config({}, {}, MYSQL84, 10**8, None, None, None, inv)}
    assert not PLUGIN_CODES & out


def test_rules_skipped_without_inventory():
    from mcp_mysql_ops import advisor

    out = {f["id"] for f in advisor.review_config({}, {}, MYSQL84, 10**8)}
    assert not PLUGIN_CODES & out


def test_collector_is_read_only():
    s = session(MYSQL84, [plug("InnoDB")])
    plugin_review(s)
    assert s.set_statements == []
    assert all(q.lstrip().upper().startswith("SELECT") for q, _ in s.queries)


def test_catalog_entries_have_verify_query():
    for code in PLUGIN_CODES:
        entry = catalog.CATALOG[code]
        assert entry["verify"].startswith("SELECT"), code
