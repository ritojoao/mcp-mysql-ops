"""Round 15/16 integration: role expansion in access_check, semi-sync, platform, slow_log."""

from __future__ import annotations

import json

import pytest

from mcp_mysql_ops import server, tools
from mcp_mysql_ops.db import Settings

from .conftest import HOST, PORT, ROOT_PASSWORD

pytestmark = pytest.mark.integration

ROLE = "r15_role"
USER = "r15_user"
PASSWORD = "r15-test-only"


def _is_mariadb(root) -> bool:
    with root.cursor() as c:
        c.execute("SELECT VERSION() AS v")
        return "mariadb" in c.fetchone()["v"].lower()


def _drop(root) -> None:
    with root.cursor() as c:
        c.execute(f"DROP USER IF EXISTS '{USER}'@'%'")
        c.execute(f"DROP ROLE IF EXISTS '{ROLE}'")


def _run(settings: Settings, fn, **kw):
    server.set_settings(settings)
    try:
        return server.run(fn, **kw)
    finally:
        server.set_settings(None)


@pytest.fixture
def role_user(root):
    """A user whose only privilege comes from a default role (SELECT ON mysql.*)."""
    maria = _is_mariadb(root)
    with root.cursor() as c:
        c.execute("SELECT VERSION() AS v")
        raw = str(c.fetchone()["v"])
    if not maria and raw.startswith("5."):
        pytest.skip("roles need MySQL 8.0+")
    _drop(root)
    try:
        with root.cursor() as c:
            c.execute(f"CREATE ROLE '{ROLE}'")
            c.execute(f"GRANT SELECT ON mysql.* TO '{ROLE}'")
            c.execute(f"CREATE USER '{USER}'@'%' IDENTIFIED BY '{PASSWORD}'")
            c.execute(f"GRANT '{ROLE}' TO '{USER}'@'%'")
            if maria:
                c.execute(f"SET DEFAULT ROLE '{ROLE}' FOR '{USER}'@'%'")
            else:
                c.execute(f"SET DEFAULT ROLE '{ROLE}' TO '{USER}'@'%'")
        yield Settings(host=HOST, port=PORT, user=USER, password=PASSWORD)
    finally:
        _drop(root)


def test_access_check_expands_default_role(root, role_user):
    out = _run(role_user, tools.access_check)
    assert out["roles"], "the account holds a role"
    blob = json.dumps(out, default=str)
    assert "not expanded" not in blob
    statements = out["grant_statements"]
    assert any("SELECT" in g and "`mysql`.*" in g for g in statements), statements
    if _is_mariadb(root):
        assert out["roles_expanded"]["current_role"] == ROLE
        assert not any(
            c["check"] == "access_check.role_expansion" for c in out.get("skipped_checks", [])
        )
    else:
        assert out["roles_expanded"]["default_roles"] == [f"'{ROLE}'@'%'"]
        assert f"'{ROLE}'@'%'" in out["roles_expanded"]["effective_roles"]
        assert "skipped_checks" not in out or not any(
            c["check"] == "access_check.role_expansion" for c in out["skipped_checks"]
        )
    # the role privilege is visible to the grant assessment: SELECT on mysql.* is not excess
    assert "errors" not in out


def test_users_expands_roles_and_ignores_role_rows(root, role_user):
    """users() sees role edges without an is_role column and does not flag the role row."""
    maria = _is_mariadb(root)
    with root.cursor() as c:
        c.execute(f"GRANT SUPER ON *.* TO '{ROLE}'")
    out = _run(Settings(host=HOST, port=PORT, user="root", password=ROOT_PASSWORD), tools.users)
    by_name = {a["User"]: a for a in out["accounts"]}
    role_row = by_name[ROLE]
    assert "empty_password" not in role_row["flags"]
    if maria:
        return  # role expansion reads mysql.role_edges, which MariaDB does not have
    assert out["role_edges"] >= 1
    acct = by_name[USER]
    assert acct["roles"] == [f"'{ROLE}'@'%'"]
    assert acct["superuser_via_role"] is True
    assert "remote_superuser" in acct["flags"]


LOGIN = "r15_login"
SUPER = "r15_superlogin"
HOLDER = "r15_holder"


@pytest.fixture
def granted_accounts(root):
    """Login accounts granted to another account as roles, plus a locked CREATE ROLE role."""
    if _is_mariadb(root):
        pytest.skip("role_edges is MySQL 8 only")
    with root.cursor() as c:
        c.execute("SELECT VERSION() AS v")
        if str(c.fetchone()["v"]).startswith("5."):
            pytest.skip("roles need MySQL 8.0+")
    names = (LOGIN, SUPER, HOLDER)

    def clean() -> None:
        with root.cursor() as c:
            for n in names:
                c.execute(f"DROP USER IF EXISTS '{n}'@'%'")
            c.execute(f"DROP ROLE IF EXISTS '{ROLE}'")

    clean()
    try:
        with root.cursor() as c:
            c.execute(f"CREATE USER '{LOGIN}'@'%' IDENTIFIED BY ''")
            c.execute(f"CREATE USER '{SUPER}'@'%' IDENTIFIED BY 'x-test-only'")
            c.execute(f"GRANT SUPER ON *.* TO '{SUPER}'@'%'")
            c.execute(f"CREATE ROLE '{ROLE}'")
            c.execute(f"CREATE USER '{HOLDER}'@'%' ACCOUNT LOCK")
            for n in (LOGIN, SUPER, ROLE):
                c.execute(f"GRANT '{n}' TO '{HOLDER}'@'%'")
        yield
    finally:
        clean()


def test_users_unlocked_login_granted_as_role_keeps_risk(root, granted_accounts):
    out = _run(Settings(host=HOST, port=PORT, user="root", password=ROOT_PASSWORD), tools.users)
    by_name = {a["User"]: a for a in out["accounts"]}
    login = by_name[LOGIN]
    assert "empty_password" in login["flags"] and login["empty_password"] is True
    assert not login.get("is_role_account")
    assert out["risky_count"] >= 1
    sup = by_name[SUPER]
    assert "remote_superuser" in sup["flags"]
    assert not sup.get("is_role_account")


def test_users_locked_created_role_is_role_account(root, granted_accounts):
    out = _run(Settings(host=HOST, port=PORT, user="root", password=ROOT_PASSWORD), tools.users)
    role_row = {a["User"]: a for a in out["accounts"]}[ROLE]
    assert role_row["is_role_account"] is True
    assert "empty_password" not in role_row["flags"]


def test_role_cleanup_leaves_nothing(root):
    with root.cursor() as c:
        c.execute("SELECT COUNT(*) AS n FROM mysql.user WHERE user IN (%s, %s)", (USER, ROLE))
        assert c.fetchone()["n"] == 0


def test_semi_sync_disabled_without_plugin(root_settings, replica_settings):
    for settings in (root_settings, replica_settings):
        if settings is None:
            continue
        out = _run(settings, tools.replication_status)
        assert out["semi_sync"]["enabled"] is False
        assert "semi_sync" not in (out.get("errors") or {})
        assert not [
            f for f in out.get("findings", []) if str(f.get("id", "")).startswith("semi_sync")
        ]


def test_platform_is_not_detected_on_local_containers(root_settings):
    info = _run(root_settings, tools.server_info)
    assert info["platform"]["name"] is None and info["platform"]["managed"] is False
    cfg = _run(root_settings, tools.config_review)
    assert cfg["platform"]["name"] is None and cfg["platform"]["managed"] is False


def test_slow_log_fail_soft_when_log_output_is_file(root_settings, monitor_settings, root):
    """scripts/test-docker.sh logs to TABLE, so test setup (root, not the product) flips
    log_output to FILE and restores it; the tool itself issues no SET."""
    with root.cursor() as c:
        c.execute("SELECT @@global.log_output AS o")
        original = str(c.fetchone()["o"])
    try:
        with root.cursor() as c:
            c.execute("SET GLOBAL log_output = 'FILE'")
            c.execute("SELECT @@global.log_output AS o, @@global.slow_query_log AS s")
            row = c.fetchone()
        for settings in (root_settings, monitor_settings):
            out = _run(settings, tools.slow_log, limit=5)
            assert out["available"] is False
            assert out["reason"] and out["advice"]
            assert "slow_query_log" in out["advice"] and "log_output" in out["advice"]
        with root.cursor() as c:  # nothing was changed by the tool
            c.execute("SELECT @@global.log_output AS o, @@global.slow_query_log AS s")
            assert c.fetchone() == row
    finally:
        with root.cursor() as c:
            c.execute(f"SET GLOBAL log_output = '{original}'")


def test_slow_log_health_check_section_fail_soft(root_settings):
    report = _run(root_settings, tools.health_check, sections=["slow_log"])
    assert "slow_log" in report["timings"]
    assert not any(
        c["reason"] == "not requested" and c["check"] == "slow_log"
        for c in report["skipped_checks"]
    )


def test_slow_log_select_runs_on_the_real_table(root_settings):
    """Executes the real SELECT on the real mysql.slow_log without changing any variable:
    only the variable probe is stubbed so the collector believes the log goes to TABLE."""
    from mcp_mysql_ops.collectors import queries as cq
    from mcp_mysql_ops.db import open_session

    with open_session(root_settings) as s:
        real_one = s.one

        def one(sql, args=None):
            if "@@global.log_output" in sql:
                return {"log_output": "TABLE", "slow_query_log": "ON", "long_query_time": "10"}
            return real_one(sql, args)

        s.one = one  # type: ignore[method-assign]
        out = cq.slow_log(s, limit=5, since_minutes=5, min_seconds=0.5)
    assert out["available"] is True, out
    assert isinstance(out["entries"], list) and isinstance(out["statements"], list)
