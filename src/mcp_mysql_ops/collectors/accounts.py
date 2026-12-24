"""Accounts, role expansion, access_check and performance_schema readiness."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

import pymysql

from .. import advisor
from ..db import Session
from ..rules.accounts import PROVIDER_ACCOUNTS
from ._common import _num, _record, _unavailable
from .roles import (
    MAX_USING_ROLES,
    default_roles_of,
    expand_roles,
    quote_account,
    quote_ident,
    read_role_graph,
    roles_reachable,
    split_current_user,
)

_SECRET_COLUMNS = {"password", "authentication_string", "user_attributes", "priv"}
_SYSTEM_ACCOUNTS = frozenset({"mysql.sys", "mysql.session", "mysql.infoschema", "mariadb.sys"})
_WRITE_PRIVS = frozenset(
    f"{name}_priv"
    for name in (
        "Insert", "Update", "Delete", "Create", "Drop", "Alter", "Index", "Create_view",
        "Create_routine", "Alter_routine", "Event", "Trigger", "Delete_history",
    )
)  # fmt: skip
DB_PRIVILEGE_LIMIT = 5000  # mysql.db rows read


def users(s: Session) -> dict[str, Any]:
    columns = s.all(
        """SELECT TABLE_NAME AS t, COLUMN_NAME AS c FROM information_schema.COLUMNS
           WHERE TABLE_SCHEMA = 'mysql' AND TABLE_NAME IN ('user', 'db')
           ORDER BY TABLE_NAME, ORDINAL_POSITION"""
    )
    cols = [r["c"] for r in columns if r.get("t") != "db"]
    db_cols = [r["c"] for r in columns if r.get("t") == "db"]
    if not cols:
        return _unavailable("cannot read mysql.user columns (needs SELECT on mysql.user)")
    shown = [
        c
        for c in cols
        if c.lower() not in _SECRET_COLUMNS
        and (
            c in ("User", "Host", "plugin", "account_locked", "password_expired", "is_role")
            or c in ("password_last_changed", "password_lifetime", "max_connections", "ssl_type")
            or c in ("Super_priv", "Grant_priv", "File_priv", "Shutdown_priv", "Process_priv")
            or c in ("Repl_slave_priv", "Create_user_priv")
        )
    ]
    # every *_priv flag is read to tell "all global privileges"; none is echoed unless in `shown`
    privs = [c for c in cols if c.endswith("_priv") and c not in shown]
    keep = shown + privs
    select = ", ".join(f"`{c}`" for c in keep)
    empty_pw = (
        "(authentication_string = '' AND plugin IN "
        "('', 'mysql_native_password', 'caching_sha2_password', 'sha256_password'))"
        if "authentication_string" in cols
        else "0"
    )
    if "Password" in cols and "authentication_string" in cols:
        empty_pw = (
            "(COALESCE(authentication_string, '') = '' AND COALESCE(Password, '') = '' "
            "AND plugin IN ('', 'mysql_native_password'))"
        )
    try:
        rows = s.all(
            f"SELECT {select}, {empty_pw} AS empty_password FROM mysql.user ORDER BY User, Host"
        )
    except pymysql.err.MySQLError as exc:
        return _unavailable(f"mysql.user not readable: {exc.args[-1]}")
    own_privs = {
        (r.get("User"), r.get("Host")): _priv_state(r, [c for c in cols if c.endswith("_priv")])
        for r in rows
    }
    lock_error = _mariadb_lock_state(s, cols, rows)
    db_privs, db_error = _database_privileges(s, db_cols)
    roles = _role_expansion(s)
    lazy: dict[str, Any] = {}

    def secure_transport() -> bool | None:  # read once, only if an account needs it
        if "tls" not in lazy:
            lazy["tls"] = _secure_transport(s)
        return lazy["tls"]  # type: ignore[no-any-return]

    def default_lifetime() -> int | None:
        if "life" not in lazy:
            lazy["life"] = _default_password_lifetime(s)
        return lazy["life"]  # type: ignore[no-any-return]

    accounts = []
    for r in rows:
        acct = (r.get("User"), r.get("Host"))
        priv_state = own_privs[acct]
        global_write = any(r.get(c) == "Y" for c in _WRITE_PRIVS)
        for c in privs:
            r.pop(c, None)
        flags = []
        if r.get("plugin") == "mysql_native_password":
            flags.append("native_password")
        via = roles["by_account"].get(acct, [])
        inherited = {"superuser": False, "grant": False}
        for ru in via:
            st = own_privs.get(ru)
            if st:
                inherited["superuser"] |= st["superuser"]
                inherited["grant"] |= st["grant"]
        # MySQL lets a login account be granted as a role: only a locked account that is
        # granted counts as a role (CREATE ROLE locks it). Unlocked accounts keep every flag.
        is_role = r.get("is_role") == "Y" or (
            acct in roles["role_accounts"] and r.get("account_locked") == "Y"
        )
        locked = r.get("account_locked") == "Y" or r.get("is_role") == "Y"
        remote = str(r.get("Host")) not in LOCAL_HOSTS
        if not locked and remote and (priv_state["superuser"] or inherited["superuser"]):
            flags.append("remote_superuser")
        if not locked and remote and r.get("ssl_type") == "" and secure_transport() is False:
            flags.append("remote_without_tls")
        if (
            not locked
            and "password_lifetime" in r
            and r["password_lifetime"] is None
            and default_lifetime() == 0
        ):
            flags.append("password_never_expires")
        defaults = roles.get("default_roles") or set()
        acct_defaults = [f"'{ru}'@'{rh}'" for u, h, ru, rh in sorted(defaults) if (u, h) == acct]
        if acct_defaults:
            r["default_roles"] = acct_defaults
        if via:
            r["roles"] = [f"'{u}'@'{h}'" for u, h in via]
            r["superuser_via_role"] = inherited["superuser"]
        if r.get("User") == "":
            flags.append("anonymous_user")
        if r.get("Host") == "%":
            flags.append("any_host")
        if is_role:
            r["is_role_account"] = True
            r["empty_password"] = 0  # a role has no credentials and cannot log in
        if int(_num(r.get("empty_password"))):
            flags.append("empty_password")
        if r.get("Super_priv") == "Y":
            flags.append("super_privilege")
        if r.get("Grant_priv") == "Y":
            flags.append("grant_option")
        if r.get("File_priv") == "Y":
            flags.append("file_privilege")
        name = str(r.get("User")).lower()
        noisy = name in PROVIDER_ACCOUNTS or name in _SYSTEM_ACCOUNTS
        if not noisy and global_write:
            flags.append("global_write_privileges")
        if db_privs is not None:
            grants = [] if noisy else db_privs.get(acct, [])
            r["schema_privileges"] = grants
            if _writes_mysql_schema(grants):
                flags.append("write_on_mysql_schema")
        r["empty_password"] = bool(int(_num(r.get("empty_password"))))
        r["flags"] = flags
        accounts.append(r)
    risky = [
        a
        for a in accounts
        if set(a["flags"]) & {"anonymous_user", "empty_password"}
        and a.get("account_locked") != "Y"  # locked accounts and roles cannot log in
        and a.get("is_role") != "Y"
    ]
    out = {"count": len(accounts), "risky_count": len(risky), "accounts": accounts}
    out.update(
        {
            k: v
            for k, v in (
                ("require_secure_transport", lazy.get("tls")),
                ("default_password_lifetime", lazy.get("life")),
            )
            if v is not None
        }
    )
    out["role_edges"] = roles["edges"]
    if roles.get("error"):
        out["roles_error"] = roles["error"]
    if lock_error:
        out["account_lock_error"] = lock_error
    if db_error:
        out["schema_privileges_error"] = db_error
    return out


def _mariadb_lock_state(s: Session, cols: Sequence[str], rows: list[dict[str, Any]]) -> str | None:
    """Set ``account_locked`` on MariaDB, whose mysql.user view has no such column.

    Only the lock flag is extracted from ``global_priv.Priv``, which also holds the hashes.
    Returns why the state is unknown, or None.
    """
    if not s.info.is_mariadb or not s.info.at_least(10, 4, 0) or "account_locked" in cols:
        return None
    try:
        locks = s.all(
            "SELECT User, Host, JSON_VALUE(Priv, '$.account_locked') AS locked "
            "FROM mysql.global_priv"
        )
    except pymysql.err.MySQLError as exc:
        for r in rows:  # the built-in definer account is always created locked
            if (r.get("User"), r.get("Host")) == ("mariadb.sys", "localhost"):
                r["account_locked"] = "Y"
        return f"mysql.global_priv not readable: {exc.args[-1]}"
    locked = {(r["User"], r["Host"]) for r in locks if str(r["locked"]).lower() in ("1", "true")}
    for r in rows:
        r["account_locked"] = "Y" if (r.get("User"), r.get("Host")) in locked else "N"
    return None


def _database_privileges(
    s: Session, cols: Sequence[str]
) -> tuple[dict[tuple[Any, Any], list[dict[str, Any]]] | None, str | None]:
    """Database-level grants from mysql.db, per account; (None, reason) when not readable."""
    privs = [c for c in cols if c.endswith("_priv")]
    if not privs:  # information_schema hides the columns of a table the account cannot read
        return None, "mysql.db not readable (needs SELECT on mysql.db)"
    select = ", ".join(f"`{c}`" for c in ["Db", "User", "Host", *privs])
    try:
        rows = s.all(
            f"SELECT {select} FROM mysql.db ORDER BY User, Host, Db LIMIT {DB_PRIVILEGE_LIMIT}"
        )
    except pymysql.err.MySQLError as exc:
        return None, f"mysql.db not readable: {exc.args[-1]}"
    out: dict[tuple[Any, Any], list[dict[str, Any]]] = {}
    for r in rows:
        held = [c.removesuffix("_priv") for c in privs if r.get(c) == "Y"]
        if held:
            out.setdefault((r["User"], r["Host"]), []).append(
                {"schema": r["Db"], "privileges": held}
            )
    if len(rows) >= DB_PRIVILEGE_LIMIT:
        return out, (
            f"only the first {DB_PRIVILEGE_LIMIT} mysql.db rows were read (by User, Host, Db); "
            "later accounts may hold schema privileges that are not listed"
        )
    return out, None


def _db_pattern_matches(pattern: str, name: str) -> bool:
    """Match a mysql.db ``Db`` value (``%`` and ``_`` wildcards, ``\\`` escapes)."""
    parts = re.findall(r"\\.|.", pattern, re.S)
    wild = {"%": ".*", "_": "."}
    regex = "".join(wild.get(p) or re.escape(p[-1]) for p in parts)
    return re.fullmatch(regex, name, re.I | re.S) is not None


def _writes_mysql_schema(grants: list[dict[str, Any]]) -> bool:
    matching = [g for g in grants if _db_pattern_matches(str(g["schema"]), "mysql")]
    # the server applies the most specific entry: an exact `mysql` row overrides wildcard ones
    matching = [g for g in matching if str(g["schema"]).lower() == "mysql"] or matching
    return any(f"{p}_priv" in _WRITE_PRIVS for g in matching for p in g["privileges"])


LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _priv_state(row: dict[str, Any], priv_cols: Sequence[str]) -> dict[str, bool]:
    """Superuser (SUPER, GRANT or every global privilege) and grant-option state of a row."""
    flags = {c: row.get(c) == "Y" for c in priv_cols if c in row}
    everything = bool(flags) and all(flags.values())
    return {
        "superuser": bool(flags.get("Super_priv") or flags.get("Grant_priv") or everything),
        "grant": bool(flags.get("Grant_priv")),
    }


def _role_expansion(s: Session) -> dict[str, Any]:
    empty: dict[str, Any] = {"by_account": {}, "edges": 0, "role_accounts": set()}
    # MySQL 8.0+ has no is_role column: roles are the FROM side of mysql.role_edges.
    if s.info.is_mariadb or not s.info.at_least(8, 0, 0):
        return empty
    graph = read_role_graph(s)
    if graph["edges"] is None:
        return {**empty, "error": graph["error"]}
    edges = graph["edges"]
    result: dict[str, Any] = {
        "by_account": expand_roles(edges),
        "edges": len(edges),
        "role_accounts": {role for role, _ in edges},
    }
    if graph["defaults"] is not None:
        result["default_roles"] = graph["defaults"]
    if graph["error"]:
        result["error"] = graph["error"]
    return result


def _secure_transport(s: Session) -> bool | None:
    try:
        v = s.variables(["require_secure_transport"]).get("require_secure_transport")
    except pymysql.err.MySQLError:
        return None
    return None if v is None else str(v).upper() in ("ON", "1")


def _default_password_lifetime(s: Session) -> int | None:
    try:
        v = s.variables(["default_password_lifetime"]).get("default_password_lifetime")
    except pymysql.err.MySQLError:
        return None
    return None if v is None else int(_num(v))


# ---------------------------------------------------------------------------
# Error log, memory, workload review

_READ_ONLY_VARS = ("transaction_read_only", "tx_read_only")


def _instrumentation_state(
    s: Session, result: dict[str, Any], errors: dict[str, str]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        names = list(advisor.CONSUMER_NEEDS)
        marks = ",".join(["%s"] * len(names))
        rows = s.all(
            f"SELECT NAME, ENABLED FROM performance_schema.setup_consumers WHERE NAME IN ({marks})",
            names,
        )
        out["consumers_disabled"] = [
            {"name": r["NAME"], "needed_by": list(advisor.CONSUMER_NEEDS[r["NAME"]])}
            for r in rows
            if str(r["ENABLED"]).upper() != "YES"
        ]
        names = list(advisor.INSTRUMENT_NEEDS)
        marks = ",".join(["%s"] * len(names))
        rows = s.all(
            "SELECT NAME, ENABLED FROM performance_schema.setup_instruments "
            f"WHERE NAME IN ({marks})",
            names,
        )
        out["instruments_disabled"] = [
            {"name": r["NAME"], "needed_by": list(advisor.INSTRUMENT_NEEDS[r["NAME"]])}
            for r in rows
            if str(r["ENABLED"]).upper() != "YES"
        ]
        mem = s.one(
            "SELECT COUNT(*) AS total, SUM(ENABLED = 'YES') AS enabled "
            "FROM performance_schema.setup_instruments WHERE NAME LIKE 'memory/%'"
        )
        if mem and mem.get("total"):
            out["memory_instruments"] = {
                "total": int(mem["total"]),
                "enabled": int(mem.get("enabled") or 0),
            }
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "instrumentation", exc)
    return out


def _expand_own_roles(
    s: Session,
    result: dict[str, Any],
    parsed: dict[str, Any],
    skipped: list[dict[str, str]],
) -> dict[str, Any]:
    """Fold the privileges of the account's active roles into ``parsed`` (fail-soft).

    MySQL 8.0+: read the role graph (shared with ``users``), take the default roles and run one
    ``SHOW GRANTS FOR CURRENT_USER() USING <roles>`` built from validated, quoted identifiers.
    MariaDB: ``CURRENT_ROLE()`` names the active role; its grants come from ``SHOW GRANTS FOR``.
    On any failure the plain SHOW GRANTS result is kept and ``skipped`` says why.
    """
    check = "access_check.role_expansion"
    if s.info.is_mariadb:
        return _expand_mariadb_role(s, result, parsed, skipped, check)
    if not s.info.at_least(8, 0, 0):
        skipped.append(_skip(check, "roles need MySQL 8.0+"))
        return parsed
    graph = read_role_graph(s)
    if graph["edges"] is None:
        skipped.append(_skip(check, f"{graph['error']}; role privileges are not expanded"))
        return parsed
    if graph["error"]:
        skipped.append(_skip(check, f"{graph['error']}; default roles unknown"))
        return parsed
    account = split_current_user(result.get("user"))
    if account is None:
        skipped.append(_skip(check, "CURRENT_USER() could not be parsed"))
        return parsed
    edges = graph["edges"]
    activate_all = False
    try:
        flag = s.variables(["activate_all_roles_on_login"]).get("activate_all_roles_on_login")
        activate_all = str(flag).upper() in ("ON", "1")
    except pymysql.err.MySQLError:
        pass
    active, inactive = default_roles_of(account, edges, graph["defaults"], activate_all)
    result["roles_expanded"] = {
        "default_roles": [f"'{u}'@'{h}'" for u, h in active],
        "inactive_roles": [f"'{u}'@'{h}'" for u, h in inactive],
        "effective_roles": [f"'{u}'@'{h}'" for u, h in roles_reachable(active, edges)],
    }
    if not active:
        return parsed
    try:
        names = ", ".join(quote_account(u, h) for u, h in active[:MAX_USING_ROLES])
    except ValueError as exc:
        skipped.append(_skip(check, f"{exc}; role privileges are not expanded"))
        return parsed
    try:
        rows = s.all(f"SHOW GRANTS FOR CURRENT_USER() USING {names}")
    except pymysql.err.MySQLError as exc:
        skipped.append(
            _skip(check, f"SHOW GRANTS ... USING failed: {exc.args[-1] if exc.args else exc}")
        )
        return parsed
    lines = [str(next(iter(r.values()))) for r in rows if r]
    result["grant_statements"] = lines
    return advisor.parse_grants(lines)


def _expand_mariadb_role(
    s: Session,
    result: dict[str, Any],
    parsed: dict[str, Any],
    skipped: list[dict[str, str]],
    check: str,
) -> dict[str, Any]:
    try:
        current = s.scalar("SELECT CURRENT_ROLE()")
    except pymysql.err.MySQLError as exc:
        skipped.append(_skip(check, f"CURRENT_ROLE() failed: {exc.args[-1] if exc.args else exc}"))
        return parsed
    if not current or str(current).upper() == "NONE":
        result["roles_expanded"] = {"current_role": None}
        return parsed
    result["roles_expanded"] = {"current_role": str(current)}
    try:
        quoted = quote_ident(str(current))
        rows = s.all(f"SHOW GRANTS FOR {quoted}")
    except (ValueError, pymysql.err.MySQLError) as exc:
        skipped.append(_skip(check, f"grants of role {current} not readable: {exc}"))
        return parsed
    lines = [str(next(iter(r.values()))) for r in rows if r]
    merged = advisor.parse_grants([*result.get("grant_statements", []), *lines])
    result["grant_statements"] = [*result.get("grant_statements", []), *lines]
    return merged


def _skip(check: str, reason: str) -> dict[str, str]:
    return {"check": check, "reason": reason}


def access_check(s: Session) -> dict[str, Any]:
    """What this account may do: excess and missing grants, instrumentation, session safety."""
    errors: dict[str, str] = {}
    result: dict[str, Any] = {"user": s.scalar("SELECT CURRENT_USER()")}

    parsed: dict[str, Any] = {"grants": [], "roles": []}
    try:
        lines = [str(next(iter(r.values()))) for r in s.all("SHOW GRANTS") if r]
        result["grant_statements"] = lines
        parsed = advisor.parse_grants(lines)
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "grants", exc)
    result["roles"] = parsed["roles"]
    skipped_checks: list[dict[str, str]] = []
    if parsed["roles"]:
        parsed = _expand_own_roles(s, result, parsed, skipped_checks)
    assessment = advisor.assess_grants(parsed["grants"], s.info)
    result["excess_privileges"] = assessment["excess"]
    result["missing_grants"] = assessment["missing"]

    instr: dict[str, Any] = {}
    try:
        instr["performance_schema"] = str(s.scalar("SELECT @@performance_schema")) in ("1", "ON")
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "performance_schema", exc)
    if instr.get("performance_schema"):
        instr.update(_instrumentation_state(s, result, errors))

    session: dict[str, Any] = {}
    for var in _READ_ONLY_VARS:
        try:
            value = s.scalar(f"SELECT @@session.{var}")
        except pymysql.err.MySQLError:
            continue
        session["read_only_transaction"] = str(value) in ("1", "ON")
        break
    timeout_var = "max_statement_time" if s.info.is_mariadb else "max_execution_time"
    try:
        session["statement_timeout"] = s.scalar(f"SELECT @@session.{timeout_var}")
        session["statement_timeout_variable"] = timeout_var
    except pymysql.err.MySQLError:
        session["statement_timeout"] = None
    instr["session"] = session
    result["performance_schema"] = {k: v for k, v in instr.items() if k != "session"}
    result["session"] = session
    result["findings"] = advisor.grant_findings(assessment) + advisor.instrumentation_findings(
        instr
    )
    if skipped_checks:
        result["skipped_checks"] = skipped_checks
    if errors:
        result["errors"] = errors
    return result
