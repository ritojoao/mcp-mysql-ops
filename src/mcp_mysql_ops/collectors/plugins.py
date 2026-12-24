"""Plugin and component inventory for config_review. Read-only; every query fails soft."""

from __future__ import annotations

from typing import Any

import pymysql

from ..db import Session
from ._common import _num

PLUGIN_LIMIT = 500
COMPONENT_LIMIT = 200
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def _error(exc: BaseException) -> str:
    return str(exc.args[-1]) if exc.args else str(exc)


def _user_columns(s: Session) -> set[str]:
    """Which of account_locked / is_role mysql.user has; a failed probe counts as absent.

    A zero-row SELECT of the column is the probe, so a missing column (error 1054) or an
    unreadable table leaves the plain count query in place.
    """
    found: set[str] = set()
    for col in ("account_locked", "is_role"):
        try:
            s.all(f"SELECT {col} FROM mysql.user LIMIT 0")
        except pymysql.err.MySQLError:
            continue
        found.add(col)
    return found


def _mariadb_locked_superusers(s: Session, marks: str, extra: str, errors: dict[str, str]) -> int:
    """Locked accounts among the remote superusers of MariaDB 10.4+; 0 when not readable."""
    if not s.info.is_mariadb or not s.info.at_least(10, 4, 0):
        return 0
    try:
        row = s.one(
            "SELECT COUNT(*) AS n FROM mysql.global_priv g JOIN mysql.user u "
            "ON g.User = u.User AND g.Host = u.Host "
            f"WHERE u.Super_priv = 'Y' AND u.Host NOT IN ({marks}){extra} "
            "AND LOWER(JSON_VALUE(g.Priv, '$.account_locked')) IN ('1', 'true')",
            list(_LOCAL_HOSTS),
        )
    except pymysql.err.MySQLError as exc:
        errors["remote_superusers"] = f"locked accounts are counted too: {_error(exc)}"
        return 0
    return int(_num((row or {}).get("n")))


def plugin_review(s: Session) -> dict[str, Any]:
    """Loaded plugins, MySQL 8.0+ components and the remote superuser count.

    ``plugins`` come from information_schema.PLUGINS (MySQL and MariaDB); ``components`` from
    mysql.component on MySQL 8.0+ (``None`` when not applicable or not readable);
    ``remote_superusers`` counts mysql.user accounts with SUPER outside localhost, skipping locked
    accounts and roles (``None`` when unreadable). Nothing is installed or changed.
    Unreadable parts are listed in ``errors``.
    """
    errors: dict[str, str] = {}
    plugins: list[dict[str, Any]] | None = None
    try:
        rows = s.all(
            "SELECT PLUGIN_NAME AS name, PLUGIN_STATUS AS status, PLUGIN_TYPE AS type, "
            # `library` is a reserved word in MySQL 9.x, so the alias is quoted
            "PLUGIN_LIBRARY AS `library` FROM information_schema.PLUGINS "
            f"ORDER BY PLUGIN_NAME LIMIT {PLUGIN_LIMIT}"
        )
        plugins = [
            {
                "name": str(r["name"]),
                "status": str(r["status"]).upper(),
                "type": r.get("type"),
                "library": r.get("library"),
            }
            for r in rows
        ]
    except pymysql.err.MySQLError as exc:
        errors["plugins"] = _error(exc)

    components: list[str] | None = None
    if not s.info.is_mariadb and s.info.at_least(8, 0):
        try:
            rows = s.all(
                f"SELECT component_urn AS urn FROM mysql.component LIMIT {COMPONENT_LIMIT}"
            )
            components = [str(r["urn"]) for r in rows]
        except pymysql.err.MySQLError as exc:
            errors["components"] = _error(exc)

    remote_superusers: int | None = None
    try:
        marks = ",".join(["%s"] * len(_LOCAL_HOSTS))
        # Locked accounts and roles cannot log in. mysql.user has account_locked on MySQL 5.7.6+
        # and is_role on MariaDB; filter on the columns the server has. MariaDB 10.4+ keeps the
        # lock flag in mysql.global_priv.
        cols = _user_columns(s)
        extra = "".join(f" AND {c} <> 'Y'" for c in ("account_locked", "is_role") if c in cols)
        row = s.one(
            "SELECT COUNT(*) AS n FROM mysql.user "
            f"WHERE Super_priv = 'Y' AND Host NOT IN ({marks}){extra}",
            list(_LOCAL_HOSTS),
        )
        if row is not None:
            remote_superusers = int(_num(row.get("n")))
        if remote_superusers and "account_locked" not in cols:
            remote_superusers -= _mariadb_locked_superusers(s, marks, extra, errors)
    except pymysql.err.MySQLError as exc:
        errors["remote_superusers"] = _error(exc)

    out: dict[str, Any] = {
        "available": bool(plugins),
        "flavor": s.info.flavor,
        "plugins": plugins or [],
        "plugins_active": sum(1 for p in plugins or [] if p["status"] == "ACTIVE"),
        "components": components,
        "remote_superusers": remote_superusers,
    }
    if errors:
        out["errors"] = errors
    return out
