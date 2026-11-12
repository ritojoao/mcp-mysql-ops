"""Role graph shared by ``users`` and ``access_check``: edges, default roles, transitive closure.

MySQL 8.0+ only (``mysql.role_edges`` and ``mysql.default_roles``). Everything that is not a
query is pure, and every identifier placed in SQL is validated and backtick-quoted.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Any

import pymysql

from ..db import Session

ROLE_EXPANSION_LIMIT = 20000  # role_edges rows read
MAX_USING_ROLES = 50  # roles named in one SHOW GRANTS ... USING statement

Account = tuple[str, str]


def expand_roles(
    edges: Sequence[tuple[Account, Account]],
) -> dict[Account, list[Account]]:
    """Transitive role closure from (role, grantee) edges; cycle-safe (pure).

    Returns ``{account: [role, ...]}`` with every role the account holds directly or through
    other roles, sorted, never including the account itself.
    """
    direct: dict[Account, list[Account]] = {}
    for role, grantee in edges:
        direct.setdefault(grantee, []).append(role)
    out: dict[Account, list[Account]] = {}
    for account in direct:
        seen = _closure(direct[account], direct)
        seen.discard(account)
        out[account] = sorted(seen)
    return out


def _closure(seed: Iterable[Account], direct: dict[Account, list[Account]]) -> set[Account]:
    seen: set[Account] = set()
    stack = list(seed)
    while stack:
        role = stack.pop()
        if role in seen:
            continue
        seen.add(role)
        stack.extend(direct.get(role, []))
    return seen


def roles_reachable(
    seed: Iterable[Account], edges: Sequence[tuple[Account, Account]]
) -> list[Account]:
    """Roles reachable from ``seed`` through role-to-role grants, seed included; cycle-safe."""
    direct: dict[Account, list[Account]] = {}
    for role, grantee in edges:
        direct.setdefault(grantee, []).append(role)
    return sorted(_closure(seed, direct))


def read_role_graph(s: Session) -> dict[str, Any]:
    """Read ``mysql.role_edges`` and ``mysql.default_roles``.

    Returns ``{"edges": [(role, grantee)] | None, "defaults": {(user, host, role_user,
    role_host)} | None, "error": str | None}``. ``edges`` is None when the table is not
    readable (the error says why); ``defaults`` is None when only default_roles failed.
    """
    try:
        rows = s.all(
            "SELECT FROM_USER, FROM_HOST, TO_USER, TO_HOST FROM mysql.role_edges "
            f"LIMIT {ROLE_EXPANSION_LIMIT}"
        )
    except pymysql.err.MySQLError as exc:
        return {
            "edges": None,
            "defaults": None,
            "error": f"mysql.role_edges not readable: {exc.args[-1]}",
        }
    edges = [((r["FROM_USER"], r["FROM_HOST"]), (r["TO_USER"], r["TO_HOST"])) for r in rows]
    graph: dict[str, Any] = {"edges": edges, "defaults": None, "error": None}
    try:
        defaults = s.all(
            "SELECT USER, HOST, DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles"
        )
        graph["defaults"] = {
            (r["USER"], r["HOST"], r["DEFAULT_ROLE_USER"], r["DEFAULT_ROLE_HOST"]) for r in defaults
        }
    except pymysql.err.MySQLError as exc:
        graph["error"] = f"mysql.default_roles not readable: {exc.args[-1]}"
    return graph


_BAD_IDENT = re.compile(r"[\x00-\x1f\x7f]")


def quote_ident(name: str) -> str:
    """Backtick-quote one identifier. Raises ValueError on a name that cannot be quoted safely
    (control characters, empty, over-long)."""
    if not name or len(name) > 255 or _BAD_IDENT.search(name):
        raise ValueError(f"unsafe identifier: {name!r}")
    return "`" + name.replace("`", "``") + "`"


def quote_account(user: str, host: str) -> str:
    """`user`@`host` for SHOW GRANTS ... USING."""
    return f"{quote_ident(user)}@{quote_ident(host)}"


def split_current_user(value: Any) -> Account | None:
    """('user', 'host') from CURRENT_USER() text such as ``svc@%``; None when not parseable."""
    text = str(value or "")
    user, sep, host = text.rpartition("@")
    return (user, host) if sep and host else None


def default_roles_of(
    account: Account,
    edges: Sequence[tuple[Account, Account]],
    defaults: set[tuple[str, str, str, str]] | None,
    activate_all: bool = False,
) -> tuple[list[Account], list[Account]]:
    """(directly granted roles that are active at login, directly granted roles that are not).

    Active means a ``mysql.default_roles`` row, or every granted role when
    ``activate_all_roles_on_login`` is ON.
    """
    granted = sorted({role for role, grantee in edges if grantee == account})
    if activate_all:
        return granted, []
    chosen = {(ru, rh) for u, h, ru, rh in (defaults or set()) if (u, h) == account}
    active = [r for r in granted if r in chosen]
    return active, [r for r in granted if r not in chosen]
