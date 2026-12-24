"""Advisor rules: accounts. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from ..compat import ServerInfo
from ._core import Finding, _skipped, _to_float, _unavailable_reason, make_finding

# Accounts the provider owns on a managed service: the customer cannot lock, drop or re-grant them.
PROVIDER_ACCOUNTS = frozenset(
    {
        "rdsadmin",
        "rdsrepladmin",
        "cloudsqladmin",
        "cloudsqlreplica",
        "cloudsqlimport",
        "cloudsqlsuperuser",
        "azure_superuser",
        "azuresu",
    }
)


def _account_findings(
    users: dict[str, Any],
    skipped: list[dict[str, str]],
    info: ServerInfo | None = None,
    platform: dict[str, Any] | None = None,
) -> list[Finding]:
    reason = _unavailable_reason(users)
    if reason:
        skipped.append(_skipped("users", reason))
        return []
    if users.get("roles_error"):
        skipped.append(
            _skipped(
                "users.roles",
                f"{users['roles_error']}; superuser privileges through roles are not assessed",
            )
        )
    if users.get("account_lock_error"):
        skipped.append(
            _skipped(
                "users.account_lock",
                f"{users['account_lock_error']}; locked accounts may be reported as usable",
            )
        )
    out: list[Finding] = []
    native: list[str] = []
    remote_no_tls: list[str] = []
    never_expires: list[str] = []
    provider_skipped: list[str] = []
    for a in users.get("accounts") or []:
        if a.get("account_locked") == "Y" or a.get("is_role") == "Y":
            continue  # cannot log in
        if (
            platform
            and platform.get("managed")
            and str(a.get("User", "")).lower() in PROVIDER_ACCOUNTS
        ):
            provider_skipped.append(f"'{a.get('User')}'@'{a.get('Host')}'")
            continue
        who = f"'{a.get('User')}'@'{a.get('Host')}'"
        flags = set(a.get("flags") or [])
        if "anonymous_user" in flags:
            out.append(
                make_finding(
                    "account_anonymous",
                    "critical",
                    "security",
                    f"Anonymous account {who}",
                    "An account with an empty user name matches any client name.",
                    "DROP USER it.",
                )
            )
        if "empty_password" in flags:
            out.append(
                make_finding(
                    "account_empty_password",
                    "critical",
                    "security",
                    f"Account {who} has no password",
                    "Anyone who can reach the server can log in as this account.",
                    "Set a strong password or lock/drop the account.",
                )
            )
        if "remote_superuser" in flags:
            no_tls = "remote_without_tls" in flags
            via = " through a role" if a.get("superuser_via_role") else ""
            out.append(
                make_finding(
                    "account_remote_superuser",
                    "warning",
                    "security",
                    f"Remote superuser {who}" + (" without TLS" if no_tls else ""),
                    f"Unlocked account with SUPER, GRANT OPTION or all global privileges{via} "
                    "that can connect from a non-local host"
                    + (
                        " and is not required to use TLS (ssl_type is empty, "
                        "require_secure_transport is OFF)."
                        if no_tls
                        else "."
                    ),
                    "Restrict the host to the administration network, require TLS "
                    "(ALTER USER ... REQUIRE SSL) and use a role with only the needed privileges.",
                )
            )
        elif "remote_without_tls" in flags:
            remote_no_tls.append(who)
        if "native_password" in flags:
            native.append(who)
        if "password_never_expires" in flags:
            never_expires.append(who)
    out += _grouped_account_findings(native, remote_no_tls, never_expires, info)
    if provider_skipped:
        skipped.append(
            _skipped(
                "users.provider_accounts",
                f"managed platform: provider-owned account(s) not assessed: "
                f"{', '.join(provider_skipped[:5])}",
            )
        )
    return out


def _sample(names: list[str]) -> str:
    return ", ".join(names[:8]) + (f" and {len(names) - 8} more" if len(names) > 8 else "")


def _grouped_account_findings(
    native: list[str], remote_no_tls: list[str], never_expires: list[str], info: ServerInfo | None
) -> list[Finding]:
    out: list[Finding] = []
    if native:
        newer = info is not None and not info.is_mariadb and info.at_least(8, 4, 0)
        if info is not None and info.is_mariadb:
            why = "The plugin's SHA-1 based hash is weaker than ed25519."
            fix = (
                "Move accounts to ed25519 (INSTALL SONAME 'auth_ed25519', then ALTER USER ... "
                "IDENTIFIED VIA ed25519 USING PASSWORD('...')) after checking that every client "
                "library supports it."
            )
        else:
            why = (
                "The plugin is deprecated since MySQL 8.0.34, disabled by default in 8.4 and "
                "removed in 9.0; the hash is also weaker than SHA-256."
            )
            fix = (
                "Move accounts to caching_sha2_password (ALTER USER ... IDENTIFIED WITH "
                "caching_sha2_password) after checking that every client library supports it."
            )
        out.append(
            make_finding(
                "account_native_password",
                "warning" if newer else "info",
                "security",
                f"{len(native)} account(s) use mysql_native_password",
                f"{_sample(native)}. {why}",
                fix,
            )
        )
    if remote_no_tls:
        out.append(
            make_finding(
                "account_remote_without_tls",
                "info",
                "security",
                f"{len(remote_no_tls)} remote account(s) do not require TLS",
                f"{_sample(remote_no_tls)}: ssl_type is empty and require_secure_transport is OFF.",
                "Set require_secure_transport = ON or ALTER USER ... REQUIRE SSL once clients "
                "use TLS.",
            )
        )
    if never_expires:
        out.append(
            make_finding(
                "account_password_never_expires",
                "info",
                "security",
                f"{len(never_expires)} account(s) have passwords that never expire",
                f"{_sample(never_expires)}: password_lifetime is NULL and "
                "default_password_lifetime is 0.",
                "Set default_password_lifetime or per-account PASSWORD EXPIRE INTERVAL if your "
                "policy requires rotation (service accounts are often exempt).",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Account privileges (SHOW GRANTS) and instrumentation readiness


def _skip_quoted(text: str, i: int) -> int:
    """Index just after the quoted string that starts at text[i].

    Input is SHOW GRANTS output, which the server writes itself; this parses a report and is
    not a safety guard.
    """
    quote, n, j = text[i], len(text), i + 1
    while j < n:
        c = text[j]
        if c == "\\" and quote != "`":
            j += 2
            continue
        if c == quote:
            if j + 1 < n and text[j + 1] == quote:
                j += 2
                continue
            return j + 1
        j += 1
    return n


def _find_top(text: str, needle: str, start: int = 0) -> int:
    """Index of needle outside quotes and parentheses (case-insensitive), or -1."""
    depth, i, n, up = 0, start, len(text), needle.upper()
    while i < n:
        c = text[i]
        if c in "'\"`":
            i = _skip_quoted(text, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and text[i : i + len(up)].upper() == up:
            return i
        i += 1
    return -1


def _split_top(text: str, sep: str) -> list[str]:
    parts, last, i = [], 0, 0
    while True:
        i = _find_top(text, sep, i)
        if i < 0:
            break
        parts.append(text[last:i])
        i += len(sep)
        last = i
    parts.append(text[last:])
    return parts


def _unquote(token: str) -> str:
    t = token.strip()
    if len(t) >= 2 and t[0] in "'\"`" and t[-1] == t[0]:
        q, body = t[0], t[1:-1]
        body = body.replace(q * 2, q)
        if q != "`":
            body = re.sub(r"\\(.)", r"\1", body)
        return body
    return t


def _norm_priv(name: str) -> str:
    return " ".join(name.upper().replace("_", " ").split())


def _parse_object(raw: str) -> dict[str, Any]:
    o = raw.strip()
    kind = "table"
    for word in ("TABLE", "FUNCTION", "PROCEDURE"):
        if o.upper().startswith(word + " "):
            o, kind = o[len(word) + 1 :].strip(), word.lower()
            break
    if _find_top(o, "@") >= 0:
        return {"on": raw.strip(), "scope": "proxy", "schema": None, "table": None}
    parts = _split_top(o, ".")
    if len(parts) != 2:
        return {"on": raw.strip(), "scope": "other", "schema": None, "table": None}
    rs, rt = parts[0].strip(), parts[1].strip()
    schema = None if rs == "*" else _unquote(rs).replace("\\_", "_").replace("\\%", "%")
    table = None if rt == "*" else _unquote(rt)
    if rs == "*" and rt == "*":
        scope = "global"
    elif table is None:
        scope = "schema"
    else:
        scope = "routine" if kind in ("function", "procedure") else "table"
    return {"on": raw.strip(), "scope": scope, "schema": schema, "table": table}


_QUOTED_RE = re.compile(r"'(?:[^'\\]|\\.|'')*'|`(?:[^`]|``)*`|\"(?:[^\"\\]|\\.|\"\")*\"")


def parse_grants(lines: Iterable[str]) -> dict[str, Any]:
    """Parse SHOW GRANTS statements (MySQL 5.7/8, MariaDB incl. roles). Pure.

    Returns {"grants": [{privileges, norm, on, scope, schema, table, grant_option}],
    "roles": [...]}.
    """
    grants: list[dict[str, Any]] = []
    roles: list[str] = []
    for line in lines:
        text = str(line).strip()
        if text[:6].upper() != "GRANT ":
            continue
        body = text[5:]  # keeps the leading space so " ON " / " TO " match at the start
        on_idx, to_idx = _find_top(body, " ON "), _find_top(body, " TO ")
        if on_idx < 0 or 0 <= to_idx < on_idx:
            if to_idx >= 0:  # GRANT role[, role] TO user: a role membership
                for part in _split_top(body[:to_idx], ","):
                    name = _unquote(_split_top(part.strip(), "@")[0])
                    if name:
                        roles.append(name)
            continue
        privs = [p.strip() for p in _split_top(body[:on_idx], ",") if p.strip()]
        rest_all = body[on_idx + 4 :]
        to2 = _find_top(rest_all, " TO ")
        obj = rest_all[:to2] if to2 >= 0 else rest_all
        tail = rest_all[to2:] if to2 >= 0 else ""
        unquoted = _QUOTED_RE.sub("", tail)
        names = [re.sub(r"\s*\(.*\)\s*$", "", p) for p in privs]
        grants.append(
            {
                "privileges": [" ".join(n.upper().split()) for n in names],
                "norm": [_norm_priv(n) for n in names],
                "columns": any("(" in p for p in privs),
                "grant_option": "WITH GRANT OPTION" in unquoted.upper(),
                **_parse_object(obj),
            }
        )
    return {"grants": grants, "roles": roles}


_EXCESS_PRIVS = frozenset(
    {
        "ALL PRIVILEGES",
        "ALL",
        "SUPER",
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "FILE",
        "SHUTDOWN",
        "GRANT OPTION",
        "CREATE USER",
        "CREATE ROUTINE",
        "ALTER ROUTINE",
        "CREATE VIEW",
        "TRIGGER",
        "EVENT",
        "SET USER",
        "PROXY",
    }
)

# (label, privilege names that satisfy it, tools that degrade without it)
RECOMMENDED_GRANTS: tuple[tuple[str, frozenset[str], tuple[str, ...]], ...] = (
    (
        "PROCESS",
        frozenset({"PROCESS"}),
        (
            "processlist",
            "connection_summary",
            "long_transactions",
            "innodb_status",
            "innodb_metrics",
        ),
    ),
    (
        "REPLICATION CLIENT",
        frozenset({"REPLICATION CLIENT", "BINLOG MONITOR"}),
        ("replication_status", "health_check"),
    ),
)
_PERF_SCHEMA_TOOLS = (
    "top_queries",
    "query_review",
    "explain_digest",
    "io_hotspots",
    "memory_usage",
    "lock_waits",
    "unused_indexes",
)
_ALL = frozenset({"ALL PRIVILEGES", "ALL"})

# information_schema lists only the tables the account holds some privilege on, without error
_APP_SCHEMA_TOOLS = (
    "table_sizes",
    "index_sizes",
    "unused_indexes",
    "schema_review",
    "table_detail",
)
_SYSTEM_SCHEMAS = frozenset({"mysql", "information_schema", "performance_schema", "sys"})
_TABLE_PRIVS = frozenset(
    {"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "INDEX", "REFERENCES"}
    | {"TRIGGER", "CREATE VIEW", "SHOW VIEW"}
)


def _sees_app_tables(g: dict[str, Any]) -> bool:
    if g["scope"] == "global":
        return _covers(g, _TABLE_PRIVS)
    if g["scope"] not in ("schema", "table"):
        return False
    return (g["schema"] or "").lower() not in _SYSTEM_SCHEMAS and set(g["norm"]) != {"USAGE"}


def _covers(g: dict[str, Any], names: frozenset[str]) -> bool:
    return bool(set(g["norm"]) & (names | _ALL))


def _has_select(grants: list[dict[str, Any]], schema: str, table: str | None = None) -> bool:
    for g in grants:
        if not _covers(g, frozenset({"SELECT"})):
            continue
        if g["scope"] == "global":
            return True
        same_schema = (g["schema"] or "").lower() == schema
        if g["scope"] == "schema" and same_schema:
            return True
        if g["scope"] == "table" and same_schema and table and (g["table"] or "").lower() == table:
            return True
    return False


def assess_grants(grants: list[dict[str, Any]], info: ServerInfo) -> dict[str, Any]:
    """Excess (beyond monitoring) and missing recommended privileges. Pure."""
    excess: list[dict[str, str]] = []
    for g in grants:
        flagged = [
            p
            for p, n in zip(g["privileges"], g["norm"], strict=True)
            if n in _EXCESS_PRIVS or n.endswith(" ADMIN")
        ]
        if g["grant_option"]:
            flagged.append("GRANT OPTION")
        for p in flagged:
            excess.append({"privilege": p, "on": g["on"], "scope": g["scope"]})
    missing: list[dict[str, Any]] = []
    for label, names, tools_ in RECOMMENDED_GRANTS:
        if not any(g["scope"] == "global" and _covers(g, names) for g in grants):
            missing.append({"grant": label, "degrades": list(tools_)})
    if info.is_mariadb and info.at_least(10, 5, 1):
        names = frozenset({"SLAVE MONITOR", "REPLICA MONITOR"})
        if not any(g["scope"] == "global" and _covers(g, names) for g in grants):
            missing.append({"grant": "SLAVE MONITOR", "degrades": ["replication_status"]})
    if not _has_select(grants, "performance_schema"):
        missing.append(
            {"grant": "SELECT ON performance_schema.*", "degrades": list(_PERF_SCHEMA_TOOLS)}
        )
    if not _has_select(grants, "mysql", "user"):
        missing.append({"grant": "SELECT ON mysql.user", "degrades": ["users", "health_check"]})
    if not any(_sees_app_tables(g) for g in grants):
        missing.append({"grant": "SELECT ON <app_schema>.*", "degrades": list(_APP_SCHEMA_TOOLS)})
    return {"excess": excess, "missing": missing}


def grant_findings(assessment: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    excess = assessment.get("excess") or []
    if excess:
        shown = sorted({f"{e['privilege']} on {e['on']}" for e in excess})
        out.append(
            make_finding(
                "access_excess_privileges",
                "critical",
                "security",
                "Monitoring account has privileges beyond monitoring",
                f"{len(shown)} grant(s) allow writes or administration: "
                f"{'; '.join(shown[:8])}{'; ...' if len(shown) > 8 else ''}.",
                "Connect with an account that only has SELECT, PROCESS and REPLICATION CLIENT "
                "(see the README); a leaked MCP session should not be able to change data.",
            )
        )
    missing = assessment.get("missing") or []
    if missing:
        parts = [f"{m['grant']} ({', '.join(m['degrades'][:4])})" for m in missing]
        out.append(
            make_finding(
                "access_missing_grants",
                "warning",
                "security",
                "Monitoring account lacks recommended grants",
                "Missing: " + "; ".join(parts) + ". These tools will report partial data.",
                "GRANT the missing privileges to the monitoring account.",
            )
        )
    return out


CONSUMER_NEEDS: dict[str, tuple[str, ...]] = {
    "statements_digest": ("query_review", "top_queries", "explain_digest"),
    "global_instrumentation": ("io_hotspots", "memory_usage", "lock_waits"),
    "thread_instrumentation": ("memory_usage",),
}
INSTRUMENT_NEEDS: dict[str, tuple[str, ...]] = {
    "wait/lock/metadata/sql/mdl": ("lock_waits",),
    "wait/io/table/sql/handler": ("io_hotspots",),
    "wait/io/file/innodb/innodb_data_file": ("io_hotspots",),
    "statement/sql/select": ("query_review", "top_queries"),
}


def instrumentation_findings(instr: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    if instr.get("performance_schema") is False:
        out.append(
            make_finding(
                "instrumentation_perf_schema_off",
                "warning",
                "observability",
                "performance_schema is OFF",
                "query_review, io_hotspots, memory_usage, lock_waits and top_queries have no data.",
                "Set performance_schema = ON in the server config and restart.",
            )
        )
        return out
    parts: list[str] = []
    for kind in ("consumers_disabled", "instruments_disabled"):
        for item in instr.get(kind) or []:
            parts.append(f"{item['name']} ({', '.join(item['needed_by'])})")
    mem = instr.get("memory_instruments") or {}
    if mem and not mem.get("enabled"):
        parts.append("memory/% instruments (memory_usage)")
    if parts:
        out.append(
            make_finding(
                "instrumentation_disabled",
                "info",
                "observability",
                "Some performance_schema instrumentation is disabled",
                "Disabled: " + "; ".join(parts) + ".",
                "UPDATE performance_schema.setup_consumers / setup_instruments SET ENABLED = "
                "'YES' (or set the matching performance-schema-* options at startup).",
            )
        )
    session = instr.get("session") or {}
    if session.get("read_only_transaction") is False:
        out.append(
            make_finding(
                "session_not_read_only",
                "warning",
                "security",
                "Session is not in read-only transaction mode",
                "SET SESSION TRANSACTION READ ONLY did not take effect on this connection.",
                "Use an account with only monitoring privileges; the server does not rely on "
                "this setting alone.",
            )
        )
    return out


PROXY_HINT = (
    "The source address is the proxy, not the real client: blocking, host_cache counters and "
    "connect errors for it affect every client behind it. Use the proxy's own connection and "
    "query statistics to find the client."
)
CLIENT_ERRORS_WARNING_PCT = 80.0  # a host this close to max_connect_errors gets blocked soon
CLIENT_DOMINANT_SHARE_PCT = 50.0  # one account holding more than this share of connections ...
CLIENT_DOMINANT_MIN_CONNECTIONS = 10  # ... when at least this many are open


def client_findings(ca: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from client_activity(): blocked hosts, hosts near max_connect_errors, a
    single account holding most connections. Pure. Missing sources go to ``skipped``."""
    reason = _unavailable_reason(ca)
    if reason:
        skipped.append(_skipped("clients", reason))
        return []
    for item in ca.get("skipped_checks") or []:
        skipped.append(_skipped(f"clients.{item.get('check')}", str(item.get("reason"))))
    out: list[Finding] = []
    max_errors = _to_float(ca.get("max_connect_errors"))
    blocked: list[str] = []
    near: list[str] = []
    proxy_info = ca.get("proxy_in_path") or {}
    for h in ca.get("hosts") or []:
        label = str(h.get("ip") or h.get("host") or "?")
        if h.get("proxy"):
            label += f" [{h['proxy']} proxy: not the real client]"
        errors = _to_float(h.get("connect_errors")) or 0
        if h.get("blocked"):
            blocked.append(f"{label} ({int(errors)} connect errors)")
        elif max_errors and errors >= max_errors * CLIENT_ERRORS_WARNING_PCT / 100.0:
            near.append(f"{label} ({int(errors)} of {int(max_errors)})")
    proxy_hint = " " + PROXY_HINT if any(h.get("proxy") for h in ca.get("hosts") or []) else ""
    if blocked:
        out.append(
            make_finding(
                "client_host_blocked",
                "critical",
                "connections",
                f"{len(blocked)} client host(s) blocked by max_connect_errors",
                "Blocked: " + ", ".join(blocked[:10]) + "." + proxy_hint,
                "Find why connections from these hosts fail (network checks, bad credentials, "
                "load balancer health probes). An operator can run FLUSH HOSTS or raise "
                "max_connect_errors; this server never does either.",
            )
        )
    if near:
        out.append(
            make_finding(
                "client_host_near_block",
                "warning",
                "connections",
                f"{len(near)} client host(s) within {100 - int(CLIENT_ERRORS_WARNING_PCT)}% of "
                "max_connect_errors",
                "Near the limit: " + ", ".join(near[:10]) + "." + proxy_hint,
                "Find the failing connection attempts before the host is blocked "
                "(Connection_errors_*, Aborted_connects, the error log).",
            )
        )
    if proxy_info.get("detected"):
        parts = []
        for p in (proxy_info.get("proxies") or [])[:5]:
            share = p.get("share_pct")
            parts.append(
                f"{p.get('name')} at {p.get('host')} ({p.get('current_connections', 0)} open "
                f"connections{f', {share}%' if share else ''}; evidence: "
                f"{', '.join(p.get('evidence') or [])})"
            )
        out.append(
            make_finding(
                "client_proxy_in_path",
                "info",
                "connections",
                "Client connections arrive through a proxy",
                "; ".join(parts) + ". Per-host figures (accounts, host_cache, connect errors) "
                "describe the proxy address, not the real clients.",
                "Read per-client attribution from the proxy (ProxySQL stats_mysql_connection_pool "
                "and query digest, MaxScale session list, Router logs). Any change of topology "
                "(failover, maintenance) must also be applied to the proxy's server list.",
            )
        )
    total = _to_float(ca.get("total_current_connections")) or 0
    if total >= CLIENT_DOMINANT_MIN_CONNECTIONS:
        top = max(
            ca.get("accounts") or [{}], key=lambda a: _to_float(a.get("current_connections")) or 0
        )
        cur = _to_float(top.get("current_connections")) or 0
        if cur / total * 100.0 > CLIENT_DOMINANT_SHARE_PCT:
            out.append(
                make_finding(
                    "client_account_dominant",
                    "info",
                    "connections",
                    f"Account {top.get('user')}@{top.get('host')} holds "
                    f"{cur / total * 100:.0f}% of the connections"
                    + (
                        f" (via {top['via_proxy']}, the host is the proxy)"
                        if top.get("via_proxy")
                        else ""
                    ),
                    f"{int(cur)} of {int(total)} open connections belong to one account.",
                    "Check that this application uses a connection pool of a sensible size and "
                    "that other clients are not starved of max_connections.",
                )
            )
    return out
