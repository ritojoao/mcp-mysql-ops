"""No finding on a flavor may suggest syntax that flavor lacks.

health_check and config_review run over fake MySQL 5.7, 8.0, 8.4 and MariaDB 10.6, 11.8 servers,
including a variant with deliberately bad settings so many rules fire. Every string in the result
(titles, details, recommendations, any SQL text) is matched against a table of syntax by flavor.
The table is driven by ``compat.ServerInfo``, so it follows the same version gates as the code.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.compat import ServerInfo
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, PROFILES, VersionProfile, profile_session

BAD_SETTINGS = {
    "innodb_flush_log_at_trx_commit": "0",
    "sync_binlog": "0",
    "binlog_format": "STATEMENT",
    "innodb_buffer_pool_size": str(128 * 1024**2),
    "max_connections": "5000",
    "skip_name_resolve": "OFF",
    "local_infile": "ON",
    "sql_mode": "",
    "log_bin": "OFF",
    "slow_query_log": "OFF",
    "innodb_flush_method": "fsync",
    "query_cache_type": "ON",
    "query_cache_size": "67108864",
    "long_query_time": "10",
    "gtid_mode": "OFF",
    "enforce_gtid_consistency": "OFF",
    "read_only": "0",
    "super_read_only": "0",
    "tmp_table_size": str(1024**2),
    "max_heap_table_size": str(1024**2),
    "table_open_cache": "100",
    "innodb_io_capacity": "100",
    "innodb_log_file_size": str(8 * 1024**2),
    "binlog_expire_logs_seconds": "0",
    "expire_logs_days": "0",
}


def _flavors() -> list[VersionProfile]:
    by_id = {p.id: p for p in PROFILES}
    base80, base57, maria = by_id["mysql-8.0.36"], by_id["mysql-5.7.44"], by_id["mariadb-10.6.18"]
    extra = [
        replace(
            base80,
            id="mysql-8.4.0",
            info=MYSQL84,
            variables={**base80.variables, "version": "8.4.0"},
        ),
        replace(
            maria,
            id="mariadb-11.8.2",
            info=MARIADB118,
            variables={**maria.variables, "version": "11.8.2-MariaDB"},
        ),
    ]
    out = [*PROFILES, *extra]
    # The same flavors again with bad settings, so the rules have something to say.
    out += [
        replace(p, id=p.id + "-bad", variables={**p.variables, **BAD_SETTINGS})
        for p in (base57, base80, maria, *extra)
    ]
    # use_invisible_indexes exists only in MySQL 8's optimizer_switch.
    out += [
        replace(
            p,
            id=p.id + "-invisible",
            variables={**p.variables, "optimizer_switch": "use_invisible_indexes=on"},
        )
        for p in (base80, extra[0])
    ]
    return out


def _forbidden(info: ServerInfo) -> list[tuple[str, str]]:
    """(regex, why) for syntax this server does not have, derived from compat."""
    rules: list[tuple[str, str]] = []
    mysql8 = not info.is_mariadb and info.at_least(8, 0, 0)
    if not mysql8:  # SET PERSIST: MySQL 8.0+ only
        rules.append((r"\bSET\s+PERSIST(_ONLY)?\b", "SET PERSIST needs MySQL 8.0+"))
        rules.append((r"\bINVISIBLE\b(?!\s*/)", "INVISIBLE indexes need MySQL 8.0+"))
        rules.append((r"\bRESET\s+PERSIST\b", "RESET PERSIST needs MySQL 8.0+"))
    if info.is_mariadb or not info.at_least(8, 0, 22):
        rules.append((r"performance_schema\.error_log", "error_log table needs MySQL 8.0.22+"))
    if info.is_mariadb or not info.at_least(8, 0, 23):
        rules.append((r"\bCHANGE\s+REPLICATION\s+SOURCE\b", "needs MySQL 8.0.23+"))
        rules.append((r"\bSHOW\s+REPLICA\s+STATUS\b", "needs MySQL 8.0.22+ (MariaDB 10.5.1+)"))
        rules.append((r"\bSTART\s+REPLICA\b|\bSTOP\s+REPLICA\b", "needs MySQL 8.0.22+"))
    if not info.is_mariadb and not info.at_least(8, 0, 22):
        rules.append((r"\bSHOW\s+REPLICA\s+STATUS\b", "SHOW REPLICA STATUS needs 8.0.22+"))
    if info.is_mariadb:
        rules.append((r"\bsuper_read_only\b", "MariaDB has no super_read_only"))
        rules.append((r"\bCHANGE\s+REPLICATION\s+SOURCE\b", "MariaDB uses CHANGE MASTER"))
        rules.append((r"\bgtid_mode\b", "MariaDB has no gtid_mode"))
    if not mysql8 and not info.is_mariadb:  # 5.7
        rules.append((r"\bbinlog_expire_logs_seconds\b", "5.7 uses expire_logs_days"))
    if info.is_mariadb and not info.at_least(10, 6, 0):
        rules.append((r"\bIGNORED\b", "IGNORED indexes need MariaDB 10.6+"))
    if not info.is_mariadb:
        rules.append((r"\bIGNORED\b", "IGNORED indexes are MariaDB only"))
    return rules


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


@pytest.fixture(params=_flavors(), ids=lambda p: p.id)
def profile(request) -> VersionProfile:
    return request.param


def _texts(profile: VersionProfile) -> list[str]:
    s = profile_session(profile)
    out: list[str] = []
    for result in (tools.health_check(s, budget_seconds=0), tools.config_review(s)):
        out += list(_strings(result.get("findings", [])))
    # SQL the tools sent to the server is syntax too; the fake answers per flavor.
    out += [sql for sql, _ in s.queries]
    return out


def test_no_hint_uses_syntax_the_flavor_lacks(profile):
    bad = []
    for text in _texts(profile):
        for pattern, why in _forbidden(profile.info):
            if re.search(pattern, text, re.I):
                bad.append(f"{why}: {text[:200]}")
    assert not bad, "\n".join(bad)


def test_forbidden_table_follows_compat():
    assert any("PERSIST" in p for p, _ in _forbidden(MYSQL57))
    assert any("PERSIST" in p for p, _ in _forbidden(MARIADB118))
    assert not any("PERSIST" in p for p, _ in _forbidden(MYSQL84))
    assert any("error_log" in p for p, _ in _forbidden(ServerInfo("mysql", (8, 0, 21), "8.0.21")))
    assert not any("error_log" in p for p, _ in _forbidden(MYSQL84))


def test_bad_variants_produce_findings():
    """Guard against a vacuous pass: the bad-settings variants must fire rules."""
    for p in _flavors():
        if p.id.endswith("-bad"):
            s = profile_session(p)
            assert len(tools.config_review(s)["findings"]) >= 3, p.id


# --- perf_schema_readiness advice ------------------------------------------------------------

_STATE_CHANGING = re.compile(r"\b(SET|UPDATE|INSERT|DELETE|TRUNCATE|CALL)\b")


def test_readiness_advice_is_text_only_and_flavor_correct(profile):
    """The readiness advice names startup options and variables only: no statement that changes
    settings, and nothing MySQL-only on MariaDB (transaction consumers, SET PERSIST)."""
    s = profile_session(profile)
    out = tools.perf_schema_readiness(s)
    report = tools.health_check(s, budget_seconds=0)
    texts = list(_strings(out)) + [
        t
        for f in report["findings"]
        if str(f["id"]).startswith("perf_schema_")
        for t in _strings(f)
    ]
    for text in texts:
        assert not _STATE_CHANGING.search(text), text
        for pattern, why in _forbidden(profile.info):
            assert not re.search(pattern, text, re.I), f"{why}: {text[:200]}"
    assert not any(_STATE_CHANGING.search(sql) for sql, _ in s.queries)
