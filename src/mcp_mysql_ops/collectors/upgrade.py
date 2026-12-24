"""Upgrade readiness for MySQL 5.7 to 8.0, 8.0 to 8.4 and 8.4 to 9.0 (read-only)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pymysql

from .. import advisor
from ..db import Session
from ..rules.upgrade import UPGRADE_57_DEFAULTS
from ._common import SYSTEM_SCHEMAS


def _upgrade_sql_lists(words: Sequence[str]) -> tuple[str, list[str]]:
    return ",".join(["%s"] * len(words)), list(words)


def upgrade_check(s: Session, target: str | None = None) -> dict[str, Any]:
    """Read-only readiness report for 5.7 -> 8.0, 8.0 -> 8.4 and 8.4 -> 9.0 (cumulative).

    Fixed SELECTs over information_schema, mysql.user and global variables; each check is
    isolated and lands in ``skipped_checks`` when the account cannot run it. Raises ValueError
    for an unknown target or one that is not newer than the server.
    """
    if target is not None and target not in advisor.UPGRADE_TARGETS:
        raise ValueError(
            f"unknown target {target!r}; valid targets: {', '.join(advisor.UPGRADE_TARGETS)}"
        )
    server = {"flavor": s.info.flavor, "version": s.info.version_str}
    if s.info.is_mariadb:
        reason = (
            "MariaDB is not upgraded to a MySQL release; the MySQL 5.7/8.0/8.4 rules do not apply"
        )
        return {
            "server": server,
            "target": target,
            "unsupported_target": True,
            "reason": reason,
            "path": [],
            "findings": [],
            "counts_by_severity": advisor.counts_by_severity([]),
            "skipped_checks": [{"check": "all", "reason": reason}],
        }
    if target is None and advisor.upgrade_current(s.info.version) == advisor.UPGRADE_TARGETS[-1]:
        # Not a caller error: the server already runs the newest series these rules know.
        reason = (
            f"MySQL {s.info.version_str} is already on the newest series these upgrade rules "
            f"cover ({advisor.UPGRADE_TARGETS[-1]}); there is no later target to check"
        )
        return {
            "server": server,
            "target": None,
            "unsupported_target": True,
            "reason": reason,
            "path": [],
            "findings": [],
            "counts_by_severity": advisor.counts_by_severity([]),
            "skipped_checks": [{"check": "all", "reason": reason}],
        }
    path = advisor.upgrade_path(s.info.version, target)
    target = path[-1][1]
    steps = set(path)
    skipped: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []

    def guarded(name: str, fn: Any) -> None:
        try:
            fn()
        except pymysql.err.MySQLError as exc:
            skipped.append({"check": name, "reason": str(exc.args[-1]) if exc.args else str(exc)})

    guarded("variables", lambda: _upgrade_variables(s, path, findings, skipped))
    guarded("native_password_accounts", lambda: _upgrade_native(s, target, findings))
    guarded("utf8mb3", lambda: _upgrade_utf8mb3(s, findings))
    guarded("column_types", lambda: _upgrade_column_types(s, findings))
    guarded("reserved_words", lambda: _upgrade_reserved(s, path, findings))
    if ("5.7", "8.0") in steps:
        guarded("partitioned_tables", lambda: _upgrade_partitions(s, findings))
        skipped.append(
            {
                "check": "old_temporal_columns",
                "reason": "pre-5.6.4 temporal formats are not visible in information_schema; "
                "run mysqlcheck --check-upgrade or MySQL Shell util.checkForServerUpgrade",
            }
        )
    findings.sort(key=lambda f: advisor.SEVERITIES.index(f["severity"]))
    return {
        "server": server,
        "target": target,
        "path": [f"{a}->{b}" for a, b in path],
        "findings": findings,
        "counts_by_severity": advisor.counts_by_severity(findings),
        "skipped_checks": skipped,
    }


def _upgrade_variables(
    s: Session,
    path: Sequence[tuple[str, str]],
    findings: list[dict[str, Any]],
    skipped: list[dict[str, str]],
) -> None:
    rules: dict[str, tuple[str, str, str]] = {}  # name -> (kind, default, note)
    for step in path:
        for name, kind, default, note in advisor.UPGRADE_VARIABLES.get(step, ()):
            if name not in rules or kind == "removed":
                rules[name] = (kind, default, note)
    modes = [m for step in path for m in advisor.UPGRADE_REMOVED_SQL_MODES.get(step, ())]
    names = [*rules, "sql_mode"]
    values = s.variables(names)
    set_by_user: set[str] | None = None
    if rules and s.info.at_least(8, 0, 0):
        marks, args = _upgrade_sql_lists(list(rules))
        try:
            rows = s.all(
                "SELECT VARIABLE_NAME, VARIABLE_SOURCE FROM performance_schema.variables_info "
                f"WHERE VARIABLE_NAME IN ({marks}) AND VARIABLE_SOURCE <> 'COMPILED'",
                args,
            )
            set_by_user = {str(r["VARIABLE_NAME"]).lower() for r in rows}
        except pymysql.err.MySQLError as exc:
            skipped.append(
                {
                    "check": "variables_info",
                    "reason": f"{exc.args[-1]}; comparing with documented defaults instead",
                }
            )
    on_57 = not s.info.at_least(8, 0, 0)
    if rules and on_57:
        skipped.append(
            {
                "check": "variables_in_config_files",
                "reason": "5.7 does not record where a value was set; a variable written in "
                "my.cnf with its default value is not reported",
            }
        )
    hits: dict[str, list[dict[str, Any]]] = {"removed": [], "deprecated": []}
    for name, (kind, default, note) in rules.items():
        if name not in values:
            continue
        value = values[name]
        if on_57:
            default = UPGRADE_57_DEFAULTS.get(name, default)
        if set_by_user is not None:
            changed = name in set_by_user
        elif name in advisor.UPGRADE_SOURCE_ONLY:
            continue
        else:
            changed = str(value).lower() != default.lower()
        if changed:
            hits[kind].append({"variable": name, "value": value, "note": note})
    if hits["removed"]:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_removed_variables",
                "critical",
                f"{len(hits['removed'])} variable(s) removed in the target and set to a "
                "non-default value",
                hits["removed"],
                "Remove them from my.cnf (and SET PERSIST state) before the upgrade; the new "
                "server refuses to start with an unknown option.",
            )
        )
    if hits["deprecated"]:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_deprecated_variables",
                "info",
                f"{len(hits['deprecated'])} deprecated variable(s) set to a non-default value",
                hits["deprecated"],
                "Still accepted by the target; move to the replacement named in each note.",
            )
        )
    sql_mode = {m.strip().upper() for m in str(values.get("sql_mode") or "").split(",")}
    bad = [m for m in modes if m in sql_mode]
    if bad:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_removed_sql_mode",
                "critical",
                "Global sql_mode contains modes removed in the target",
                bad,
                "Remove these modes from sql_mode in my.cnf; the new server rejects them.",
            )
        )


_UPGRADE_ROW_CAP = 200


def _count_text(n: int) -> str:
    """Return the count, prefixed with "at least" when the row cap truncated the result."""
    return f"at least {n}" if n >= _UPGRADE_ROW_CAP else str(n)


def _upgrade_native(s: Session, target: str, findings: list[dict[str, Any]]) -> None:
    severity = advisor.UPGRADE_NATIVE_PASSWORD_SEVERITY.get(target)
    if severity is None:
        return
    rows = s.all(
        "SELECT User, Host FROM mysql.user WHERE plugin = 'mysql_native_password' "
        "AND User NOT IN ('mysql.sys', 'mysql.session', 'mysql.infoschema') "
        f"ORDER BY User, Host LIMIT {_UPGRADE_ROW_CAP}"
    )
    if not rows:
        return
    state = "disabled by default in 8.4" if target == "8.4" else "removed in 9.0"
    findings.append(
        advisor.upgrade_finding(
            "upgrade_native_password",
            severity,
            f"{_count_text(len(rows))} account(s) use mysql_native_password, {state}",
            [f"'{r['User']}'@'{r['Host']}'" for r in rows[:50]],
            "ALTER USER ... IDENTIFIED WITH caching_sha2_password BY '...' after checking that "
            "client libraries support it; this server never changes accounts.",
        )
    )


def _upgrade_utf8mb3(s: Session, findings: list[dict[str, Any]]) -> None:
    marks, args = _upgrade_sql_lists(SYSTEM_SCHEMAS)
    cols = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, COUNT(DISTINCT TABLE_NAME) AS tables_n, "
        "COUNT(*) AS columns_n FROM information_schema.COLUMNS "
        f"WHERE CHARACTER_SET_NAME IN ('utf8', 'utf8mb3') AND TABLE_SCHEMA NOT IN ({marks}) "
        "GROUP BY TABLE_SCHEMA ORDER BY columns_n DESC LIMIT 50",
        args,
    )
    tabs = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, COUNT(*) AS tables_n "
        "FROM information_schema.TABLES WHERE TABLE_TYPE = 'BASE TABLE' "
        f"AND TABLE_COLLATION REGEXP '^utf8(mb3)?_' AND TABLE_SCHEMA NOT IN ({marks}) "
        "GROUP BY TABLE_SCHEMA ORDER BY tables_n DESC LIMIT 50",
        args,
    )
    if cols or tabs:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_utf8mb3",
                "info",
                "utf8mb3 columns or tables (deprecated; utf8mb4 is the default from 8.0)",
                {"columns_by_schema": cols, "tables_by_schema": tabs},
                "Plan a conversion to utf8mb4 (check index key lengths and the new "
                "utf8mb4_0900_ai_ci default collation first); utf8mb3 still works after "
                "the upgrade. schema_review lists the individual columns (utf8mb3_columns).",
            )
        )


_UPGRADE_SCHEMA_CAP = 50
_UPGRADE_COLUMN_CAP = 50
_ZEROFILL_SQL = "LOCATE('zerofill', COLUMN_TYPE) > 0"
_FLOAT_MD_SQL = "COLUMN_TYPE REGEXP '^(float|double|real)[(][0-9]+,[0-9]+[)]'"
_DISPLAY_WIDTH_SQL = (
    "COLUMN_TYPE REGEXP '^(tinyint|smallint|mediumint|int|bigint)[(][0-9]+[)]' "
    "AND COLUMN_TYPE <> 'tinyint(1)'"
)


def _upgrade_column_types(s: Session, findings: list[dict[str, Any]]) -> None:
    marks, args = _upgrade_sql_lists(SYSTEM_SCHEMAS)
    rows = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, "
        f"SUM({_ZEROFILL_SQL}) AS zerofill_n, "
        f"SUM({_FLOAT_MD_SQL}) AS float_md_n, "
        f"SUM({_DISPLAY_WIDTH_SQL}) AS display_width_n, "
        f"SUM({_ZEROFILL_SQL} OR {_FLOAT_MD_SQL} OR ({_DISPLAY_WIDTH_SQL})) AS matched_n "
        f"FROM information_schema.COLUMNS WHERE TABLE_SCHEMA NOT IN ({marks}) "
        "GROUP BY TABLE_SCHEMA "
        "HAVING zerofill_n + float_md_n + display_width_n > 0 "
        f"LIMIT {_UPGRADE_SCHEMA_CAP + 1}",
        args,
    )
    if not rows:
        return
    cols = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, TABLE_NAME AS table_name, "
        "COLUMN_NAME AS column_name, COLUMN_TYPE AS column_type, "
        f"{_ZEROFILL_SQL} AS zerofill_n, {_FLOAT_MD_SQL} AS float_md_n, "
        f"({_DISPLAY_WIDTH_SQL}) AS display_width_n "
        f"FROM information_schema.COLUMNS WHERE TABLE_SCHEMA NOT IN ({marks}) "
        f"AND ({_ZEROFILL_SQL} OR {_FLOAT_MD_SQL} OR ({_DISPLAY_WIDTH_SQL})) "
        f"ORDER BY ({_ZEROFILL_SQL} OR {_FLOAT_MD_SQL}) DESC, "
        f"TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION LIMIT {_UPGRADE_COLUMN_CAP}",
        args,
    )
    evidence = []
    for row in rows[:_UPGRADE_SCHEMA_CAP]:
        matched = int(row.pop("matched_n", 0) or 0)
        listed = [
            {
                "table_name": c.get("table_name"),
                "column_name": c.get("column_name"),
                "column_type": c.get("column_type"),
                "attributes": [
                    label
                    for label, key in (
                        ("zerofill", "zerofill_n"),
                        ("float_md", "float_md_n"),
                        ("display_width", "display_width_n"),
                    )
                    if c.get(key)
                ],
            }
            for c in cols
            if c["schema_name"] == row["schema_name"]
        ]
        # The column cap is shared, so only a schema with unlisted matches is marked.
        cut = len(listed) < matched
        evidence.append({**row, "columns": listed, "columns_truncated": cut})
    title = "Columns using ZEROFILL, FLOAT(M,D) or integer display width (deprecated)"
    if len(rows) > _UPGRADE_SCHEMA_CAP:
        title += f"; only {_UPGRADE_SCHEMA_CAP} schemas are listed"
    findings.append(
        advisor.upgrade_finding(
            "upgrade_deprecated_column_types",
            "info",
            title,
            evidence,
            "They still work in 8.0 and 8.4; drop the attribute or use LPAD/ROUND in the "
            "query at a convenient time.",
        )
    )


def _upgrade_reserved(
    s: Session, path: Sequence[tuple[str, str]], findings: list[dict[str, Any]]
) -> None:
    reserved = {w for step in path for w in advisor.UPGRADE_RESERVED_WORDS.get(step, ())}
    # INTERSECT became reserved in 8.0.31, inside the 8.0 series.
    if ("8.0", "8.4") in path and not s.info.at_least(8, 0, 31):
        reserved.add("INTERSECT")
    words = sorted(reserved)
    if not words:
        return
    marks, args = _upgrade_sql_lists(words)
    sys_marks, sys_args = _upgrade_sql_lists(SYSTEM_SCHEMAS)
    cols = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, TABLE_NAME AS table_name, COLUMN_NAME AS name "
        f"FROM information_schema.COLUMNS WHERE UPPER(COLUMN_NAME) IN ({marks}) "
        f"AND TABLE_SCHEMA NOT IN ({sys_marks}) ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 200",
        args + sys_args,
    )
    tabs = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, TABLE_NAME AS name "
        f"FROM information_schema.TABLES WHERE UPPER(TABLE_NAME) IN ({marks}) "
        f"AND TABLE_SCHEMA NOT IN ({sys_marks}) ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 200",
        args + sys_args,
    )
    if cols or tabs:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_reserved_words",
                "warning",
                "Identifiers that become reserved words in the target",
                {"columns": cols, "tables": tabs},
                "Queries that use these names unquoted fail to parse after the upgrade; quote "
                "them with backticks in application SQL, views, routines and triggers, or rename.",
            )
        )


def _upgrade_partitions(s: Session, findings: list[dict[str, Any]]) -> None:
    marks, args = _upgrade_sql_lists(SYSTEM_SCHEMAS)
    rows = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, TABLE_NAME AS table_name, ENGINE AS engine "
        "FROM information_schema.TABLES WHERE TABLE_TYPE = 'BASE TABLE' "
        "AND LOCATE('partitioned', CREATE_OPTIONS) > 0 AND ENGINE <> 'InnoDB' "
        f"AND TABLE_SCHEMA NOT IN ({marks}) ORDER BY TABLE_SCHEMA, TABLE_NAME "
        f"LIMIT {_UPGRADE_ROW_CAP}",
        args,
    )
    if rows:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_non_innodb_partitions",
                "critical",
                f"{_count_text(len(rows))} partitioned table(s) use an engine without "
                "native partitioning",
                rows,
                "MySQL 8.0 supports partitioning only in InnoDB; ALTER TABLE ... ENGINE=InnoDB "
                "or remove the partitioning before the upgrade.",
            )
        )
