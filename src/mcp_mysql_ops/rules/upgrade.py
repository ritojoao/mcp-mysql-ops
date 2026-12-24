"""Advisor rules: upgrade. Pure functions; no I/O."""

from __future__ import annotations

from typing import Any

from ._core import _RANK

# ---------------------------------------------------------------------------
# Upgrade readiness (5.7 -> 8.0 -> 8.4 -> 9.0). Rules are data; tools.upgrade_check runs them.

UPGRADE_ORDER = ("5.7", "8.0", "8.4", "9.0")
UPGRADE_TARGETS = UPGRADE_ORDER[1:]
UPGRADE_MIN_VERSION = (5, 7)

# (variable, kind, default, note). kind "removed": the server refuses to start with it in a
# config file (critical). kind "deprecated": still works, plan to drop it (info).
UPGRADE_VARIABLES: dict[tuple[str, str], tuple[tuple[str, str, str, str], ...]] = {
    ("5.7", "8.0"): (
        ("query_cache_type", "removed", "OFF", "the query cache is gone in 8.0"),
        ("query_cache_size", "removed", "1048576", "the query cache is gone in 8.0"),
        ("query_cache_limit", "removed", "1048576", "the query cache is gone in 8.0"),
        ("query_cache_min_res_unit", "removed", "4096", "the query cache is gone in 8.0"),
        ("query_cache_wlock_invalidate", "removed", "OFF", "the query cache is gone in 8.0"),
        ("innodb_file_format", "removed", "Barracuda", "only Barracuda exists in 8.0"),
        ("innodb_file_format_max", "removed", "Barracuda", "only Barracuda exists in 8.0"),
        ("innodb_file_format_check", "removed", "ON", "only Barracuda exists in 8.0"),
        ("innodb_large_prefix", "removed", "ON", "large prefixes are always on in 8.0"),
        ("innodb_support_xa", "removed", "ON", "XA support is always on in 8.0"),
        ("innodb_locks_unsafe_for_binlog", "removed", "OFF", "removed in 8.0"),
        ("sync_frm", "removed", "ON", "no .frm files in 8.0"),
        ("log_warnings", "removed", "2", "use log_error_verbosity in 8.0"),
        ("old_passwords", "removed", "0", "pre-4.1 hashing is gone"),
        ("secure_auth", "removed", "ON", "always on in 8.0"),
        ("show_compatibility_56", "removed", "OFF", "removed in 8.0"),
        ("max_tmp_tables", "removed", "32", "removed in 8.0"),
        ("tx_isolation", "removed", "REPEATABLE-READ", "renamed transaction_isolation"),
        ("tx_read_only", "removed", "OFF", "renamed transaction_read_only"),
        ("expire_logs_days", "deprecated", "0", "use binlog_expire_logs_seconds"),
    ),
    ("8.0", "8.4"): (
        (
            "default_authentication_plugin",
            "removed",
            "caching_sha2_password",
            "use authentication_policy",
        ),
        ("master_info_repository", "removed", "TABLE", "only TABLE exists in 8.4"),
        ("relay_log_info_repository", "removed", "TABLE", "only TABLE exists in 8.4"),
        ("expire_logs_days", "removed", "0", "use binlog_expire_logs_seconds"),
        ("binlog_transaction_dependency_tracking", "removed", "COMMIT_ORDER", "removed in 8.4"),
        ("transaction_write_set_extraction", "removed", "XXHASH64", "always XXHASH64 in 8.4"),
        ("avoid_temporal_upgrade", "removed", "OFF", "removed in 8.4"),
        ("show_old_temporals", "removed", "OFF", "removed in 8.4"),
        ("log_bin_use_v1_row_events", "removed", "OFF", "removed in 8.4"),
        ("innodb_log_file_size", "deprecated", "", "use innodb_redo_log_capacity (8.0.30+)"),
        ("innodb_log_files_in_group", "deprecated", "", "use innodb_redo_log_capacity (8.0.30+)"),
    ),
    ("8.4", "9.0"): (),
}
# The defaults above are the 8.0 ones; a 5.7 server that was never tuned reports these instead.
UPGRADE_57_DEFAULTS = {
    "default_authentication_plugin": "mysql_native_password",
    "master_info_repository": "FILE",
    "relay_log_info_repository": "FILE",
    "transaction_write_set_extraction": "OFF",
}
# innodb_log_file_size has no useful default to compare; only variables_info decides it.
UPGRADE_SOURCE_ONLY = frozenset({"innodb_log_file_size", "innodb_log_files_in_group"})

UPGRADE_REMOVED_SQL_MODES: dict[tuple[str, str], tuple[str, ...]] = {
    ("5.7", "8.0"): (
        "NO_AUTO_CREATE_USER",
        "DB2",
        "MAXDB",
        "MSSQL",
        "MYSQL323",
        "MYSQL40",
        "ORACLE",
        "POSTGRESQL",
        "NO_FIELD_OPTIONS",
        "NO_KEY_OPTIONS",
        "NO_TABLE_OPTIONS",
    ),
}

# Words that became reserved in the step; an unquoted identifier with this name stops parsing.
UPGRADE_RESERVED_WORDS: dict[tuple[str, str], tuple[str, ...]] = {
    ("5.7", "8.0"): (
        "CUBE", "CUME_DIST", "DENSE_RANK", "EMPTY", "EXCEPT", "FIRST_VALUE",
        "FUNCTION", "GROUPING", "GROUPS", "JSON_TABLE", "LAG", "INTERSECT", "LAST_VALUE",
        "LATERAL", "LEAD", "NTH_VALUE", "NTILE", "OF", "OVER", "PERCENT_RANK", "RANK",
        "RECURSIVE", "ROW", "ROWS", "ROW_NUMBER", "SYSTEM", "WINDOW", "OPTIMIZER_COSTS",
    ),
    ("8.0", "8.4"): ("QUALIFY", "TABLESAMPLE"),
    ("8.4", "9.0"): (),
}  # fmt: skip

# Severity of the mysql_native_password finding per target.
UPGRADE_NATIVE_PASSWORD_SEVERITY = {"8.0": None, "8.4": "warning", "9.0": "critical"}


def upgrade_current(version: tuple[int, int, int]) -> str:
    """Upgrade family of a MySQL version: 5.7, 8.0 (8.0-8.3), 8.4 (8.4-8.x) or 9.0 (9+)."""
    major_minor = (version[0], version[1])
    if major_minor < UPGRADE_MIN_VERSION:
        raise ValueError(
            f"upgrade_check supports MySQL 5.7 and later, not {version[0]}.{version[1]}"
        )
    current = UPGRADE_ORDER[0]
    for key in UPGRADE_ORDER:
        major, minor = (int(x) for x in key.split("."))
        if major_minor >= (major, minor):
            current = key
    return current


def upgrade_path(version: tuple[int, int, int], target: str | None) -> list[tuple[str, str]]:
    """Version steps from the server to ``target`` (default: the next one). Raises ValueError."""
    current = upgrade_current(version)
    if target is None:
        i = UPGRADE_ORDER.index(current)
        if i + 1 >= len(UPGRADE_ORDER):
            raise ValueError(f"no later upgrade target than {current}")
        target = UPGRADE_ORDER[i + 1]
    if target not in UPGRADE_TARGETS:
        raise ValueError(f"unknown target {target!r}; valid targets: {', '.join(UPGRADE_TARGETS)}")
    if UPGRADE_ORDER.index(target) <= UPGRADE_ORDER.index(current):
        raise ValueError(f"target {target} is not newer than the server ({current} family)")
    lo, hi = UPGRADE_ORDER.index(current), UPGRADE_ORDER.index(target)
    return [(UPGRADE_ORDER[i], UPGRADE_ORDER[i + 1]) for i in range(lo, hi)]


def upgrade_finding(
    id: str, severity: str, title: str, evidence: Any, advice: str
) -> dict[str, Any]:
    if severity not in _RANK:
        raise ValueError(f"unknown severity {severity!r}")
    return {
        "id": id,
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "advice": advice,
    }
