"""Finding catalog entries: schema findings. Pure data; no I/O.

Aggregated by ``rules/catalog.py``; see there for the entry layout and the drift test.
"""

from __future__ import annotations

# code -> (default severity, category, title, meaning, how to verify, remediation)
RAW: dict[str, tuple[str, str, str, str, str, str]] = {
    # schema
    "fk_type_mismatch": (
        "warning",
        "schema",
        "Foreign key columns differ from the columns they reference",
        "Mismatched types or collations force implicit conversions and make FK changes fail.",
        "Run schema_review (fk_type_mismatch section) or table_detail on the table.",
        "Align the child column with the parent type and collation as a planned ALTER.",
    ),
    "table_stats_drift": (
        "warning",
        "schema",
        "Table statistics are far from the row estimate on a hot table",
        "Persisted InnoDB statistics (mysql.innodb_table_stats n_rows) differ strongly from "
        "TABLE_ROWS while the table is busy, so the optimizer plans with stale numbers.",
        "Run table_detail on the table: stats_freshness (rows_drift_pct, age_days, "
        "worst_drift_index, auto_recalc_effective, table_options) and io.operations.",
        "ANALYZE TABLE is a metadata-only write left to the operator; check "
        "innodb_stats_auto_recalc and the per-table STATS_* options.",
    ),
    "definer_missing": (
        "warning",
        "schema",
        "Stored objects have a definer account that does not exist",
        "Views, routines, triggers or events fail with error 1449 when run (critical when an "
        "object is in active use).",
        "Run schema_review (stored objects section).",
        "Recreate the missing account, or recreate the object with an existing definer.",
    ),
    "definer_superuser_sql_security_definer": (
        "warning",
        "schema",
        "SQL SECURITY DEFINER objects run with a SUPER account",
        "Callers get the privileges of the definer through these objects (info when the "
        "account is not exposed).",
        "Run schema_review (stored objects section).",
        "Use SQL SECURITY INVOKER, or a definer holding only the privileges the object needs.",
    ),
    "events_enabled_scheduler_off": (
        "warning",
        "schema",
        "Events are ENABLED but event_scheduler is OFF",
        "The events never run, which usually means a missed job.",
        "SELECT @@event_scheduler; schema_review.",
        "Enable event_scheduler in the server configuration, or disable the events on purpose.",
    ),
}
