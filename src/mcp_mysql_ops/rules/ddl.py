"""Online-DDL advice per operation, flavor and version. Pure: no SQL, no DDL text is produced.

The matrix follows the MySQL 5.7/8.0/8.4 and MariaDB 10.6+/11.8 online DDL documentation. The
advice names the best ALGORITHM and LOCK the server can honor and what the operation costs; the
operator writes and rehearses the statement.
"""

from __future__ import annotations

from typing import Any

from ..compat import ServerInfo

OPERATIONS = (
    "add_column",
    "add_column_not_null_default",
    "drop_column",
    "rename_column",
    "change_column_type",
    "add_index",
    "drop_index",
    "add_fk",
    "change_charset",
    "optimize",
)

MB = 1024 * 1024
GB = 1024 * MB
REBUILD_MEDIUM_BYTES = 100 * MB
REBUILD_HIGH_BYTES = 1 * GB
INSTANT_ROW_VERSION_LIMIT = 64  # MySQL 8.0.29+: instant changes after this need a rebuild


def _entry(
    algorithm: str, lock: str, rebuild: bool, summary: str, caveats: list[str] | None = None
) -> dict[str, Any]:
    return {
        "algorithm": algorithm,
        "lock": lock,
        "rebuild": rebuild,
        "summary": summary,
        "caveats": list(caveats or []),
    }


def _add_column_entry(info: ServerInfo) -> dict[str, Any]:
    if info.is_mariadb:
        if info.at_least(10, 4, 0):
            return _entry(
                "INSTANT",
                "NONE",
                False,
                "MariaDB 10.4+ adds a column in any position as a metadata-only change.",
            )
        return _entry(
            "INSTANT",
            "NONE",
            False,
            "Before MariaDB 10.4 only a column added as the last column is instant.",
            ["Adding a column in the middle needs a rebuild (ALGORITHM=INPLACE)."],
        )
    if info.at_least(8, 0, 29):
        return _entry(
            "INSTANT",
            "NONE",
            False,
            "MySQL 8.0.29+ adds a column in any position as a metadata-only change.",
            [
                f"After {INSTANT_ROW_VERSION_LIMIT} instant row versions the next change "
                "rebuilds the table; OPTIMIZE or any table rebuild resets the counter."
            ],
        )
    if info.at_least(8, 0, 12):
        return _entry(
            "INSTANT",
            "NONE",
            False,
            "MySQL 8.0.12 to 8.0.28 adds a column instantly only as the last column.",
            [
                "Adding it in any other position falls back to ALGORITHM=INPLACE with a full "
                "table rebuild: place the new column last."
            ],
        )
    return _entry(
        "INPLACE",
        "NONE",
        True,
        "MySQL 5.7 has no INSTANT algorithm: the column is added in place with a table rebuild "
        "while DML keeps running.",
    )


def _compressed(row_format: str | None) -> bool:
    return str(row_format or "").lower() == "compressed"


def _operation_entry(operation: str, info: ServerInfo) -> dict[str, Any]:
    maria = info.is_mariadb
    if operation in ("add_column", "add_column_not_null_default"):
        out = _add_column_entry(info)
        if operation == "add_column_not_null_default":
            out["caveats"].insert(
                0,
                "A constant DEFAULT keeps it metadata-only; an expression default or an "
                "AUTO_INCREMENT column forces a rebuild, and a NOT NULL column without a "
                "DEFAULT gives existing rows the type zero value.",
            )
        else:
            out["caveats"].append("An AUTO_INCREMENT or stored generated column cannot be instant.")
        return out
    if operation == "drop_column":
        if (maria and info.at_least(10, 4, 0)) or (not maria and info.at_least(8, 0, 29)):
            caveats = (
                []
                if maria
                else [
                    f"After {INSTANT_ROW_VERSION_LIMIT} instant row versions the next change "
                    "rebuilds the table."
                ]
            )
            return _entry(
                "INSTANT", "NONE", False, "Dropping a column is a metadata-only change.", caveats
            )
        return _entry(
            "INPLACE",
            "NONE",
            True,
            "Dropping a column rebuilds the table in place; DML keeps running during the build.",
            ["Indexes and foreign keys that use the column must be handled first."],
        )
    if operation == "rename_column":
        caveats = [
            "Keep the data type unchanged; changing it as well turns this into a type change."
        ]
        if (maria and info.at_least(10, 5, 2)) or (not maria and info.at_least(8, 0, 28)):
            return _entry(
                "INSTANT", "NONE", False, "Renaming a column is metadata only here.", caveats
            )
        return _entry(
            "INPLACE",
            "NONE",
            False,
            "Renaming a column is an in-place metadata change without a table rebuild.",
            caveats,
        )
    if operation == "change_column_type":
        return _entry(
            "COPY",
            "SHARED",
            True,
            "A data type change copies the table and blocks writes while it runs.",
            [
                "Growing a VARCHAR inside the same length-byte class (up to 255 bytes, or above "
                "255 bytes) is the exception and can be INPLACE without a rebuild.",
                "Changing only nullability is an in-place rebuild.",
            ],
        )
    if operation == "add_index":
        out = _entry(
            "INPLACE",
            "NONE",
            False,
            "A secondary index is built in place without rebuilding the table while DML runs.",
            [
                "The first FULLTEXT index rebuilds the table, and FULLTEXT and SPATIAL indexes "
                "need LOCK=SHARED.",
                "Writes during the build go to an online log; a very write-heavy table can "
                "overflow it (innodb_online_alter_log_max_size).",
            ],
        )
        out["scans_table"] = True
        return out
    if operation == "drop_index":
        return _entry(
            "INPLACE",
            "NONE",
            False,
            "Dropping a secondary index is an in-place metadata change; no table rebuild.",
            [
                "Confirm no query plan or foreign key still needs it (unused_indexes lists "
                "candidates)."
            ],
        )
    if operation == "add_fk":
        out = _entry(
            "INPLACE",
            "NONE",
            False,
            "Adding a foreign key is in place only when foreign_key_checks is off for the "
            "session; with it on the server copies the table.",
            [
                "Turning the checks off skips validating existing rows: verify there are no "
                "orphan rows first and restore the setting in that session afterwards.",
                "Referencing and referenced columns need matching types and an index.",
            ],
        )
        out["scans_table"] = True
        return out
    if operation == "change_charset":
        return _entry(
            "COPY",
            "SHARED",
            True,
            "Converting the character set rewrites every text column: a table copy that blocks "
            "writes.",
            [
                "Changing only the table default character set (no conversion of existing "
                "columns) is a metadata change.",
                "A wider charset (utf8mb3 to utf8mb4) grows indexes and can exceed index key "
                "length limits.",
            ],
        )
    return _entry(  # optimize
        "INPLACE",
        "NONE",
        True,
        "OPTIMIZE TABLE on InnoDB is a table rebuild (ALTER TABLE ... FORCE) done in place with "
        "DML allowed, then it refreshes statistics.",
        [
            "It needs temporary space about the size of the table and brief exclusive metadata "
            "locks at the start and the end.",
            "It reclaims fragmented space and resets the instant row-version counter.",
        ],
    )


FULLTEXT_REBUILD_OPERATIONS = (
    "add_column",
    "add_column_not_null_default",
    "drop_column",
    "optimize",
)


def advise_operation(
    operation: str,
    info: ServerInfo,
    row_format: str | None = None,
    engine: str | None = None,
    has_fulltext: bool = False,
) -> dict[str, Any]:
    """Best algorithm, lock and rebuild flag for ``operation`` on this server version."""
    if operation not in OPERATIONS:
        raise ValueError(f"operation must be one of: {', '.join(OPERATIONS)}")
    out = _operation_entry(operation, info)
    if _compressed(row_format) and out["algorithm"] == "INSTANT":
        out.update(
            algorithm="INPLACE",
            lock="NONE",
            rebuild=True,
            summary="ROW_FORMAT=COMPRESSED tables cannot use INSTANT: the change rebuilds the "
            "table in place.",
        )
    innodb = not engine or engine.lower() == "innodb"
    if has_fulltext and innodb and operation in FULLTEXT_REBUILD_OPERATIONS:
        # A table with an InnoDB FULLTEXT index carries a hidden FTS_DOC_ID column, so these
        # operations rebuild it and block writes: no INSTANT, and no LOCK=NONE.
        if info.is_mariadb:
            algorithm, summary = "INPLACE", "A table with a FULLTEXT index is rebuilt in place"
        else:
            algorithm, summary = "COPY", "A table with a FULLTEXT index is rebuilt by copying it"
        out.update(
            algorithm=algorithm,
            lock="SHARED",
            rebuild=True,
            summary=f"{summary}: concurrent writes are blocked while it runs.",
        )
        out["caveats"].append(
            "Applies to any table with a FULLTEXT index, whatever the server version."
        )
    if engine and engine.lower() != "innodb":
        out.update(
            algorithm="COPY",
            lock="SHARED",
            rebuild=True,
            summary=f"{engine} tables are altered by copying the table; the online DDL rules "
            "describe InnoDB only.",
        )
        out["caveats"].append("Writes are blocked for the whole copy on this engine.")
    if out["algorithm"] == "INSTANT" and not info.is_mariadb:
        out["lock"] = "DEFAULT"  # MySQL rejects LOCK=NONE with INSTANT (error 1221)
    return out


def size_tier(total_bytes: int | None) -> str:
    """low, medium, high by table size (data plus indexes); unknown without a size."""
    if total_bytes is None:
        return "unknown"
    if total_bytes >= REBUILD_HIGH_BYTES:
        return "high"
    if total_bytes >= REBUILD_MEDIUM_BYTES:
        return "medium"
    return "low"


def assess_risks(
    entry: dict[str, Any],
    total_bytes: int | None,
    binlog_format: str | None,
    long_tx_count: int | None,
) -> dict[str, Any]:
    """Rebuild, replica-lag and metadata-lock-queue risk for the chosen algorithm."""
    tier = size_tier(total_bytes)
    instant = entry["algorithm"] == "INSTANT"
    long_running = entry["rebuild"] or entry["algorithm"] == "COPY" or entry.get("scans_table")
    fmt = (binlog_format or "unknown").upper()
    if not entry["rebuild"]:
        rebuild_level = "none"
        rebuild_note = "No table rebuild."
    else:
        rebuild_level = "medium" if tier == "unknown" else tier
        rebuild_note = (
            f"Rebuilds the table ({tier} size): temporary space and I/O for the whole run."
        )
    if instant or not long_running:
        lag = "low"
        lag_note = "Metadata-only or a short build: a replica applies it in moments."
    else:
        lag = "medium" if tier == "unknown" else tier
        lag_note = (
            f"The ALTER is written to the binary log (binlog_format = {fmt}) when it finishes "
            "and a replica then runs it as a single statement, so lag grows by about the "
            "primary run time."
        )
    if long_tx_count is None:
        mdl, mdl_note = "unknown", "The long-transaction count could not be read."
    elif long_tx_count > 0:
        mdl = "high"
        mdl_note = (
            f"{long_tx_count} transaction(s) have been open over 60 seconds on this server. The "
            "ALTER needs a brief exclusive metadata lock; if one of them touched the table it "
            "waits behind it, and every later query on the table queues behind the ALTER."
        )
    else:
        mdl = "low"
        mdl_note = (
            "No long transactions now, but a short lock_wait_timeout in the session keeps a "
            "late transaction from stalling the queue."
        )
    return {
        "rebuild": {"level": rebuild_level, "table_bytes": total_bytes, "note": rebuild_note},
        "replica_lag": {"level": lag, "binlog_format": fmt, "note": lag_note},
        "metadata_lock_queue": {
            "level": mdl,
            "long_transactions": long_tx_count,
            "note": mdl_note,
        },
    }


def advice_lines(entry: dict[str, Any], risks: dict[str, Any]) -> list[str]:
    """Plain-text steps; none of them is a DDL statement."""
    clause = f"ALGORITHM={entry['algorithm']}"
    if entry["lock"] == "DEFAULT":
        clause += " (omit LOCK)"
    else:
        clause += f", LOCK={entry['lock']}"
    lines = [
        f"Best option here: {clause}. Spell it out in the statement so the server refuses, "
        "instead of silently copying, when it cannot honor it.",
        f"Check with {clause} on a replica or a restored copy first: an error means this "
        "server needs a heavier algorithm or lock.",
        "Use a short lock_wait_timeout in the session that runs it, and watch long_transactions "
        "and ddl_progress before and during the change.",
    ]
    if risks["replica_lag"]["level"] in ("medium", "high"):
        lines.append(
            "Watch replication_lag on the replicas during the run; pick a low-traffic window or "
            "an online schema change tool for very large tables."
        )
    if entry["rebuild"]:
        lines.append("Check free disk space: a rebuild needs room for a second copy of the table.")
    return lines
