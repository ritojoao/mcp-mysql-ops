"""Optimizer histograms: information_schema.COLUMN_STATISTICS (MySQL 8.0+) and mysql.column_stats
(MariaDB). Fixed SELECTs with bind parameters only; fail-soft on error or missing privilege."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pymysql

from ..db import Session
from ._common import _num, _unavailable

SYSTEM_SCHEMAS = ("mysql", "information_schema", "performance_schema", "sys")

_SYS_MARKS = ",".join(["%s"] * len(SYSTEM_SCHEMAS))

# JSON_EXTRACT of the histogram document; the keys are literal JSON member names.
_MYSQL_SQL = f"""SELECT SCHEMA_NAME AS table_schema, TABLE_NAME AS table_name,
       COLUMN_NAME AS column_name,
       JSON_UNQUOTE(JSON_EXTRACT(HISTOGRAM, '$."histogram-type"')) AS histogram_type,
       JSON_EXTRACT(HISTOGRAM, '$."number-of-buckets-specified"') AS buckets,
       JSON_UNQUOTE(JSON_EXTRACT(HISTOGRAM, '$."last-updated"')) AS last_updated,
       JSON_EXTRACT(HISTOGRAM, '$."sampling-rate"') AS sampling_rate
FROM information_schema.COLUMN_STATISTICS
WHERE SCHEMA_NAME NOT IN ({_SYS_MARKS})"""

_MARIADB_SQL = f"""SELECT db_name AS table_schema, table_name AS table_name,
       column_name AS column_name, hist_type AS histogram_type, hist_size AS buckets
FROM mysql.column_stats
WHERE hist_type IS NOT NULL AND db_name NOT IN ({_SYS_MARKS})"""


def supports_histograms(s: Session) -> bool:
    """MySQL 8.0+ and every MariaDB (10.0+ keeps them in mysql.column_stats); not MySQL 5.7."""
    return s.info.is_mariadb or s.info.at_least(8, 0, 0)


def _scalar(value: Any) -> Any:
    """JSON_EXTRACT returns JSON text: strip the quotes of a string value."""
    if isinstance(value, str) and len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def _norm(row: dict[str, Any], mariadb: bool) -> dict[str, Any]:
    kind = _scalar(row.get("histogram_type"))
    buckets = row.get("buckets")
    out: dict[str, Any] = {
        "table_schema": row.get("table_schema"),
        "table_name": row.get("table_name"),
        "column_name": row.get("column_name"),
        "histogram_type": kind,
        "buckets": int(_num(_scalar(buckets))) if buckets is not None else None,
    }
    if mariadb:
        out["last_updated"] = None  # mysql.column_stats does not record the build time
        out["sampling_rate"] = None
        out["low_selectivity"] = None  # MariaDB histogram types do not reveal distinct counts
    else:
        updated = _scalar(row.get("last_updated"))
        out["last_updated"] = str(updated) if updated is not None else None
        rate = _scalar(row.get("sampling_rate"))
        out["sampling_rate"] = float(_num(rate)) if rate is not None else None
        # a singleton histogram keeps one bucket per value: few distinct values, low selectivity
        out["low_selectivity"] = str(kind).lower() == "singleton"
    return out


def read_histograms(
    s: Session, schema: str | None = None, table: str | None = None, limit: int = 20000
) -> dict[str, Any]:
    """``{"available": True, "histograms": [...]}`` or ``{"available": False, "reason": ...}``.

    On 5.7 no statement is issued. Any server error (missing privilege, missing table, timeout)
    becomes an unavailable result so the calling report keeps its other sections.
    """
    if not supports_histograms(s):
        return _unavailable(f"optimizer histograms need MySQL 8.0+ or MariaDB ({s.info.raw})")
    mariadb = s.info.is_mariadb
    sql = _MARIADB_SQL if mariadb else _MYSQL_SQL
    args: list[Any] = list(SYSTEM_SCHEMAS)
    schema_col, table_col = ("db_name", "table_name") if mariadb else ("SCHEMA_NAME", "TABLE_NAME")
    if schema:
        sql += f" AND {schema_col} = %s"
        args.append(schema)
        if table:
            sql += f" AND {table_col} = %s"
            args.append(table)
    sql += f" ORDER BY {schema_col}, {table_col}, " + ("column_name" if mariadb else "COLUMN_NAME")
    sql += " LIMIT %s"
    args.append(max(1, min(int(limit), 100000)))
    try:
        rows = s.all(sql, args)
    except pymysql.err.MySQLError as exc:
        why = str(exc.args[-1]) if exc.args else str(exc)
        source = "mysql.column_stats" if mariadb else "information_schema.COLUMN_STATISTICS"
        return _unavailable(f"{source} not readable: {why}")
    return {"available": True, "histograms": [_norm(r, mariadb) for r in rows]}


def histograms_by_column(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Lower-cased column name to histogram info for one table's ``read_histograms`` result."""
    if not result.get("available"):
        return {}
    return {str(h["column_name"]).lower(): h for h in result["histograms"]}


def parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None
