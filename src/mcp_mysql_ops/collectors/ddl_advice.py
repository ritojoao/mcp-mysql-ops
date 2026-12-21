"""ddl_advice collector: online-DDL advice from what table_detail already reads. Read-only."""

from __future__ import annotations

from typing import Any

import pymysql

from ..db import Session
from ..rules import ddl as rules
from .innodb import long_transactions
from .schema import table_detail

LONG_TX_SECONDS = 60


def ddl_advice(s: Session, schema: str, table: str, operation: str) -> dict[str, Any]:
    """Advice for one ALTER on one table. Never emits or runs DDL."""
    if operation not in rules.OPERATIONS:
        raise ValueError(f"operation must be one of: {', '.join(rules.OPERATIONS)}")
    detail = table_detail(s, schema, table)
    if not detail.get("found"):
        return {"found": False, "schema": schema, "table": table, "operation": operation}
    index_info = detail.get("indexes")
    index_list = index_info.get("indexes") if isinstance(index_info, dict) else None
    has_fulltext = any(str(i.get("type") or "").upper() == "FULLTEXT" for i in index_list or [])
    entry = rules.advise_operation(
        operation, s.info, detail.get("row_format"), detail.get("engine"), has_fulltext
    )
    total = None
    if detail.get("data_bytes") is not None and detail.get("index_bytes") is not None:
        total = int(detail["data_bytes"]) + int(detail["index_bytes"])
    skipped: list[dict[str, str]] = []
    binlog_format = None
    try:
        binlog_format = s.variables(["binlog_format"]).get("binlog_format")
    except pymysql.err.MySQLError as e:
        skipped.append({"check": "binlog_format", "reason": str(e)[:200]})
    long_tx = None
    try:
        long_tx = int(long_transactions(s, LONG_TX_SECONDS, 20)["count"])
    except pymysql.err.MySQLError as e:
        skipped.append({"check": "long_transactions", "reason": str(e)[:200]})
    risks = rules.assess_risks(entry, total, binlog_format, long_tx)
    return {
        "found": True,
        "schema": detail["schema"],
        "table": detail["table"],
        "operation": operation,
        "server": {"flavor": s.info.flavor, "version": s.info.version_str},
        "engine": detail.get("engine"),
        "row_format": detail.get("row_format"),
        "rows_estimate": detail.get("rows_estimate"),
        "table_size": {
            "data": detail.get("data_size"),
            "indexes": detail.get("index_size"),
            "total_bytes": total,
            "tier": rules.size_tier(total),
        },
        "algorithm": entry["algorithm"],
        "lock": entry["lock"],
        "rebuild": entry["rebuild"],
        "summary": entry["summary"],
        "caveats": entry["caveats"],
        "risks": risks,
        "advice": rules.advice_lines(entry, risks),
        "ddl_emitted": False,
        "skipped_checks": skipped,
    }
