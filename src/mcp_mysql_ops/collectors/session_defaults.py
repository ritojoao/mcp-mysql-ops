"""Session-default inputs for config_review: the time zone tables (one bounded COUNT).

Every read here is fail-soft: a missing SELECT privilege on ``mysql.*`` or a missing table turns
into ``{"available": False, "reason": ...}`` that config_review shows as a note; it is never an
error and never a finding.
"""

from __future__ import annotations

from typing import Any

import pymysql

from ..db import Session

TZ_NAME_COUNT_SQL = "SELECT COUNT(*) AS n FROM mysql.time_zone_name"


def time_zone_tables_report(s: Session) -> dict[str, Any]:
    """Named zones loaded in mysql.time_zone_name (0: CONVERT_TZ with names gives NULL)."""
    try:
        count = s.scalar(TZ_NAME_COUNT_SQL)
    except pymysql.err.MySQLError as exc:
        reason = str(exc.args[-1]) if exc.args else str(exc)
        return {
            "available": False,
            "reason": f"mysql.time_zone_name is not readable: {reason}",
            "note": "Grant SELECT on mysql.time_zone_name to check the zone tables.",
        }
    if count is None:
        return {"available": False, "reason": "mysql.time_zone_name returned no count"}
    return {"available": True, "count": int(count)}
