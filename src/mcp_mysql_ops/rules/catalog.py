"""Finding catalog: every finding code this server can emit, explained. Pure data; no I/O.

``tests/test_finding_catalog.py`` collects the codes passed to the finding constructors in
``rules/`` and ``collectors/`` statically and fails when one is missing here or when an entry here
is never emitted. Remediation text is advice for the human operator; this server never runs it.
"""

from __future__ import annotations

import difflib
import re
from typing import Any

from . import (
    catalog_config,
    catalog_innodb,
    catalog_replication,
    catalog_schema,
    catalog_security,
    catalog_workload,
)
from ._core import SEVERITIES

# code -> (default severity, category, title, meaning, how to verify, remediation). The entries
# live in catalog_<area>.py; this module keeps the exported names and the lookup helpers.
_RAW: dict[str, tuple[str, str, str, str, str, str]] = {}
for _part in (
    catalog_security,
    catalog_config,
    catalog_innodb,
    catalog_workload,
    catalog_replication,
    catalog_schema,
):
    _dup = _RAW.keys() & _part.RAW.keys()
    if _dup:
        raise ValueError(f"finding codes defined in two catalog modules: {sorted(_dup)}")
    _RAW.update(_part.RAW)


CATALOG: dict[str, dict[str, str]] = {}
for _code, (_sev, _cat, _title, _means, _verify, _fix) in _RAW.items():
    if _sev not in SEVERITIES:
        raise ValueError(f"{_code}: unknown severity {_sev!r}")
    CATALOG[_code] = {
        "code": _code,
        "title": _title,
        "default_severity": _sev,
        "category": _cat,
        "meaning": _means,
        "verify": _verify,
        "remediation": _fix,
    }

_DRIFT = re.compile(r"^config_drift_[a-z0-9_]+$")


def _resolve(code: str) -> str | None:
    key = code.strip().lower()
    base = key.split(":", 1)[0]  # health_check query findings carry ":<digest prefix>"
    if base in CATALOG:
        return base
    if _DRIFT.match(base):
        return "config_drift_<variable>"
    return None


def known_code(code: str) -> bool:
    """True when ``code`` is a catalog finding code (or a config_drift_<variable> code)."""
    return _resolve(code) is not None and ":" not in code


def closest_codes(code: str, limit: int = 5) -> list[str]:
    key = code.strip().lower().split(":", 1)[0]
    found = difflib.get_close_matches(key, list(CATALOG), n=limit, cutoff=0.5)
    if len(found) < limit and len(key) >= 3:
        found += [c for c in sorted(CATALOG) if key in c and c not in found][: limit - len(found)]
    return found[:limit]


def explain(code: str) -> dict[str, Any]:
    """The catalog entry for ``code``, or ``found: false`` with the closest known codes."""
    resolved = _resolve(code)
    if resolved is None:
        return {
            "found": False,
            "code": code,
            "reason": "unknown finding code",
            "closest": closest_codes(code),
            "total_codes": len(CATALOG),
        }
    return {"found": True, **CATALOG[resolved]}


def all_entries() -> list[dict[str, str]]:
    return [CATALOG[c] for c in sorted(CATALOG)]
