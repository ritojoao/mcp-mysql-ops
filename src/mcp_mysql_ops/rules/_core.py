"""Advisor rules: core. Pure functions; no I/O."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from ..compat import ServerInfo

Finding = dict[str, str]

SEVERITIES = ("critical", "warning", "info")
_RANK = {sev: i for i, sev in enumerate(SEVERITIES)}

GIB = 1024**3
MIB = 1024**2


def make_finding(
    id: str, severity: str, area: str, title: str, detail: str, recommendation: str
) -> Finding:
    if severity not in _RANK:
        raise ValueError(f"unknown severity {severity!r}")
    return {
        "id": id,
        "severity": severity,
        "area": area,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
    }


def counts_by_severity(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: _RANK[f["severity"]])  # stable within severity


def _to_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _is_on(value: Any) -> bool:
    return str(value).strip().upper() in ("ON", "1", "YES", "TRUE")


def _mib(n: float) -> str:
    return f"{n / GIB:.1f} GiB" if n >= GIB else f"{n / MIB:.0f} MiB"


_SKIP = object()  # rule cannot be evaluated on this server (variable does not exist)


class _Ctx:
    def __init__(
        self,
        variables: dict[str, Any],
        info: ServerInfo,
        user_data_bytes: int | None,
        role: dict[str, Any] | None = None,
        status: dict[str, Any] | None = None,
        platform: dict[str, Any] | None = None,
        plugins: dict[str, Any] | None = None,
        encryption: dict[str, Any] | None = None,
        tz_tables: dict[str, Any] | None = None,
    ) -> None:
        self.tz_tables = tz_tables  # time_zone_tables_report result; None = not collected
        self.plugins = plugins  # plugin_review result; None = not collected
        self.encryption = encryption  # encrypted_tables_report result; None = not collected
        self.v = variables
        self.info = info
        self.data = user_data_bytes
        self.role = role  # {"replica": bool|None, "source": bool|None}; None = not detected
        self.status = status or {}
        self.platform = platform or {}

    @property
    def managed(self) -> str | None:
        """Managed-service name (rds, aurora, cloud_sql, azure) or None."""
        return self.platform.get("name") if self.platform.get("managed") else None

    def has(self, *names: str) -> bool:
        return all(self.v.get(n) not in (None, "") for n in names)

    def on(self, name: str) -> bool:
        return _is_on(self.v.get(name))

    def num(self, name: str) -> float | None:
        return _to_float(self.v.get(name))


Rule = Callable[[_Ctx], Any]


def _skipped(name: str, reason: str) -> dict[str, str]:
    return {"check": name, "reason": reason}


def _unavailable_reason(value: Any) -> str | None:
    if isinstance(value, dict) and value.get("available") is False:
        return str(value.get("reason", "unavailable"))
    return None


# ---------------------------------------------------------------------------
# Finding suppression (MYSQL_FINDINGS_FILE). Applied once per tool result.

SuppressRule = Mapping[str, Any]  # {"code": str, "target": str | None, "reason": str}


def _base_code(finding: Mapping[str, Any]) -> str:
    return str(finding.get("id", "")).split(":", 1)[0].lower()


def suppression_reason(finding: Mapping[str, Any], rules: Sequence[SuppressRule]) -> str | None:
    """The reason of the first rule that matches ``finding``, else None.

    A rule matches on the finding code (health_check query findings carry ``:<digest prefix>``,
    which is ignored) and, when it has a ``target``, on that text appearing in the finding title
    or detail (a table, schema, variable or account name).
    """
    code = _base_code(finding)
    for rule in rules:
        if rule["code"] != code:
            continue
        target = rule.get("target")
        if target:
            text = f"{finding.get('title', '')} {finding.get('detail', '')}"
            if str(target) not in text:
                continue
        return str(rule["reason"])
    return None


def apply_suppressions(result: dict[str, Any], rules: Sequence[SuppressRule]) -> dict[str, Any]:
    """Move suppressed findings from ``result["findings"]`` to ``result["suppressed"]``.

    Each moved entry keeps the finding fields and gains ``suppressed_reason``. Totals that cover
    the findings (``counts_by_severity``, ``overall``) are recomputed when something moved.
    Without rules, or when ``findings`` is not a list of findings, the result is untouched.
    Safe to apply twice.
    """
    findings = result.get("findings")
    if not rules or not isinstance(findings, list):
        return result
    kept: list[Any] = []
    moved: list[dict[str, Any]] = []
    for f in findings:
        reason = (
            suppression_reason(f, rules)
            if isinstance(f, dict) and f.get("severity") in _RANK and "id" in f
            else None
        )
        if reason is None:
            kept.append(f)
        else:
            moved.append({**f, "suppressed_reason": reason})
    previous = result.get("suppressed")
    result["suppressed"] = [*(previous if isinstance(previous, list) else []), *moved]
    if moved:
        result["findings"] = kept
        if "counts_by_severity" in result and isinstance(result["counts_by_severity"], dict):
            counts = dict(result["counts_by_severity"])
            for f in moved:
                counts[f["severity"]] = max(0, counts.get(f["severity"], 0) - 1)
            result["counts_by_severity"] = counts
            if "overall" in result:
                result["overall"] = (
                    "critical" if counts["critical"] else "warning" if counts["warning"] else "ok"
                )
    return result
