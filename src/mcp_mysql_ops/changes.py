"""health_check changes since the previous run, kept in process memory only.

The store holds, per target, the finding set (code plus subject) of the last health_check call.
Nothing is written to disk, no SQL runs here, and at most ``MAX_TARGETS`` targets are remembered
(least recently used is dropped). A restart of the server forgets everything.
"""

from __future__ import annotations

import re
import threading
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

MAX_TARGETS = 8
MAX_LISTED = 50  # per list in the changes block

_SEVERITIES = ("critical", "warning", "info")
_DIGITS = re.compile(r"\d+(?:\.\d+)?")
_TOKEN = re.compile(r"[^\s=:;,()\[\]]+")
_UNIT = re.compile(r"(?<=\d)(?:ms|us|[smhdx]|[KMGTP](?:i?B)?|B)(?![A-Za-z_])")
_LETTER = re.compile(r"[A-Za-z_]")

_lock = threading.Lock()
_store: OrderedDict[str, dict[str, Any]] = OrderedDict()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _mask_value(match: re.Match[str]) -> str:
    """Mask the numbers of a value (95%, 30s, 1.5GiB), not the digits of a name (shard-1)."""
    token = match.group(0)
    if _LETTER.search(_UNIT.sub("", token)):
        return token
    return _DIGITS.sub("#", token)


def subject_of(finding: Mapping[str, Any]) -> str:
    """The thing a finding is about: its title with numbers masked, so a counter that moved
    (93% to 95%) is the same finding while another table or variable is a different one."""
    return _TOKEN.sub(_mask_value, str(finding.get("title") or ""))


def _key(finding: Mapping[str, Any]) -> tuple[str, str]:
    return str(finding.get("id")), subject_of(finding)


def _rank(severity: Any) -> int:
    try:
        return _SEVERITIES.index(str(severity))
    except ValueError:
        return len(_SEVERITIES)


def _snapshot(findings: Iterable[Mapping[str, Any]]) -> dict[tuple[str, str], dict[str, str]]:
    out: dict[tuple[str, str], dict[str, str]] = {}
    for f in findings:
        k = _key(f)
        prev = out.get(k)
        if prev is None or _rank(f.get("severity")) < _rank(prev["severity"]):
            out[k] = {"severity": str(f.get("severity")), "title": str(f.get("title") or "")}
    return out


def _item(key: tuple[str, str], entry: Mapping[str, str], **extra: Any) -> dict[str, Any]:
    return {"id": key[0], "severity": entry["severity"], "title": entry["title"], **extra}


def record_and_diff(
    target: str | None,
    findings: Iterable[Mapping[str, Any]],
    skipped: Iterable[str] = (),
) -> dict[str, Any]:
    """Store this run's findings for ``target`` and return the changes against the previous run.

    ``findings`` must be the full set, before any min_severity filter. ``skipped`` names the
    checks that did not run; when it differs from the previous run the note says resolved may be
    incomplete (a finding of a skipped section cannot be seen as resolved or new).
    """
    key = target or "default"
    snap = _snapshot(findings)
    skipped_now = sorted(set(skipped))
    now = _now()
    with _lock:
        prev = _store.pop(key, None)
        _store[key] = {"at": now, "findings": snap, "skipped": skipped_now}
        while len(_store) > MAX_TARGETS:
            _store.popitem(last=False)
    changes: dict[str, Any] = {
        "previous_run_at": None,
        "new": [],
        "resolved": [],
        "worsened": [],
    }
    if prev is None:
        changes["note"] = (
            "no previous health_check run for this target in this server process; "
            "this run is now the baseline (the store is in memory and is lost on restart)"
        )
        return changes
    changes["previous_run_at"] = prev["at"].isoformat(timespec="seconds")
    before: dict[tuple[str, str], dict[str, str]] = prev["findings"]
    new = [_item(k, v) for k, v in snap.items() if k not in before]
    resolved = [_item(k, v) for k, v in before.items() if k not in snap]
    worsened = [
        _item(k, v, previous_severity=before[k]["severity"])
        for k, v in snap.items()
        if k in before and _rank(v["severity"]) < _rank(before[k]["severity"])
    ]
    for name, rows in (("new", new), ("resolved", resolved), ("worsened", worsened)):
        changes[name] = rows[:MAX_LISTED]
        if len(rows) > MAX_LISTED:
            changes[f"{name}_truncated"] = len(rows)
    if prev["skipped"] != skipped_now:
        changes["note"] = (
            "the set of skipped checks differs from the previous run, so new and resolved "
            "findings of those checks may be incomplete"
        )
    return changes


def reset() -> None:
    """Forget every target (tests)."""
    with _lock:
        _store.clear()
