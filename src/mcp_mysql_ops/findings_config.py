"""MYSQL_FINDINGS_FILE: finding suppression and numeric threshold overrides.

A read-only TOML (``.toml``, Python 3.11+) or JSON file, path only, no secrets::

    suppress = [{code = "account_native_password", reason = "legacy ERP, tracked in OPS-12"}]
    [thresholds]
    auto_increment_threshold_pct = 90
    conn_headroom_warn_pct = 85

``suppress`` entries need ``code`` (a code from the finding catalog) and ``reason``; ``target`` is
optional and limits the entry to findings whose title or detail contains that text. Suppressed
findings leave ``findings`` and are listed under ``suppressed`` with their reason. ``thresholds``
maps a rule key from ``THRESHOLDS`` to a number. Messages never include file contents.
"""

from __future__ import annotations

import importlib
import json
import math
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .db import ConfigError
from .rules import catalog

ENV_VAR = "MYSQL_FINDINGS_FILE"

# (module under rules/, constant name). The rule key is the constant name in lower case.
_THRESHOLD_CONSTANTS = (
    ("status", "CONN_HEADROOM_WARN_PCT"),
    ("status", "CONN_HEADROOM_CRIT_PCT"),
    ("status", "CONN_MAX_USED_INFO_PCT"),
    ("status", "CONN_MAX_USED_PEAK_PCT"),
    ("status", "THREAD_CACHE_MISS_WARN_PCT"),
    ("status", "THREAD_CACHE_MIN_CONNECTIONS"),
    ("status", "CONN_ERRORS_CRIT_COUNT"),
    ("status", "CONN_ERRORS_CRIT_PCT"),
    ("status", "BINLOG_CACHE_SPILL_PCT"),
    ("status", "BINLOG_CACHE_SPILL_WARN_PCT"),
    ("config", "THREAD_CACHE_MISS_PCT"),
    ("config", "TLS_CERT_EXPIRY_WARN_DAYS"),
    ("schema", "AUTO_INCREMENT_THRESHOLD_PCT"),
    ("schema", "FRAGMENTATION_MIN_FREE_PCT"),
    ("schema", "STALE_STATS_AGE_DAYS"),
    ("schema", "STALE_STATS_ROWS_DIFF_PCT"),
    ("schema", "PARTITION_COUNT_WARNING"),
    ("schema", "PARTITION_SKEW_PCT"),
    ("schema", "CAPACITY_DOMINANCE_PCT"),
    ("innodb", "ROLLBACK_WARN_PCT"),
    ("innodb", "XA_PREPARED_WARN_SECONDS"),
    ("innodb", "XA_PREPARED_CRITICAL_SECONDS"),
    ("replication", "RELAY_SPACE_WARN_PCT"),
    ("replication", "GTID_EXECUTED_ROWS_WARN"),
    ("replication", "RELAY_SPACE_CRITICAL_PCT"),
    ("accounts", "CLIENT_ERRORS_WARNING_PCT"),
    ("accounts", "CLIENT_DOMINANT_SHARE_PCT"),
    ("queries", "ACCOUNT_DOMINANT_SHARE_PCT"),
    ("queries", "ACCOUNT_ERROR_PCT"),
    ("queries", "ACCOUNT_NO_INDEX_PCT"),
)
THRESHOLDS: dict[str, tuple[str, str]] = {
    name.lower(): (f"{__package__}.rules.{mod}", name) for mod, name in _THRESHOLD_CONSTANTS
}
# Keys whose constant a second rule module also defines: one key sets both.
_ALSO_SETS = {"thread_cache_min_connections": (f"{__package__}.rules.config",)}
# (warning, critical) keys: a warning above its critical level would hide critical findings.
_WARN_CRITICAL_KEYS = (
    ("conn_headroom_warn_pct", "conn_headroom_crit_pct"),
    ("relay_space_warn_pct", "relay_space_critical_pct"),
    ("xa_prepared_warn_seconds", "xa_prepared_critical_seconds"),
)
_defaults: dict[str, Any] = {}


@dataclass(frozen=True)
class FindingsConfig:
    suppress: tuple[dict[str, Any], ...] = ()
    thresholds: dict[str, float] = field(default_factory=dict)


def _fail(msg: str) -> ConfigError:
    return ConfigError(f"{ENV_VAR}: {msg}")


def _read(path: str) -> Any:
    is_toml = path.lower().endswith(".toml")
    try:
        if is_toml:
            try:
                import tomllib
            except ImportError:  # Python 3.10
                raise _fail("TOML needs Python 3.11 or newer; use a .json file") from None
            with open(path, "rb") as fh:
                return tomllib.load(fh)
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except OSError as exc:
        raise _fail(f"could not be read ({type(exc).__name__}: {exc.strerror})") from None
    except ValueError:  # JSON and TOML decode errors, UnicodeDecodeError
        raise _fail(f"is not valid {'TOML' if is_toml else 'JSON'}") from None


def _check_threshold(key: str, value: Any) -> float:
    if key not in THRESHOLDS:
        raise _fail(f"unknown threshold {key!r}. Valid keys: {', '.join(sorted(THRESHOLDS))}")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _fail(f"threshold {key!r} must be a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise _fail(f"threshold {key!r} must be a finite number")
    if value < 0 or (key.endswith("_pct") and value > 100):
        raise _fail(
            f"threshold {key!r} must be between 0 and 100"
            if key.endswith("_pct")
            else f"threshold {key!r} must not be negative"
        )
    module, attr = THRESHOLDS[key]
    default = getattr(importlib.import_module(module), attr)
    if isinstance(default, int):
        if float(value) != int(value):
            raise _fail(f"threshold {key!r} must be a whole number")
        return int(value)
    return float(value)


def parse(raw: Any) -> FindingsConfig:
    """Validate a parsed findings file. Raises ConfigError with an actionable message."""
    if not isinstance(raw, dict):
        raise _fail("must contain an object with 'suppress' and/or 'thresholds'")
    extra = set(raw) - {"suppress", "thresholds"}
    if extra:
        raise _fail(f"unknown section(s) {sorted(extra)}; allowed: suppress, thresholds")
    rules: list[dict[str, Any]] = []
    suppress = raw.get("suppress", [])
    if not isinstance(suppress, list):
        raise _fail("'suppress' must be a list of {code, target?, reason}")
    for i, entry in enumerate(suppress):
        where = f"suppress[{i}]"
        if not isinstance(entry, dict):
            raise _fail(f"{where} must be an object with code, reason and optional target")
        unknown = set(entry) - {"code", "target", "reason"}
        if unknown:
            raise _fail(f"{where} has unknown key(s) {sorted(unknown)}")
        code, reason, target = entry.get("code"), entry.get("reason"), entry.get("target")
        if not isinstance(code, str) or not code.strip():
            raise _fail(f"{where}.code must be a non-empty string")
        if not isinstance(reason, str) or not reason.strip():
            raise _fail(f"{where}.reason must be a non-empty string (say why it is accepted)")
        if target is not None and (not isinstance(target, str) or not target):
            raise _fail(f"{where}.target must be a non-empty string when given")
        code = code.strip().lower()
        if not catalog.known_code(code):
            near = ", ".join(catalog.closest_codes(code)) or "none"
            raise _fail(f"{where}.code {code!r} is not a finding code (closest: {near})")
        rules.append({"code": code, "target": target, "reason": reason.strip()})
    thresholds = raw.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise _fail("'thresholds' must be a table of rule key to number")
    checked = {k: _check_threshold(k, v) for k, v in thresholds.items()}
    _check_pairs(checked)
    return FindingsConfig(tuple(rules), checked)


def _check_pairs(thresholds: Mapping[str, float]) -> None:
    """Compare the effective values (override or default) of each warning/critical pair."""

    def effective(key: str) -> Any:
        if key in thresholds:
            return thresholds[key]
        module, attr = THRESHOLDS[key]
        current = getattr(importlib.import_module(module), attr)
        return _defaults.get(f"{module}.{attr}", current)

    for warn, critical in _WARN_CRITICAL_KEYS:
        low, high = effective(warn), effective(critical)
        if low > high:
            raise _fail(
                f"threshold {warn!r} ({low:g}) must not be greater than {critical!r} ({high:g})"
            )


def load(path: str) -> FindingsConfig:
    return parse(_read(path))


def apply_thresholds(thresholds: Mapping[str, float]) -> None:
    """Set the rule constants named by ``thresholds``; every other one returns to its default."""
    for key, (primary, attr) in THRESHOLDS.items():
        for module in (primary, *_ALSO_SETS.get(key, ())):
            mod = importlib.import_module(module)
            default = _defaults.setdefault(f"{module}.{attr}", getattr(mod, attr))
            value = thresholds.get(key, default)
            setattr(mod, attr, value)
            # rules/<mod>.py re-exports names moved into rules/<mod>_<area>.py; the rule code reads
            # the constant from the module that defines it, so set it on those siblings as well.
            for name, sib in tuple(sys.modules.items()):
                if name.startswith(module + "_") and sib is not None and hasattr(sib, attr):
                    setattr(sib, attr, value)


_config: FindingsConfig | None = None


def get(env: Mapping[str, str] | None = None) -> FindingsConfig:
    """The active configuration, loaded once from MYSQL_FINDINGS_FILE (empty when unset)."""
    global _config
    if _config is None:
        e = os.environ if env is None else env
        path = (e.get(ENV_VAR) or "").strip()
        cfg = load(path) if path else FindingsConfig()
        apply_thresholds(cfg.thresholds)
        _config = cfg
    return _config


def set_config(cfg: FindingsConfig | None) -> None:
    """Install ``cfg`` (tests). None restores default thresholds and reloads from the env."""
    global _config
    apply_thresholds(cfg.thresholds if cfg else {})
    _config = cfg


def suppress_rules() -> tuple[dict[str, Any], ...]:
    return get().suppress
