"""Advisor rules: config drift. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from ._core import Finding, _is_on, _to_float, make_finding

# ---------------------------------------------------------------------------
# config_drift: global variables compared across targets (source vs replicas, cluster members)

# Instance identity and volatile values: they differ on every healthy member.
DRIFT_IGNORED = frozenset(
    {
        "server_id",
        "server_uuid",
        "hostname",
        "report_host",
        "report_port",
        "report_password",
        "port",
        "socket",
        "pid_file",
        "datadir",
        "basedir",
        "tmpdir",
        "plugin_dir",
        "lc_messages_dir",
        "character_sets_dir",
        "secure_file_priv",
        "log_error",
        "general_log_file",
        "slow_query_log_file",
        "log_bin_basename",
        "log_bin_index",
        "relay_log",
        "relay_log_basename",
        "relay_log_index",
        "relay_log_info_file",
        "innodb_data_home_dir",
        "innodb_log_group_home_dir",
        "innodb_undo_directory",
        "innodb_directories",
        "innodb_buffer_pool_filename",
        "gtid_executed",
        "gtid_purged",
        "gtid_binlog_pos",
        "gtid_slave_pos",
        "gtid_current_pos",
        "gtid_binlog_state",
        "timestamp",
        "pseudo_thread_id",
        "version",
        "version_comment",
        "version_compile_os",
        "version_compile_machine",
        "wsrep_node_address",
        "wsrep_node_name",
        "group_replication_local_address",
    }
)
# Role differences that are normal: a replica is read only, a source is not.
DRIFT_ROLE_EXPECTED = frozenset({"read_only", "super_read_only", "innodb_read_only"})
# Replication or durability critical: drift is a warning.
DRIFT_CRITICAL = frozenset(
    {
        "binlog_format",
        "binlog_row_image",
        "gtid_mode",
        "enforce_gtid_consistency",
        "sync_binlog",
        "innodb_flush_log_at_trx_commit",
        "sql_mode",
        "character_set_server",
        "collation_server",
        "lower_case_table_names",
        "transaction_isolation",
        "tx_isolation",
        # replication filters: a source/replica mismatch silently drops or adds changes
        "replicate_do_db",
        "replicate_ignore_db",
        "replicate_do_table",
        "replicate_ignore_table",
        "replicate_wild_do_table",
        "replicate_wild_ignore_table",
        "replicate_rewrite_db",
        "binlog_do_db",
        "binlog_ignore_db",
    }
)
DRIFT_PACKET_VARIABLE = "max_allowed_packet"
_DRIFT_SECRET_NAME = re.compile(r"password|passwd|secret|token|_auth$|_key$|^wsrep_sst_auth", re.I)
_DRIFT_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}")
DRIFT_MAX_OTHER_LISTED = 20


def _drift_equal(a: Any, b: Any) -> bool:
    if str(a).strip().lower() == str(b).strip().lower():
        return True
    fa, fb = _to_float(a), _to_float(b)
    return fa is not None and fb is not None and fa == fb


def _drift_shown(name: str, value: Any) -> Any:
    return "<redacted>" if _DRIFT_SECRET_NAME.search(name) else value


def compare_variables(
    values: dict[str, dict[str, Any]], roles: dict[str, dict[str, Any] | None]
) -> dict[str, Any]:
    """Differences between the global variables of several targets. Pure.

    ``values``: target name to ``{variable: value}`` (reachable targets only). Only variables
    present on every target are compared; identity and volatile ones (``DRIFT_IGNORED``, values
    that start with the target's own datadir, timestamps) are skipped. Read-only differences
    where the read-only side is a replica are ``kind="expected"``; the rest is ``"drift"``.
    """
    names = sorted(values)
    common: set[str] | None = None
    union: set[str] = set()
    for v in values.values():
        keys = set(v)
        union |= keys
        common = keys if common is None else common & keys
    common = common or set()
    ignored = 0
    differences: list[dict[str, Any]] = []
    for var in sorted(common):
        if var in DRIFT_IGNORED:
            ignored += 1
            continue
        per = {t: values[t][var] for t in names}
        if any(_DRIFT_TIMESTAMP.match(str(x)) for x in per.values()):
            ignored += 1
            continue
        if all(
            (dd := str(values[t].get("datadir") or "")) and str(per[t]).startswith(dd)
            for t in names
        ):
            ignored += 1
            continue
        first = per[names[0]]
        if all(_drift_equal(first, per[t]) for t in names[1:]):
            continue
        kind = "drift"
        highlight = var == "sql_mode" and _source_replica_split({"values": per}, roles)
        if var in DRIFT_ROLE_EXPECTED:
            on = [t for t in names if _is_on(per[t])]
            if on and all((roles.get(t) or {}).get("replica") is True for t in on):
                kind = "expected"
        entry: dict[str, Any] = {
            "variable": var,
            "kind": kind,
            "values": {t: _drift_shown(var, per[t]) for t in names},
        }
        if highlight:
            entry["highlight"] = "sql_mode differs between source and replica"
        differences.append(entry)
    return {
        "differences": differences,
        "ignored_count": ignored,
        "partial_count": len(union - common),
    }


def _source_replica_split(item: dict[str, Any], roles: dict[str, dict[str, Any] | None]) -> bool:
    """True when the differing variable is on at least one replica and one non-replica target."""
    flags = {(roles.get(t) or {}).get("replica") for t in item["values"]}
    return True in flags and False in flags


def _packet_drift(item: dict[str, Any], roles: dict[str, dict[str, Any] | None]) -> bool:
    """max_allowed_packet smaller on a replica than on a non-replica (the source)."""
    vals = {t: _to_float(v) for t, v in item["values"].items()}
    reps = [x for t, x in vals.items() if (roles.get(t) or {}).get("replica") is True and x]
    srcs = [x for t, x in vals.items() if (roles.get(t) or {}).get("replica") is False and x]
    return bool(reps and srcs and min(reps) < max(srcs))


def drift_findings(
    differences: Sequence[dict[str, Any]], roles: dict[str, dict[str, Any] | None]
) -> list[Finding]:
    """Advisor findings for ``compare_variables`` output: a warning per drifted critical
    variable (and max_allowed_packet smaller on a replica), one info for the rest. A sql_mode
    that differs between a source and a replica also gets ``sql_mode_divergent`` next to the
    generic ``config_drift_sql_mode``."""
    out: list[Finding] = []
    others: list[str] = []
    for item in differences:
        if item["kind"] != "drift":
            continue
        var = item["variable"]
        shown = ", ".join(f"{t}={v}" for t, v in item["values"].items())
        if var == "sql_mode" and _source_replica_split(item, roles):
            out.append(
                make_finding(
                    "sql_mode_divergent",
                    "warning",
                    "replication",
                    "sql_mode differs between source and replica",
                    f"sql_mode: {shown}.",
                    "A statement valid on the source can fail or behave differently on the "
                    "replica. Align sql_mode through the server config on both sides after "
                    "deciding which value is intended.",
                )
            )
        if var in DRIFT_CRITICAL:
            out.append(
                make_finding(
                    f"config_drift_{var}",
                    "warning",
                    "replication",
                    f"{var} differs between targets",
                    f"{var}: {shown}.",
                    "This variable affects replication or durability; align it across the "
                    "members through the configuration file (and SET PERSIST on MySQL 8.0+, "
                    "or a restart) after checking which value is intended.",
                )
            )
        elif var == DRIFT_PACKET_VARIABLE and _packet_drift(item, roles):
            out.append(
                make_finding(
                    "config_drift_max_allowed_packet_replica",
                    "warning",
                    "replication",
                    "max_allowed_packet is smaller on a replica than on the source",
                    f"max_allowed_packet: {shown}.",
                    "A row event larger than the replica's limit stops the applier with error "
                    "1153. Raise the replica to at least the source value.",
                )
            )
        else:
            others.append(var)
    if others:
        listed = ", ".join(others[:DRIFT_MAX_OTHER_LISTED])
        more = len(others) - DRIFT_MAX_OTHER_LISTED
        out.append(
            make_finding(
                "config_drift_other",
                "info",
                "config",
                f"{len(others)} other variable(s) differ between targets",
                listed + (f" and {more} more" if more > 0 else "") + ".",
                "Check that the differences are intended (different hardware sizing is "
                "normal); see differences for the value per target.",
            )
        )
    return out
