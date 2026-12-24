"""Recoverability rules over the backup_readiness signals. Pure functions; no I/O."""

from __future__ import annotations

from typing import Any

from ._core import Finding, _is_on, _to_float, counts_by_severity, make_finding, sort_findings

MIN_RETENTION_DAYS = 3.0


def backup_findings(signals: dict[str, Any]) -> list[Finding]:
    """Findings for the output of collectors.backup.backup_signals.

    A signal that could not be read (None) never produces a finding. Durability reuses the
    ``sync_binlog_not_durable`` and ``innodb_flush_log_not_durable`` codes of config_review, so
    health_check reports each once.
    """
    out: list[Finding] = []
    log_bin = signals.get("log_bin")
    if log_bin is False:
        if signals.get("platform") == "aurora":
            return out  # PITR comes from cluster storage
        out.append(
            make_finding(
                "backup_no_pitr",
                "warning",
                "backup",
                "No point-in-time recovery is possible (binary log is off)",
                "log_bin is OFF: a restore can only return to the time of the last full backup, "
                "and every change since then is lost.",
                "Enable log_bin and keep the binary logs for longer than the backup interval; "
                "a restart is needed on most versions.",
            )
        )
        return out
    if log_bin is None:
        return out

    retention = signals.get("retention") or {}
    days = _to_float(retention.get("days"))
    if days is not None and days < MIN_RETENTION_DAYS:
        source = retention.get("variable")
        kept = f"{source} keeps binary logs for {days:.2f} days"
        if retention.get("auto_purge") is False:  # held back: old logs are still there for now
            kept = (
                f"purge is held back now, but {source} limits binary logs to {days:.2f} days "
                "once enough replicas are connected"
            )
        out.append(
            make_finding(
                "backup_retention_short",
                "warning",
                "backup",
                "Binary log retention is under 3 days",
                f"{kept}; a weekend outage or a missed backup leaves no logs to roll forward from.",
                "Keep at least as many days of binary logs as the longest gap between full "
                "backups plus a margin (7 days is common); size the disk for it.",
            )
        )

    fmt = signals.get("binlog_format")
    if fmt not in (None, "") and str(fmt).upper() != "ROW":
        out.append(
            make_finding(
                "backup_binlog_format_not_row",
                "info",
                "backup",
                "binlog_format is not ROW",
                f"binlog_format = {fmt}: replaying STATEMENT or MIXED events during recovery can "
                "give different data than the original run (non-deterministic statements).",
                "Use binlog_format = ROW for sources and servers whose binary logs are used for "
                "point-in-time recovery.",
            )
        )

    durability = signals.get("durability") or {}
    sync = _to_float(durability.get("sync_binlog"))
    if sync is not None and sync != 1:
        out.append(
            make_finding(
                "sync_binlog_not_durable",
                "warning",
                "durability",
                "sync_binlog is not 1",
                f"sync_binlog = {int(sync)}: the last committed transactions can be missing from "
                "the binary log after a crash, which breaks roll-forward recovery.",
                "Set sync_binlog = 1 on sources and on replicas that feed others or take backups.",
            )
        )
    flush = _to_float(durability.get("innodb_flush_log_at_trx_commit"))
    if flush is not None and flush != 1:
        out.append(
            make_finding(
                "innodb_flush_log_not_durable",
                "warning",
                "durability",
                "innodb_flush_log_at_trx_commit is not 1",
                f"innodb_flush_log_at_trx_commit = {int(flush)}: the last transactions can be "
                "lost in a crash, and the data files and binary log may disagree.",
                "Use 1 unless the data is rebuildable and the loss window is accepted.",
            )
        )

    gtid = signals.get("gtid_mode")
    if signals.get("flavor") == "mysql" and gtid not in (None, "") and not _is_on(gtid):
        out.append(
            make_finding(
                "backup_gtid_off",
                "info",
                "backup",
                "gtid_mode is not ON",
                f"gtid_mode = {gtid}: restoring a backup and replaying binary logs, or rebuilding "
                "a replica from one, needs file and position bookkeeping instead of GTIDs.",
                "Consider enabling GTIDs (enforce_gtid_consistency first, then the staged "
                "gtid_mode change) before the next restore drill.",
            )
        )

    lock = signals.get("backup_lock") or {}
    if lock and lock.get("available") is False:
        out.append(
            make_finding(
                "backup_lock_unavailable",
                "info",
                "backup",
                "No lightweight backup lock on this server",
                "This version has no LOCK INSTANCE FOR BACKUP, BACKUP STAGE or Percona backup "
                "locks, so a consistent non-InnoDB copy needs FLUSH TABLES WITH READ LOCK.",
                "Take backups from a replica, use a transactional tool (xtrabackup, "
                "mariabackup) against InnoDB only, or upgrade.",
            )
        )
    return out


def backup_report(signals: dict[str, Any]) -> dict[str, Any]:
    findings = sort_findings(backup_findings(signals))
    return {
        **signals,
        "findings": findings,
        "counts_by_severity": counts_by_severity(findings),
    }
