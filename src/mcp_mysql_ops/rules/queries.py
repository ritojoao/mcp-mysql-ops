"""Advisor rules: queries. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime
from typing import Any

from ._core import _RANK, Finding, _skipped, _to_float, _unavailable_reason, make_finding

# ---------------------------------------------------------------------------
# Query review: digest-level workload findings

NO_INDEX_MIN_EXEC = 100
NO_INDEX_RATIO = 0.5
ROWS_PER_SENT_LIMIT = 1000
ROWS_PER_SENT_MIN_EXEC = 50
TMP_DISK_RATIO = 0.5
RATIO_MIN_EXEC = 10  # tmp-disk and error ratios need a few executions to mean anything
SORT_MERGE_MIN_EXEC = 100  # "hot digest"
FULL_JOIN_MIN_EXEC = 50
FULL_JOIN_RATIO = 0.5
ERROR_RATIO = 0.01
DOMINANT_SHARE = 0.4
QUERY_REVIEW_SKIP_SCHEMAS = frozenset({"performance_schema", "mysql", "sys", "information_schema"})
QUERY_REVIEW_TEXT_MAX = 300


_EXPLAIN_REFUSED = re.compile(r"@|\binto\b|\bfor\s+(?:update|share)\b|\block\s+in\s+share\s+mode\b")


def _digest_recommendation(digest: str, rule: str, text: str) -> str:
    """Next step for one finding. explain_digest takes plain SELECT / WITH ... SELECT only."""
    if rule == "errors":
        return (
            f"Run digest_detail('{digest}') for the counters, and look for the error messages "
            "in the application logs and the server error log."
        )
    low = re.sub(r"`[^`]*`", "x", text).lower()
    m = re.match(r"[\s(]*(\w+)", low)
    word = m.group(1) if m else ""
    writes = word == "with" and re.search(r"\b(?:insert|update|delete|replace)\b", low)
    if word and (word not in ("select", "with") or writes or _EXPLAIN_REFUSED.search(low)):
        return (
            f"Run digest_detail('{digest}') for the counters. explain_digest refuses this kind "
            "of statement, so run EXPLAIN on it outside this server."
        )
    return f"Run explain_digest('{digest}') to see the plan."


def _digest_finding(
    row: dict[str, Any], rule: str, severity: str, title: str, detail: str
) -> dict[str, Any]:
    digest = str(row.get("digest") or "")
    text = str(row.get("query") or "")
    if len(text) > QUERY_REVIEW_TEXT_MAX:
        text = text[:QUERY_REVIEW_TEXT_MAX] + "..."
    return {
        "id": f"query_{rule}",
        "rule": rule,
        "severity": severity,
        "area": "queries",
        "title": title,
        "detail": detail,
        "digest": digest,
        "db": row.get("db"),
        "query": text,
        "recommendation": _digest_recommendation(digest, rule, str(row.get("query") or "")),
    }


def latency_regression_findings(regressed: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """query_latency_regressed findings from the digest baseline comparison. Pure."""
    out: list[dict[str, Any]] = []
    for r in regressed:
        out.append(
            _digest_finding(
                r,
                "latency_regressed",
                "warning",
                f"Statement is {r['latency_ratio']}x slower than before",
                f"Average latency per execution rose from {r['avg_latency_ms_before']} ms to "
                f"{r['avg_latency_ms_now']} ms over {r['executions']} executions since the "
                "previous call (rows examined per row sent: "
                f"{r['rows_examined_per_sent_before']} before, {r['rows_examined_per_sent_now']} "
                "now).",
            )
        )
    return out


def review_digests(
    rows: Sequence[dict[str, Any]], limit: int = 20, share_rules: bool = True
) -> list[dict[str, Any]]:
    """Rank workload findings over events_statements_summary_by_digest rows. Pure.

    ``rows`` use the keys top_queries returns (db, digest, query, exec_count, total_latency_s,
    rows_examined, rows_sent, no_index_used, tmp_disk_tables, sort_merge_passes, errors).
    Digests of system schemas are ignored. Sorted by severity, then by total latency.
    ``share_rules=False`` drops the rules that compare a row with the total of ``rows``, for a
    caller that does not pass the whole workload.
    """
    user_rows = [r for r in rows if str(r.get("db") or "").lower() not in QUERY_REVIEW_SKIP_SCHEMAS]
    total = sum(_to_float(r.get("total_latency_s")) or 0.0 for r in user_rows)
    found: list[tuple[float, dict[str, Any]]] = []
    for r in user_rows:
        n = _to_float(r.get("exec_count")) or 0.0
        latency = _to_float(r.get("total_latency_s")) or 0.0
        no_index = _to_float(r.get("no_index_used")) or 0.0
        examined = _to_float(r.get("rows_examined")) or 0.0
        sent = _to_float(r.get("rows_sent")) or 0.0
        tmp_disk = _to_float(r.get("tmp_disk_tables")) or 0.0
        merge = _to_float(r.get("sort_merge_passes")) or 0.0
        full_joins = _to_float(r.get("full_joins")) or 0.0
        errors = _to_float(r.get("errors")) or 0.0
        hits: list[dict[str, Any]] = []
        if n >= NO_INDEX_MIN_EXEC and no_index / n > NO_INDEX_RATIO:
            hits.append(
                _digest_finding(
                    r,
                    "no_index_used",
                    "warning",
                    "Statement runs without a usable index",
                    f"{no_index / n:.0%} of {int(n)} executions used no index.",
                )
            )
        if n >= ROWS_PER_SENT_MIN_EXEC and sent > 0 and examined / sent > ROWS_PER_SENT_LIMIT:
            hits.append(
                _digest_finding(
                    r,
                    "rows_examined_per_sent",
                    "warning",
                    "Statement examines far more rows than it returns",
                    f"{examined / sent:.0f} rows examined per row sent over {int(n)} executions.",
                )
            )
        if n >= RATIO_MIN_EXEC and tmp_disk / n > TMP_DISK_RATIO:
            hits.append(
                _digest_finding(
                    r,
                    "tmp_disk_tables",
                    "warning",
                    "Statement spills temporary tables to disk",
                    f"{tmp_disk / n:.1f} on-disk temporary tables per execution "
                    f"({int(n)} executions).",
                )
            )
        if n >= SORT_MERGE_MIN_EXEC and merge > 0:
            hits.append(
                _digest_finding(
                    r,
                    "sort_merge_passes",
                    "info",
                    "Statement sorts need merge passes",
                    f"{int(merge)} sort merge passes over {int(n)} executions "
                    f"({merge / n:.2f} per execution); the sort buffer was too small for the "
                    "result, so compare sort_buffer_size in config_review.",
                )
            )
        if n >= FULL_JOIN_MIN_EXEC and full_joins / n > FULL_JOIN_RATIO:
            hits.append(
                _digest_finding(
                    r,
                    "full_joins",
                    "warning",
                    "Statement joins without an index on the joined table",
                    f"{full_joins / n:.1f} full joins per execution ({int(n)} executions): a "
                    "joined table is scanned in full for every row of the previous one.",
                )
            )
        if n >= RATIO_MIN_EXEC and errors / n > ERROR_RATIO:
            hits.append(
                _digest_finding(
                    r,
                    "errors",
                    "warning",
                    "Statement fails often",
                    f"{errors / n:.1%} of {int(n)} executions returned an error.",
                )
            )
        if share_rules and total > 0 and latency / total > DOMINANT_SHARE:
            hits.append(
                _digest_finding(
                    r,
                    "dominant_statement",
                    "info",
                    "Dominant statement",
                    f"{latency / total:.0%} of total statement time ({latency:.1f}s of "
                    f"{total:.1f}s).",
                )
            )
        found += [(latency, h) for h in hits]
    found.sort(key=lambda t: (_RANK[t[1]["severity"]], -t[0]))
    return [f for _, f in found[: max(0, int(limit))]]


_MIX_KINDS = ("select", "insert", "update", "delete", "replace")


def workload_mix(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Executions and latency by statement type, with a read/write ratio. Pure.

    The type is the first keyword of the digest text (a leading ``WITH`` counts as select).
    Anything else (SET, SHOW, CALL, COMMIT ...) is ``other`` and stays out of the ratio.
    System-schema digests are ignored, like review_digests.
    """
    by: dict[str, dict[str, float]] = {}
    for r in rows:
        if str(r.get("db") or "").lower() in QUERY_REVIEW_SKIP_SCHEMAS:
            continue
        m = re.match(r"[\s(]*([A-Za-z]+)", str(r.get("query") or ""))
        word = m.group(1).lower() if m else ""
        kind = "select" if word == "with" else word if word in _MIX_KINDS else "other"
        slot = by.setdefault(kind, {"executions": 0.0, "latency_s": 0.0})
        slot["executions"] += _to_float(r.get("exec_count")) or 0.0
        slot["latency_s"] += _to_float(r.get("total_latency_s")) or 0.0
    total = sum(v["executions"] for v in by.values())
    mix = {
        k: {
            "executions": int(v["executions"]),
            "share": round(v["executions"] / total, 4) if total else 0.0,
            "latency_s": round(v["latency_s"], 3),
        }
        for k, v in sorted(by.items(), key=lambda kv: -kv[1]["executions"])
    }
    reads = by.get("select", {}).get("executions", 0.0)
    writes = sum(
        by.get(k, {}).get("executions", 0.0) for k in ("insert", "update", "delete", "replace")
    )
    return {
        "by_statement_type": mix,
        "read_write_ratio": round(reads / writes, 2) if writes else None,
        "reads": int(reads),
        "writes": int(writes),
    }


_STATUS_DUPLICATES = {
    "tmp_disk_tables": "status_tmp_disk_tables",
    "no_index_used": "status_select_full_join",
    "full_joins": "status_select_full_join",
}


def _query_review_health(
    qr: dict[str, Any], findings: list[Finding], skipped: list[dict[str, str]]
) -> list[Finding]:
    """Top digest findings for health_check; they replace the generic status counter findings."""
    reason = _unavailable_reason(qr)
    if reason:
        skipped.append(_skipped("query_review", reason))
        return []
    out: list[Finding] = []
    covered: set[str] = set()
    for f in (qr.get("findings") or [])[:5]:
        covered.add(str(f.get("rule")))
        digest = str(f.get("digest") or "")
        out.append(
            make_finding(
                f"{f['id']}:{digest[:16]}",
                str(f["severity"]),
                "queries",
                f"{f['title']} (digest {digest[:8]})",
                f"{f.get('detail', '')} {f.get('query', '')}".strip(),
                str(f.get("recommendation", "")),
            )
        )
    dupes = {_STATUS_DUPLICATES[r] for r in covered if r in _STATUS_DUPLICATES}
    if dupes:
        findings[:] = [f for f in findings if f["id"] not in dupes]
    return out


def query_review_thresholds() -> dict[str, Any]:
    return {
        "no_index_used": f">{NO_INDEX_RATIO:.0%} of executions, exec_count >= {NO_INDEX_MIN_EXEC}",
        "rows_examined_per_sent": f">{ROWS_PER_SENT_LIMIT}, exec_count >= {ROWS_PER_SENT_MIN_EXEC}",
        "tmp_disk_tables": f">{TMP_DISK_RATIO} per execution, exec_count >= {RATIO_MIN_EXEC}",
        "sort_merge_passes": f">0, exec_count >= {SORT_MERGE_MIN_EXEC}",
        "full_joins": f">{FULL_JOIN_RATIO} per execution, exec_count >= {FULL_JOIN_MIN_EXEC}",
        "errors": f">{ERROR_RATIO:.0%} of executions, exec_count >= {RATIO_MIN_EXEC}",
        "dominant_statement": f">{DOMINANT_SHARE:.0%} of total latency",
    }


# ---------------------------------------------------------------------------
# index_advice: candidate indexes from EXPLAIN FORMAT=JSON (pure)

INDEX_ADVICE_MAX_COLUMNS = 5
INDEX_ADVICE_CAVEAT = (
    "Advisory only: verify with EXPLAIN after creating the index, and compare write cost and "
    "size before keeping it. This server never creates indexes."
)
_COL = r"(?:\w+\.){0,2}\w+"
_COL_RE = re.compile(rf"^{_COL}$")
_EQ_LHS = re.compile(rf"^({_COL})\s*(?:<=>|=)\s*(.+)$", re.S)
_EQ_RHS = re.compile(rf"^(.+?)\s*(?:<=>|=)\s*({_COL})$", re.S)
_RANGE_LHS = re.compile(rf"^({_COL})\s*(?:>=|<=|>|<)\s*(.+)$", re.S)
_RANGE_RHS = re.compile(rf"^(.+?)\s*(?:>=|<=|>|<)\s*({_COL})$", re.S)
_BETWEEN = re.compile(rf"^({_COL})\s+between\s+", re.I)
_IN_LIST = re.compile(rf"^({_COL})\s+in\s*\(", re.I)
_IS_NULL = re.compile(rf"^({_COL})\s+is\s+null$", re.I)
_LIKE_PREFIX = re.compile(rf"^({_COL})\s+like\s+'[^'%_]", re.I)
_ALIAS_STOP = frozenset(
    "where join inner left right cross natural straight_join on using order group limit having "
    "union for lock set window partition force use ignore outer full".split()
)
_TABLE_REF = re.compile(r"\b(?:from|join)\s+((?:\w+\.)?\w+)(?:\s+(?:as\s+)?(\w+))?", re.I)


def normalize_sql_text(text: str) -> str:
    """Digest text with backticks removed and ' . ' joined, for the light parsers below."""
    return re.sub(r"\s*\.\s*", ".", text.replace("`", ""))


def _strip_parens(expr: str) -> str:
    """Outer parentheses removed. Input is digest text (literals already ``?``); the quote
    skipping here only keeps ( ) inside a rare remaining literal out of the depth count.
    It is a report helper, not a safety guard."""
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        depth, i, n = 0, 0, len(expr)
        while i < n:
            ch = expr[i]
            if ch in "'\"":
                j = i + 1
                while j < n and expr[j] != ch:
                    j += 2 if expr[j] == "\\" else 1
                i = j + 1
                continue
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and i < n - 1:
                return expr
            i += 1
        expr = expr[1:-1].strip()
    return expr


def _split_top_level(expr: str, word: str) -> list[str]:
    """Split on a top-level keyword (and/or) outside parentheses and quotes; BETWEEN safe."""
    protected = re.sub(r"(\bbetween\s+\S+(?:\([^)]*\))?)\s+and\s+", "\\1 \x01 ", expr, flags=re.I)
    parts: list[str] = []
    depth, start, i, n = 0, 0, 0, len(protected)
    kw = re.compile(rf"\s+{word}\s+", re.I)
    while i < n:
        ch = protected[i]
        if ch in "'\"":
            j = i + 1
            while j < n and protected[j] != ch:
                j += 2 if protected[j] == "\\" else 1
            i = j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and ch.isspace():
            m = kw.match(protected, i)
            if m:
                parts.append(protected[start:i])
                start = i = m.end()
                continue
        i += 1
    parts.append(protected[start:])
    return [p.replace("\x01", "and").strip() for p in parts]


def split_conjuncts(condition: str | None) -> list[str]:
    """Top-level AND terms of a condition; OR terms and anything unparsable are left whole."""
    if not condition:
        return []
    out: list[str] = []
    for part in _split_top_level(_strip_parens(normalize_sql_text(condition)), "and"):
        inner = _strip_parens(part)
        pieces = _split_top_level(inner, "and")
        if len(pieces) > 1:
            out += split_conjuncts(inner)
        else:
            out.append(inner)
    return [c for c in out if c]


def _owned_column(operand: str, table: str, sole_table: bool) -> str | None:
    """Column name when ``operand`` is a plain column of ``table`` (by alias), else None."""
    operand = _strip_parens(operand)
    if not _COL_RE.match(operand) or re.match(r"^(?:\d|(?:null|true|false)$)", operand, re.I):
        return None
    parts = operand.split(".")
    if len(parts) == 1:
        return parts[0] if sole_table else None
    return parts[-1] if parts[-2].lower() == table.lower() else None


def condition_columns(
    conditions: Iterable[str | None], table: str, sole_table: bool = False
) -> dict[str, list[str]]:
    """Columns of ``table`` used in equality and range predicates (pure).

    ``eq`` holds ``col = const``, ``IN (...)``, ``IS NULL`` and joins to another table's
    column; ``range`` holds ``< <= > >= BETWEEN`` and ``LIKE 'prefix%'``. OR terms, functions
    over the column, ``<>`` and ``IS NOT NULL`` are ignored because an index cannot serve them.
    Column names are lower-cased, in order of first appearance.
    """
    eq: list[str] = []
    rng: list[str] = []

    def add(bucket: list[str], col: str | None) -> None:
        if col and col.lower() not in bucket:
            bucket.append(col.lower())

    for cond in conditions:
        for term in split_conjuncts(cond):
            if len(_split_top_level(term, "or")) > 1 or re.search(r"<>|!=", term):
                continue
            if _IS_NULL.match(term):
                add(eq, _owned_column(term.split()[0], table, sole_table))
            elif m := _IN_LIST.match(term):
                add(eq, _owned_column(m.group(1), table, sole_table))
            elif m := _BETWEEN.match(term):
                add(rng, _owned_column(m.group(1), table, sole_table))
            elif m := _LIKE_PREFIX.match(term):
                add(rng, _owned_column(m.group(1), table, sole_table))
            elif m := _EQ_LHS.match(term):
                left = _owned_column(m.group(1), table, sole_table)
                right = _owned_column(m.group(2), table, sole_table)
                if left and not right:
                    add(eq, left)
                elif not left and (m2 := _EQ_RHS.match(term)):
                    add(eq, _owned_column(m2.group(2), table, sole_table))
            elif m := _RANGE_LHS.match(term):
                left = _owned_column(m.group(1), table, sole_table)
                if left and not _owned_column(m.group(2), table, sole_table):
                    add(rng, left)
            elif m := _RANGE_RHS.match(term):
                add(rng, _owned_column(m.group(2), table, sole_table))
    return {"eq": eq, "range": rng}


def parse_order_by(sql: str | None) -> list[tuple[str | None, str]]:
    """Plain columns of the outermost ORDER BY as (qualifier, column); [] if any term is not one."""
    if not sql:
        return []
    text = normalize_sql_text(sql)
    depth, found = 0, -1
    for m in re.finditer(r"[()]|\border\s+by\b", text, re.I):
        if m.group(0) == "(":
            depth += 1
        elif m.group(0) == ")":
            depth -= 1
        elif depth == 0:
            found = m.end()
    if found < 0:
        return []
    tail = re.split(
        r"\b(?:limit|for|lock|into|procedure)\b|[)]", text[found:], maxsplit=1, flags=re.I
    )[0]
    out: list[tuple[str | None, str]] = []
    for term in tail.split(","):
        word = re.sub(r"\s+(?:asc|desc)\s*$", "", term.strip(), flags=re.I)
        if not _COL_RE.match(word):
            return []
        parts = word.split(".")
        out.append((parts[-2] if len(parts) > 1 else None, parts[-1].lower()))
    return out


def resolve_tables(
    sql: str | None, default_schema: str | None
) -> dict[str, tuple[str | None, str]]:
    """alias-or-name (lower case) -> (schema, real table) from FROM / JOIN references."""
    out: dict[str, tuple[str | None, str]] = {}
    for m in _TABLE_REF.finditer(normalize_sql_text(sql or "")):
        ref, alias = m.group(1), m.group(2)
        schema, _, name = ref.rpartition(".")
        entry = (schema or default_schema, name)
        out.setdefault(name.lower(), entry)
        if alias and alias.lower() not in _ALIAS_STOP:
            out[alias.lower()] = entry
    return out


def plan_table_nodes(plan: Any) -> list[dict[str, Any]]:
    """Table nodes of an EXPLAIN FORMAT=JSON tree (MySQL and MariaDB) with their conditions.

    Each result has ``node`` (the table dict), ``conditions`` (its attached_condition plus any
    on an enclosing join-buffer node, as MariaDB's ``block-nl-join`` carries the join
    condition) and ``refs`` (columns of other tables it is looked up by).
    """
    found: list[dict[str, Any]] = []

    def walk(node: Any, inherited: tuple[str, ...]) -> None:
        if isinstance(node, dict):
            if "table_name" in node and "access_type" in node:
                own = node.get("attached_condition")
                found.append(
                    {
                        "node": node,
                        "conditions": [*inherited, *([own] if isinstance(own, str) else [])],
                    }
                )
            carry = inherited
            cond = node.get("attached_condition")
            if isinstance(cond, str) and "table_name" not in node:
                carry = (*inherited, cond)
            for value in node.values():
                walk(value, carry)
        elif isinstance(node, list):
            for value in node:
                walk(value, inherited)

    walk(plan, ())
    return found


def _ref_columns(nodes: Sequence[dict[str, Any]], table: str) -> list[str]:
    """Columns of ``table`` that other tables are joined to (the ``ref`` of their access)."""
    cols: list[str] = []
    for entry in nodes:
        node = entry["node"]
        if str(node.get("table_name", "")).lower() == table.lower():
            continue
        for ref in node.get("ref") or []:
            parts = str(ref).split(".")
            if len(parts) >= 2 and parts[-2].lower() == table.lower():
                col = parts[-1].lower()
                if col not in cols:
                    cols.append(col)
    return cols


def _index_covering(
    columns: list[str],
    indexes: dict[str, dict[str, Any]],
    n_eq: int = 0,
    disabled: bool = False,
) -> tuple[str | None, str | None]:
    """(index that starts with all columns, index that only starts with the first column).

    The first ``n_eq`` columns are equality columns, which an index may hold in any order.
    Only usable indexes are looked at, or only INVISIBLE / IGNORED ones with ``disabled``."""
    full: str | None = None
    partial: str | None = None
    for name in sorted(indexes):
        idx = indexes[name]
        if idx["type"] in ("FULLTEXT", "SPATIAL") or bool(idx.get("disabled")) != disabled:
            continue
        have = [c[0].lower() for c in idx["cols"]]
        if set(have[:n_eq]) == set(columns[:n_eq]) and have[n_eq : len(columns)] == columns[n_eq:]:
            full = full or name
        elif have[:1] == columns[:1]:
            partial = partial or name
    return full, partial


def suggest_for_table(
    entry: dict[str, Any],
    all_nodes: Sequence[dict[str, Any]],
    order_by: list[tuple[str | None, str]],
    sole_table: bool,
) -> dict[str, Any] | None:
    """Column order for one scanned table: equality, then range, then ORDER BY. None if empty."""
    table = str(entry["node"]["table_name"])
    cols = condition_columns(entry["conditions"], table, sole_table)
    eq = list(cols["eq"])
    for col in _ref_columns(all_nodes, table):
        if col not in eq:
            eq.append(col)
    rng = [c for c in cols["range"] if c not in eq]
    suggested = list(eq)
    if rng:
        suggested.append(rng[0])
    ordering: list[str] = []
    if order_by and all(
        (q is None and sole_table) or (q is not None and q.lower() == table.lower())
        for q, _ in order_by
    ):
        ordering = [c for _, c in order_by]
        suggested += [c for c in ordering if c not in suggested]
    if not suggested:
        return None
    parts = []
    if eq:
        parts.append(f"equality/join on {', '.join(eq)}")
    if rng:
        parts.append(f"range on {rng[0]}")
    if ordering:
        parts.append(f"ORDER BY {', '.join(ordering)}")
    notes = []
    if len(rng) > 1:
        notes.append(
            f"other range columns ({', '.join(rng[1:])}) cannot extend the key after a range column"
        )
    if rng and ordering:
        notes.append("a sort after a range column usually still needs a filesort")
    return {
        "columns": suggested[:INDEX_ADVICE_MAX_COLUMNS],
        "n_eq": min(len(eq), INDEX_ADVICE_MAX_COLUMNS),
        "reason": "; ".join(parts),
        "notes": notes,
    }


HISTOGRAM_STALE_DAYS = 30


def stale_histograms(
    histograms: list[dict[str, Any]],
    now: datetime | None,
    days: int = HISTOGRAM_STALE_DAYS,
    parse: Callable[[Any], datetime | None] | None = None,
) -> list[dict[str, Any]]:
    """Histograms last built more than ``days`` days before ``now`` (pure). Histograms without a
    build time (MariaDB) are never reported: their age is unknown, not old."""
    out: list[dict[str, Any]] = []
    if now is None:
        return out
    for h in histograms:
        raw = h.get("last_updated")
        built = parse(raw) if parse else None
        if built is None:
            continue
        age = (now - built).total_seconds() / 86400
        if age > days:
            out.append(
                {
                    "table_schema": h.get("table_schema"),
                    "table_name": h.get("table_name"),
                    "column_name": h.get("column_name"),
                    "histogram_type": h.get("histogram_type"),
                    "last_updated": raw,
                    "age_days": round(age, 1),
                    "severity": "info",
                    "advice": "Rebuild with ANALYZE TABLE ... UPDATE HISTOGRAM ON <column> "
                    "if the data distribution changed (this server never runs it).",
                }
            )
    out.sort(key=lambda r: -r["age_days"])
    return out


def histogram_notes(columns: list[str], histograms: dict[str, dict[str, Any]]) -> list[str]:
    """What the optimizer histograms say about the suggested index columns (pure)."""
    notes: list[str] = []
    for col in columns:
        h = histograms.get(col.lower())
        if not h:
            continue
        kind, buckets = h.get("histogram_type"), h.get("buckets")
        if h.get("low_selectivity"):
            notes.append(
                f"Column {col} has a singleton histogram ({buckets} buckets): few distinct "
                "values, so an index on it alone is unlikely to be selective"
            )
        else:
            notes.append(
                f"Column {col} already has a {kind} histogram ({buckets} buckets): the optimizer "
                "knows its value distribution, so a scan here is not a missing-statistics problem"
            )
    return notes


def index_advice_for_plan(
    digest: str,
    schema: str | None,
    query_text: str | None,
    plan: Any,
    indexes_of: Callable[[str, str], dict[str, dict[str, Any]]],
    histogram_of: Callable[[str, str], dict[str, dict[str, Any]]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Advice for every scanned table of one plan (pure; ``indexes_of`` reads STATISTICS,
    ``histogram_of`` returns the lower-cased column to histogram info of one table).

    Returns ``advice`` (new index suggested), ``already_indexed`` (an existing index serves the
    suggested columns; ``existing_index_state`` is set when it is INVISIBLE or IGNORED) and
    ``skipped`` (nothing indexable, or table not resolvable).
    """
    nodes = [e for e in plan_table_nodes(plan) if not str(e["node"]["table_name"]).startswith("<")]
    sole = len(nodes) == 1
    aliases = resolve_tables(query_text, schema)
    order_by = parse_order_by(query_text)
    out: dict[str, list[dict[str, Any]]] = {"advice": [], "already_indexed": [], "skipped": []}
    scanned = False
    for entry in nodes:
        node = entry["node"]
        access = str(node.get("access_type", ""))
        if access.upper() not in ("ALL", "INDEX") and node.get("possible_keys"):
            continue
        if access.lower() in ("system", "const"):
            continue
        scanned = True
        alias = str(node["table_name"])
        rows = node.get("rows_examined_per_scan", node.get("rows"))
        base: dict[str, Any] = {
            "digest": digest,
            "table": alias,
            "access_type": access,
            "rows_estimate": int(rows) if isinstance(rows, (int, float)) else None,
        }
        t_schema, real = aliases.get(alias.lower(), (schema, alias))
        if not t_schema:
            out["skipped"].append(
                {
                    **base,
                    "reason": "default schema of the digest is unknown, cannot look up indexes",
                }
            )
            continue
        base.update({"schema": t_schema, "table": real, "plan_alias": alias})
        suggestion = suggest_for_table(entry, nodes, order_by, sole)
        if suggestion is None:
            out["skipped"].append(
                {
                    **base,
                    "reason": "no equality, range or ORDER BY column of this table that an "
                    "index could serve (functions, OR terms or SELECT-only access)",
                }
            )
            continue
        cols = suggestion["columns"]
        indexes = indexes_of(t_schema, real)
        n_eq = suggestion["n_eq"]
        full, partial = _index_covering(cols, indexes, n_eq)
        base["suggested_columns"] = cols
        base["histogram_notes"] = (
            histogram_notes(cols, histogram_of(t_schema, real)) if histogram_of else []
        )
        if full:
            have = [c[0].lower() for c in indexes[full]["cols"]][: len(cols)]
            covers = f"Index {full} already starts with ({', '.join(cols)})"
            if have != cols:
                covers = (
                    f"Index {full} ({', '.join(have)}) already serves ({', '.join(cols)}): "
                    "equality columns work in any order"
                )
            out["already_indexed"].append(
                {
                    **base,
                    "existing_index": full,
                    "rationale": f"{covers}; no new index suggested. The optimizer still "
                    "scanned: check selectivity, stale statistics (ANALYZE TABLE) and data type "
                    "or collation mismatches.",
                }
            )
            continue
        off, _ = _index_covering(cols, indexes, n_eq, disabled=True)
        if off:
            state = indexes[off]["disabled"]
            have = [c[0].lower() for c in indexes[off]["cols"]]
            unless = (
                " (unless optimizer_switch has use_invisible_indexes=on)"
                if state == "INVISIBLE"
                else ""
            )
            out["already_indexed"].append(
                {
                    **base,
                    "existing_index": off,
                    "existing_index_state": state,
                    "rationale": f"Index {off} ({', '.join(have)}) exists but is {state}, so the "
                    f"optimizer does not use it{unless}; no duplicate index suggested. Find out "
                    f"why it was made {state} before you enable it again.",
                }
            )
            continue
        rationale = suggestion["reason"] + ". " + " ".join(n + "." for n in suggestion["notes"])
        if partial:
            rationale += f" Index {partial} starts with {cols[0]} but is not selective enough."
        ident = ", ".join(f"`{c}`" for c in cols)
        name = "idx_" + "_".join(cols)[:50]
        out["advice"].append(
            {
                **base,
                "rationale": rationale.strip(),
                "advisory_ddl": (
                    f"-- advisory, not executed: CREATE INDEX `{name}` ON "
                    f"`{t_schema}`.`{real}` ({ident})"
                ),
                "caveat": INDEX_ADVICE_CAVEAT,
            }
        )
    if not scanned:
        out["skipped"].append(
            {
                "digest": digest,
                "reason": "plan has no full table or index scan (access ALL/index or no "
                "possible_keys)",
            }
        )
    return out


# ---------------------------------------------------------------------------
# Slow query log (mysql.slow_log): findings over the grouped result of the slow_log tool

SLOW_LOG_LONG_QUERY_HIGH = 10.0  # long_query_time (s) at or above this catches almost nothing
SLOW_LOG_RATIO_LIMIT = 1000  # rows examined per row sent
SLOW_LOG_RATIO_MIN_COUNT = 3  # a ratio over one or two slow executions is noise
SLOW_LOG_MAX_FINDINGS = 5


def slow_log_findings(result: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from the ``slow_log`` tool result. Pure.

    ``slow_log_disabled`` (info): the slow log is OFF, or ``long_query_time`` is so high that it
    records almost nothing. ``slow_log_examined_ratio`` (warning): a statement group whose
    executions examined at least ``SLOW_LOG_RATIO_LIMIT`` rows per row sent. A log that goes to
    a FILE (or an unreadable ``mysql.slow_log``) is listed in ``skipped_checks`` instead.
    """
    out: list[Finding] = []
    lqt = _to_float(result.get("long_query_time"))
    log_on = result.get("slow_query_log")
    off = log_on is not None and str(log_on).strip().upper() in ("0", "OFF", "NO", "FALSE")
    if off:
        out.append(
            make_finding(
                "slow_log_disabled",
                "info",
                "queries",
                "Slow query log is OFF",
                "slow_query_log is OFF, so slow statements are not recorded.",
                "Set slow_query_log = ON, log_output = TABLE (or FILE,TABLE) and a "
                "long_query_time that fits the workload (for example 1) in the server config.",
            )
        )
    elif lqt is not None and lqt >= SLOW_LOG_LONG_QUERY_HIGH:
        out.append(
            make_finding(
                "slow_log_disabled",
                "info",
                "queries",
                f"long_query_time is {lqt:g} s: the slow log records almost nothing",
                f"Only statements slower than {lqt:g} s are logged.",
                "Lower long_query_time (for example 1) to make the slow log useful.",
            )
        )
    reason = _unavailable_reason(result)
    if reason:
        if not off:
            skipped.append(_skipped("slow_log", reason))
        return out
    groups = [
        g
        for g in result.get("statements") or []
        if int(g.get("count") or 0) >= SLOW_LOG_RATIO_MIN_COUNT
    ]
    scored: list[tuple[float, dict[str, Any]]] = []
    for g in groups:
        examined = _to_float(g.get("rows_examined")) or 0.0
        sent = _to_float(g.get("rows_sent")) or 0.0
        ratio = examined / max(sent, 1.0)
        if ratio >= SLOW_LOG_RATIO_LIMIT:
            scored.append((ratio, g))
    scored.sort(key=lambda t: -t[0])
    for ratio, g in scored[:SLOW_LOG_MAX_FINDINGS]:
        text = str(g.get("statement") or "")
        if len(text) > QUERY_REVIEW_TEXT_MAX:
            text = text[:QUERY_REVIEW_TEXT_MAX] + "..."
        out.append(
            make_finding(
                "slow_log_examined_ratio",
                "warning",
                "queries",
                f"Slow statement examines {ratio:.0f} rows per row sent "
                f"({g.get('count')} executions)",
                text,
                "Look for a missing index: explain_digest or index_advice on the matching "
                "digest from top_queries.",
            )
        )
    return out


# ---------------------------------------------------------------------------
# account_workload: per-account statement load (pure)

ACCOUNT_DOMINANT_SHARE_PCT = 70.0
ACCOUNT_DOMINANT_MIN_EXEC = 100
ACCOUNT_ERROR_PCT = 5.0
ACCOUNT_NO_INDEX_PCT = 50.0
ACCOUNT_RATIO_MIN_EXEC = 100


def _acct(a: dict[str, Any]) -> str:
    return f"{a.get('user')}@{a.get('host')}"


def account_workload_findings(aw: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from account_workload(): one account causing most latency, accounts with a high
    error rate, accounts whose statements mostly use no index. Pure."""
    reason = _unavailable_reason(aw)
    if reason:
        skipped.append(_skipped("account_workload", reason))
        return []
    accounts = [a for a in aw.get("accounts") or [] if isinstance(a, dict)]
    out: list[Finding] = []
    total = _to_float(aw.get("total_latency_s")) or 0.0
    if total > 0 and int(_to_float(aw.get("accounts_total")) or 0) >= 2:
        top = max(accounts, key=lambda a: _to_float(a.get("total_latency_s")) or 0.0, default=None)
        if top:
            share = 100.0 * (_to_float(top.get("total_latency_s")) or 0.0) / total
            n = _to_float(top.get("executions")) or 0.0
            if share > ACCOUNT_DOMINANT_SHARE_PCT and n >= ACCOUNT_DOMINANT_MIN_EXEC:
                kind = (top.get("top_statement") or {}).get("type")
                out.append(
                    make_finding(
                        "account_latency_dominant",
                        "info",
                        "queries",
                        f"Account {_acct(top)} causes {share:.0f}% of statement latency",
                        f"{int(n)} executions, {top.get('total_latency_s')} s of {total:g} s "
                        f"in total; heaviest statement type: {kind or 'unknown'}.",
                        "Find the application behind this account and its worst statements "
                        "(top_queries, query_review). If one workload should not dominate, "
                        "consider a separate account and limits such as MAX_USER_CONNECTIONS "
                        "(or max_statement_time on MariaDB, max_execution_time on MySQL) "
                        "applied by the operator.",
                    )
                )
    bad_err = [
        a
        for a in accounts
        if (_to_float(a.get("executions")) or 0) >= ACCOUNT_RATIO_MIN_EXEC
        and (_to_float(a.get("error_pct")) or 0.0) > ACCOUNT_ERROR_PCT
    ]
    if bad_err:
        bad_err.sort(key=lambda a: -(_to_float(a.get("error_pct")) or 0.0))
        out.append(
            make_finding(
                "account_error_rate_high",
                "warning",
                "queries",
                f"{len(bad_err)} account(s) with more than {ACCOUNT_ERROR_PCT:g}% failing "
                "statements",
                "; ".join(
                    f"{_acct(a)}: {a.get('errors')} errors in {a.get('executions')} statements "
                    f"({a.get('error_pct')}%)"
                    for a in bad_err[:5]
                )
                + ".",
                "Look at the error log and at the digests with errors (query_review, "
                "top_queries order_by=errors); typical causes are duplicate keys, deadlocks, "
                "lock wait timeouts and statements against dropped objects.",
            )
        )
    bad_idx = [
        a
        for a in accounts
        if (_to_float(a.get("executions")) or 0) >= ACCOUNT_RATIO_MIN_EXEC
        and (_to_float(a.get("no_index_pct")) or 0.0) > ACCOUNT_NO_INDEX_PCT
    ]
    if bad_idx:
        bad_idx.sort(key=lambda a: -(_to_float(a.get("no_index_pct")) or 0.0))
        out.append(
            make_finding(
                "account_no_index_high",
                "warning",
                "queries",
                f"{len(bad_idx)} account(s) where over {ACCOUNT_NO_INDEX_PCT:g}% of statements "
                "use no index",
                "; ".join(
                    f"{_acct(a)}: {a.get('no_index_used')} of {a.get('executions')} "
                    f"({a.get('no_index_pct')}%)"
                    for a in bad_idx[:5]
                )
                + ".",
                "Find the full-scan statements with query_review and index_advice, then add "
                "the missing indexes as the operator after checking them on a replica.",
            )
        )
    return out
