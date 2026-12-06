"""SQLite FTS5 storage engine and query layer for TraceVault."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

from .extractor import SEVERITY_RANK

DEFAULT_DB_PATH = ".tracevault.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sources (
    source_path TEXT PRIMARY KEY,
    byte_offset INTEGER NOT NULL DEFAULT 0,
    file_size INTEGER NOT NULL DEFAULT 0,
    sha256_prefix TEXT NOT NULL DEFAULT '',
    prefix_len INTEGER NOT NULL DEFAULT 0,
    lines_indexed INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_path TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    timestamp TEXT,
    sanitized_text TEXT NOT NULL,
    UNIQUE(source_path, byte_offset)
);

CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_path);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    sanitized_text,
    source_path UNINDEXED,
    content='events',
    content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, sanitized_text, source_path)
    VALUES (new.id, new.sanitized_text, new.source_path);
END;

CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, sanitized_text, source_path)
    VALUES ('delete', old.id, old.sanitized_text, old.source_path);
END;

CREATE TABLE IF NOT EXISTS boundary_facts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fact_type TEXT NOT NULL,
    fact_key TEXT NOT NULL,
    fact_value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_path TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    timestamp TEXT,
    context_snippet TEXT NOT NULL,
    UNIQUE(source_path, byte_offset, fact_type, fact_key, normalized_value)
);

CREATE INDEX IF NOT EXISTS idx_facts_type_sev ON boundary_facts(fact_type, severity);
CREATE INDEX IF NOT EXISTS idx_facts_norm ON boundary_facts(normalized_value);
CREATE INDEX IF NOT EXISTS idx_facts_source ON boundary_facts(source_path);

CREATE TABLE IF NOT EXISTS parse_warnings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_path TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    error TEXT NOT NULL,
    raw_preview TEXT NOT NULL,
    UNIQUE(source_path, byte_offset)
);

CREATE INDEX IF NOT EXISTS idx_warnings_source ON parse_warnings(source_path);
"""


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    if db_path is not None:
        return Path(db_path).expanduser().resolve()
    env_db = os.environ.get("TRACEVAULT_DB")
    if env_db:
        return Path(env_db).expanduser().resolve()
    return Path(DEFAULT_DB_PATH).resolve()


def connect_db(db_path: str | Path | None = None) -> sqlite3.Connection:
    resolved = resolve_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.executescript(SCHEMA_SQL)
    return conn


def purge_source(conn: sqlite3.Connection, source_path: str) -> None:
    """Remove all indexed records for a truncated or rotated source file."""
    conn.execute("DELETE FROM events WHERE source_path = ?", (source_path,))
    conn.execute("DELETE FROM boundary_facts WHERE source_path = ?", (source_path,))
    conn.execute("DELETE FROM parse_warnings WHERE source_path = ?", (source_path,))
    conn.execute("DELETE FROM sources WHERE source_path = ?", (source_path,))


def _escape_fts5_literal_query(query: str) -> str:
    tokens = [tok.replace('"', '""') for tok in query.strip().split() if tok]
    if not tokens:
        return '""'
    return " ".join(f'"{tok}"' for tok in tokens)


def search_events(
    conn: sqlite3.Connection, query: str, limit: int = 20
) -> list[dict[str, Any]]:
    """Run an FTS5 BM25-ranked query over sanitized JSONL events."""
    q = query.strip()
    if not q:
        return []
    safe_limit = max(1, int(limit))
    sql = """
        SELECT
            e.source_path,
            e.line_no,
            e.byte_offset,
            e.timestamp,
            snippet(events_fts, 0, '[', ']', '...', 24) AS snippet,
            e.sanitized_text,
            bm25(events_fts) AS rank
        FROM events_fts
        JOIN events e ON e.id = events_fts.rowid
        WHERE events_fts MATCH ?
        ORDER BY rank ASC, e.id DESC
        LIMIT ?
    """
    try:
        rows = conn.execute(sql, (q, safe_limit)).fetchall()
    except sqlite3.OperationalError:
        escaped = _escape_fts5_literal_query(q)
        rows = conn.execute(sql, (escaped, safe_limit)).fetchall()

    return [
        {
            "source_path": row["source_path"],
            "line_no": row["line_no"],
            "byte_offset": row["byte_offset"],
            "timestamp": row["timestamp"],
            "snippet": row["snippet"],
            "rank": round(float(row["rank"]), 6),
        }
        for row in rows
    ]


def query_boundary_facts(
    conn: sqlite3.Connection,
    fact_type: str | None = None,
    min_severity: str | None = None,
) -> list[dict[str, Any]]:
    """Return deduplicated Boundary Facts ordered deterministically by severity and first/latest sight."""
    clauses: list[str] = []
    params: list[Any] = []

    if fact_type:
        clauses.append("fact_type = ?")
        params.append(fact_type)

    if min_severity:
        min_rank = SEVERITY_RANK.get(min_severity.lower())
        if min_rank is None:
            raise ValueError(f"Unknown severity: {min_severity!r}")
        allowed = [sev for sev, r in SEVERITY_RANK.items() if r >= min_rank]
        placeholders = ",".join("?" for _ in allowed)
        clauses.append(f"severity IN ({placeholders})")
        params.extend(allowed)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT
            fact_type,
            MIN(fact_key) AS fact_key,
            fact_value,
            normalized_value,
            severity,
            COUNT(*) AS occurrences,
            MIN(source_path) AS source_path,
            MIN(line_no) AS line_no,
            MIN(byte_offset) AS byte_offset,
            MAX(COALESCE(timestamp, '')) AS latest_timestamp,
            MIN(context_snippet) AS context_snippet
        FROM boundary_facts
        {where_sql}
        GROUP BY fact_type, normalized_value, severity
    """
    rows = conn.execute(sql, params).fetchall()

    results: list[dict[str, Any]] = []
    for r in rows:
        results.append(
            {
                "fact_type": r["fact_type"],
                "fact_key": r["fact_key"],
                "fact_value": r["fact_value"],
                "normalized_value": r["normalized_value"],
                "severity": r["severity"],
                "occurrences": r["occurrences"],
                "source_path": r["source_path"],
                "line_no": r["line_no"],
                "byte_offset": r["byte_offset"],
                "timestamp": r["latest_timestamp"] or None,
                "context_snippet": r["context_snippet"],
            }
        )

    results.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(item["severity"], 0),
            item["fact_type"],
            item["source_path"],
            item["line_no"],
            item["normalized_value"],
        )
    )
    return results


def format_pinned_facts_prompt(facts: list[dict[str, Any]]) -> str:
    """Format deduplicated Boundary Facts into a deterministic Markdown prompt block."""
    lines = [
        "## Pinned Boundary Facts (Immutable — Do Not Drop or Truncate)",
        "",
    ]
    if not facts:
        lines.append("_No boundary facts recorded._")
        return "\n".join(lines) + "\n"

    grouped: dict[str, list[dict[str, Any]]] = {"critical": [], "high": [], "info": []}
    for f in facts:
        grouped.setdefault(f["severity"], []).append(f)

    for sev in ("critical", "high", "info"):
        bucket = grouped.get(sev, [])
        if not bucket:
            continue
        lines.append(f"### Severity: `{sev.upper()}`")
        for f in bucket:
            loc = f"{Path(f['source_path']).name}:{f['line_no']}@{f['byte_offset']}"
            ts_part = f" | ts={f['timestamp']}" if f.get("timestamp") else ""
            occ_part = f" (x{f['occurrences']})" if f.get("occurrences", 1) > 1 else ""
            lines.append(
                f"- [{f['fact_type']}] `{f['fact_key']}` = `{f['fact_value']}`{occ_part} "
                f"_(source: {loc}{ts_part})_"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
